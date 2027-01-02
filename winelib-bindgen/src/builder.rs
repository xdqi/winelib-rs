mod app;
use crate::{calls, com::Contract, guest, lower, valid_name, Target};
pub use app::{app, wow64_app, App, TargetAbi, Wow64App};
use std::{
    collections::BTreeSet,
    env, fs, io,
    path::{Path, PathBuf},
};

/// Select Win32 functions in `build.rs` and generate bindings for Cargo's target.
///
/// ```no_run
/// println!("cargo::rerun-if-changed=build.rs");
/// winelib_bindgen::builder()
///     .filters(["GetCurrentThreadId", "GetSystemTime"])
///     .write();
/// ```
pub fn builder() -> Bindgen {
    Bindgen::default()
}

/// A `windows-bindgen`-style builder for raw Winelib bindings.
#[derive(Clone, Default)]
pub struct Bindgen {
    filters: BTreeSet<String>,
    interfaces: Vec<crate::com::Interface>,
    grouped_com: bool,
    marshaled: BTreeSet<String>,
    com_outputs: Option<Vec<(String, String)>>,
    implementations: Vec<String>,
    typed: Vec<crate::com::MethodSelection>,
    target: Option<Target>,
    output: Option<PathBuf>,
    guest32: bool,
    standalone: bool,
    abi: Option<String>,
    dynamic: Option<String>,
    optional: BTreeSet<String>,
}

/// One interface selection for [`Bindgen::com`]. Only named calls get forward bindings.
pub struct ComInterface {
    selection: crate::com::Interface,
    typed: Vec<crate::com::MethodSelection>,
}

impl ComInterface {
    /// Select raw forward calls only.
    pub fn raw(mut self, methods: &[&str]) -> Self {
        self.selection
            .methods
            .extend(methods.iter().map(|m| m.to_string()));
        self
    }

    /// Assert S_OK-only success. Infer status, scalar or BOOL-in/out + DWORD
    /// from WinMD. Also generate the corresponding raw calls.
    pub fn s_ok(self, methods: &[&str]) -> Self {
        self.select(methods, Contract::StatusOrScalar, None)
    }

    /// Assert S_OK-only transfer of one owned interface reference or BSTR.
    /// On any other HRESULT the caller must have nothing to release.
    pub fn s_ok_owned(self, methods: &[&str]) -> Self {
        self.select(methods, Contract::Owned, None)
    }

    /// Assert an explicit S_OK contract, including any unspecified direction.
    pub fn typed(mut self, methods: &[(&str, crate::ComReturn)]) -> Self {
        for &(name, kind) in methods {
            self = self.select(&[name], Contract::Explicit(kind), None);
        }
        self
    }

    /// Like [`Bindgen::com_typed_output_override`], also selecting the raw call.
    pub fn typed_output_override(self, method: &str, kind: crate::ComReturn, reason: &str) -> Self {
        self.select(&[method], Contract::Explicit(kind), Some(reason))
    }

    fn select(mut self, methods: &[&str], contract: Contract, reason: Option<&str>) -> Self {
        for &method in methods {
            self.typed.push((
                self.selection.name.clone(),
                method.into(),
                contract,
                reason.map(str::to_owned),
            ));
        }
        self.raw(methods)
    }

    /// Generate the complete callback table and trait. Unselected callbacks
    /// stay raw; they do not acquire forward bindings.
    pub fn implement(mut self) -> Self {
        self.selection.sink = true;
        self
    }
}

impl Bindgen {
    /// Generate a COM owner and select calls or callbacks for one interface.
    /// The SDK header must declare its C vtable for paired builds. Use `|i| i`
    /// for an owner alone. IUnknown, typed interface owners and required BSTR
    /// imports are included automatically. This does not initialize COM.
    pub fn com(
        &mut self,
        header: &str,
        name: &str,
        configure: impl FnOnce(ComInterface) -> ComInterface,
    ) -> &mut Self {
        let group = configure(ComInterface {
            selection: crate::com::Interface {
                header: header.into(),
                name: name.into(),
                methods: vec![],
                sink: false,
            },
            typed: vec![],
        });
        if group.selection.sink {
            self.implementations.push(group.selection.name.clone());
        }
        self.interfaces.push(group.selection);
        self.typed.extend(group.typed);
        self.grouped_com = true;
        self.com_projection(&[])
    }

    fn com_selections(&self) -> Vec<crate::com::Interface> {
        let mut interfaces = self.interfaces.clone();
        if !self.grouped_com {
            return interfaces;
        }
        // A later explicit selection may supply its own header or sink.
        let unknown = match interfaces.iter_mut().find(|i| i.name == "IUnknown") {
            Some(i) => i,
            None => {
                interfaces.push(crate::com::Interface {
                    header: "unknwn.h".into(),
                    name: "IUnknown".into(),
                    methods: vec![],
                    sink: false,
                });
                interfaces.last_mut().unwrap()
            }
        };
        for slot in ["QueryInterface", "AddRef", "Release"] {
            if !unknown.methods.iter().any(|m| m == slot) {
                unknown.methods.push(slot.into());
            }
        }
        interfaces
    }

    /// Experimental: select named COM methods (including inherited IUnknown slots)
    /// and optionally emit the full reverse vtable for a Rust sink. The SDK header
    /// must provide C vtable declarations for WoW64. Select native or paired bindings with
    /// the implicit IUnknown ABI. The generated methods do not own
    /// the interface pointer, manage references or marshal across apartments.
    pub fn com_interface(
        &mut self,
        header: &str,
        name: &str,
        methods: &[&str],
        sink: bool,
    ) -> &mut Self {
        self.interfaces.push(crate::com::Interface {
            header: header.into(),
            name: name.into(),
            methods: methods.iter().map(|s| s.to_string()).collect(),
            sink,
        });
        self
    }

    /// Generate apartment-bound `com` owners for the selected interfaces. Select
    /// IUnknown's three methods explicitly. The listed
    /// methods must be selected HRESULT methods taking exactly one `[out] UINT*`.
    /// The caller asserts S_OK-only semantics. We check the ABI and reject conflicting WinMD annotations.
    /// Other methods remain available as raw functions. Pass `&[]` for owners only.
    pub fn com_projection(&mut self, out_u32: &[(&str, &str)]) -> &mut Self {
        self.com_outputs.get_or_insert_with(Vec::new).extend(
            out_u32
                .iter()
                .map(|&(name, method)| (name.into(), method.into())),
        );
        self
    }

    /// Opt into typed calls and/or trait methods. Inputs and interface types
    /// come from WinMD. The caller supplies missing direction, ownership and S_OK semantics.
    /// Select each slot with `com_interface` or `com_implement` first. Explicitly
    /// select interface dependencies even when grouped methods infer the same owners.
    pub fn com_typed(
        &mut self,
        interface: &str,
        methods: &[(&str, crate::ComReturn)],
    ) -> &mut Self {
        self.typed.extend(
            methods
                .iter()
                .map(|&(m, result)| (interface.into(), m.into(), Contract::Legacy(result), None)),
        );
        self
    }

    /// Select one typed method whose final output is incorrectly marked input
    /// or input/output in WinMD. Cite the independently verified contract in
    /// `reason`. This replaces (not supplements) `com_typed` for this slot.
    /// Does not override ABI, buffer, optionality or other parameter checks.
    /// A stale override fails if the direction no longer conflicts.
    pub fn com_typed_output_override(
        &mut self,
        interface: &str,
        method: &str,
        result: crate::ComReturn,
        reason: &str,
    ) -> &mut Self {
        self.typed.push((
            interface.into(),
            method.into(),
            Contract::Legacy(result),
            Some(reason.into()),
        ));
        self
    }

    /// Generate `*_Impl` traits and callback tables for the named reverse
    /// interfaces. Requires `com_projection` and a complete sink selection.
    pub fn com_implement(&mut self, names: &[&str]) -> &mut Self {
        self.implementations
            .extend(names.iter().map(|s| s.to_string()));
        self
    }

    /// Encode a shared Rust Windows ABI module as WinMD. A `no_std` build
    /// dependency can expose the very file it compiles as `include_str!(...)`.
    /// Use `dynamic_library_name` for native or `wow64_app` calls, or `guest32`
    /// alone for PE32 layouts.
    pub fn abi(&mut self, declarations: &str) -> &mut Self {
        self.abi = Some(declarations.to_owned());
        self
    }

    /// Name the generated API struct, not the DLL. The path is supplied
    /// to its unsafe `load` method on the Wine thread at run time.
    pub fn dynamic_library_name(&mut self, name: &str) -> &mut Self {
        self.dynamic = Some(name.to_owned());
        self
    }

    /// Embed error types for a native dynamic loader without a `winelib` dependency.
    /// System calls stay raw imports. `.guest32()` is always standalone.
    pub fn standalone(&mut self) -> &mut Self {
        self.standalone = true;
        self
    }

    /// Allow a selected export to be absent and add a `has_<name>()` probe.
    /// Returns `Option<T>` on both backends. Other exports are required.
    pub fn optional(&mut self, name: &str) -> &mut Self {
        self.optional.insert(name.to_owned());
        self
    }

    /// Generate PE32 data layouts for a 64-bit consumer, without imports.
    /// Filters can name types directly or select a function's signature dependencies.
    pub fn guest32(&mut self) -> &mut Self {
        self.guest32 = true;
        self
    }

    /// Select a Win32 function (including its A/W suffix), a WinMD type for an
    /// application or guest, or a dynamic Rust ABI export. Omit for all ABI exports.
    /// Signature dependencies are included automatically.
    pub fn filter(&mut self, name: &str) -> &mut Self {
        self.filters([name])
    }

    /// Select raw Win32 imports and synchronous adapters in `params`.
    /// Only explicitly reviewed synchronous contracts are accepted.
    /// The adapters return `winelib::Result` for argument preparation only.
    /// Unknown contracts, standalone bindings and custom DLLs are rejected.
    pub fn marshal(&mut self, names: &[&str]) -> &mut Self {
        self.marshaled.extend(names.iter().map(|s| s.to_string()));
        self.filters(names.iter().copied())
    }

    /// Add multiple names. Repeated selections are harmless.
    pub fn filters(&mut self, names: impl IntoIterator<Item = impl AsRef<str>>) -> &mut Self {
        self.filters
            .extend(names.into_iter().map(|s| s.as_ref().to_owned()));
        self
    }

    /// Override Cargo's `TARGET` for standalone generation.
    pub fn target(&mut self, target: Target) -> &mut Self {
        self.target = Some(target);
        self
    }

    /// Override the default `OUT_DIR/bindings.rs` output file.
    pub fn output(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.output = Some(path.as_ref().to_owned());
        self
    }

    /// Write the bindings and return whether their contents changed.
    /// Application generation also calls [`crate::configure`]. For a WoW64
    /// application pass the builder to [`Wow64App::bindings`] instead.
    ///
    /// # Panics
    ///
    /// Panics on invalid selections, unsupported targets, missing build
    /// environment variables, projection failures or I/O errors.
    #[track_caller]
    pub fn write(&self) -> bool {
        self.try_write()
            .unwrap_or_else(|e| panic!("winelib-bindgen: {e}"))
    }

    fn try_write(&self) -> Result<bool, Box<dyn std::error::Error>> {
        let selection = if self.standalone || self.guest32 {
            None
        } else {
            let (backend, memory) = crate::configure();
            if backend == "wow64" {
                return Err("use wow64_app() or app() for a WoW64 application".into());
            }
            if backend == "dual" {
                return Err("use app() for a dual-target application".into());
            }
            if self.target.is_some_and(|t| Ok(t) != backend.parse()) {
                return Err("explicit binding target conflicts with the application".into());
            }
            if let Some(width) = paired_pe64_for_backend(backend) {
                let use_low_mem = is_linux_aarch64_target();
                let changed = app::write_pe64_builder(self, backend, memory, width, use_low_mem)?;
                println!("cargo::rustc-cfg=winelib_pe64");
                return Ok(changed);
            }
            Some((backend, memory))
        };
        self.generate(None, selection)
    }

    fn generate(
        &self,
        app: Option<&mut app::Pairing>,
        selection: Option<(&str, &str)>,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let target = match self.target {
            Some(target) => target,
            None => env::var("TARGET")
                .map_err(|_| "set TARGET or call .target()")?
                .parse()?,
        };
        let output = match &self.output {
            Some(path) => path.clone(),
            None => PathBuf::from(env::var_os("OUT_DIR").ok_or("set OUT_DIR or call .output()")?)
                .join("bindings.rs"),
        };
        if (self.guest32 || app.as_ref().is_some_and(|a| a.width == crate::Paired::Pe32))
            && !matches!(target, Target::X86_64 | Target::Aarch64)
        {
            return Err("Win32 guest bindings require a 64-bit consumer".into());
        }
        if app.is_some() && !matches!(target, Target::X86_64 | Target::Aarch64) {
            return Err("paired guest bindings require a 64-bit consumer".into());
        }
        if (!self.implementations.is_empty() || !self.typed.is_empty())
            && self.com_outputs.is_none()
        {
            return Err("com_implement and com_typed require com_projection".into());
        }
        if (!self.interfaces.is_empty() || self.com_outputs.is_some())
            && (self.guest32 || self.standalone || self.abi.is_some())
        {
            return Err("COM needs application system bindings".into());
        }
        if !self.marshaled.is_empty() && (self.guest32 || self.standalone || self.abi.is_some()) {
            return Err("marshal needs application system bindings".into());
        }
        let plans = crate::marshal::plans(&self.marshaled)?;
        if let Some(source) = &self.abi {
            if self.guest32
                && (self.dynamic.is_some() || !self.optional.is_empty() || !self.filters.is_empty())
            {
                return Err("guest32 generates the entire ABI layout without exports".into());
            }
            if !self.guest32 && self.dynamic.is_none() {
                return Err("ABI requires dynamic_library_name or guest32".into());
            }
            let metadata = crate::rust_abi::Metadata::parse(source)?;
            let contract = metadata.project(
                &output.with_extension("raw.rs"),
                &self.filters,
                &self.optional,
            )?;
            if let Some(app) = app {
                let (code, pe) = contract.paired(
                    self.dynamic.as_deref().unwrap(),
                    &self.optional,
                    &metadata.bytes,
                    app.slot,
                    app.width,
                )?;
                let mut changed = write_changed(&output.with_extension("winmd"), &metadata.bytes)?;
                changed |= write_pair(&output, code, pe, app, selection, true)?;
                return Ok(changed);
            }
            let (mut code, libraries) = if let Some(name) = &self.dynamic {
                let mut code =
                    contract.native(target, name, &self.optional, selection.is_some())?;
                guest::add_errors(&mut code, !self.standalone);
                let mut imports = windows_bindgen::builder();
                imports.sys().filters([
                    "LoadLibraryW",
                    "GetProcAddress",
                    "FreeLibrary",
                    "GetLastError",
                ]);
                if selection.is_some() {
                    imports.filter("SetLastError");
                }
                if target == Target::I386 {
                    // Only the inactive x64 FARPROC needs this alias; x86 returns i32.
                    imports.filter("!Windows.Win32.INT_PTR");
                }
                let (_, raw) = imports
                    .output(output.with_extension("loader.raw.rs"))
                    .write_diff();
                let loader = lower(&raw, target)?;
                (
                    crate::rust_abi::with_loader(code, loader.code, selection.is_some()),
                    loader
                        .libraries
                        .iter()
                        .map(|lib| format!("-l{lib}\n"))
                        .collect(),
                )
            } else {
                let mut code = contract.guest(guest::Mode::Layout, crate::Paired::Pe32)?;
                guest::add_pointer(&mut code, false);
                (code, String::new())
            };
            native_prelude(&mut code, selection);
            write_changed(&output.with_extension("imports.txt"), &libraries)?;
            let changed = write_changed(&output.with_extension("winmd"), &metadata.bytes)?;
            return Ok(write_changed(&output, &code)? || changed);
        }
        if self.dynamic.is_some() || !self.optional.is_empty() {
            return Err("dynamic_library_name and optional require a Rust ABI".into());
        }
        if self.filters.is_empty() && self.interfaces.is_empty() {
            return Err("no Win32 names requested".into());
        }
        for name in &self.filters {
            if !valid_name(short_name(name)) {
                return Err(format!("expected a Win32 name, got {name:?}").into());
            }
        }
        let mut filters = self.filters.clone();
        if plans.iter().any(crate::marshal::Plan::preserve_error) {
            filters.extend(["GetLastError".into(), "SetLastError".into()]);
        }
        // This sys alias provides IUnknown_Vtbl and GUID without an ole32 import.
        if !self.interfaces.is_empty() {
            filters.insert("LPUNKNOWN".into());
        }
        let (_, mut raw) = windows_bindgen::builder()
            .sys()
            .filters(&filters)
            .output(output.with_extension("raw.rs"))
            .write_diff();
        let width = app.as_ref().map(|a| a.width);
        let params = crate::marshal::generate(&plans, &raw, width == Some(crate::Paired::Pe32))?;
        let com = crate::com::extend(
            &mut raw,
            &mut filters,
            &self.com_selections(),
            self.com_outputs.as_deref(),
            (&self.implementations, &self.typed),
            &output,
            width,
        )?;
        if self.guest32 || app.is_some() {
            let mode = if self.guest32 {
                guest::Mode::Layout
            } else {
                guest::Mode::App
            };
            let width = width.unwrap_or(crate::Paired::Pe32);
            let mut guest = guest::lower_paired(&raw, mode, &com.records, width)?;
            guest.c_checks.insert_str(0, &com.checks);
            if params.shlwapi {
                guest.c_checks.insert_str(0, "#include <shlwapi.h>\n");
            }
            for name in &self.filters {
                if !guest.names.contains(short_name(name)) {
                    let guest_name = match width {
                        crate::Paired::Pe32 => "Win32 x86 guest",
                        crate::Paired::Pe64 => "Win64 PE64 guest",
                        crate::Paired::Pe64Aarch64 => "Win64 AArch64 PE64 guest",
                    };
                    return Err(format!("missing {name} for {guest_name}").into());
                }
            }
            if let Some(app) = app {
                let requested = filters
                    .iter()
                    .map(|s| short_name(s))
                    .chain(com.calls.keys().map(String::as_str))
                    .collect();
                let pe = calls::generate(&mut guest, &requested, app.slot, &com, app.width)?;
                guest.code.push_str(&com.surface);
                guest.code.push_str(&params.code);
                return write_pair(&output, guest.code, pe, app, selection, false);
            }
            guest::add_pointer(&mut guest.code, false);
            write_changed(&output.with_extension("imports.txt"), "")?;
            return Ok(write_changed(&output, &guest.code)?);
        }
        let mut result = crate::lower_native(&raw, target, selection.is_some())?;
        result.code.push_str(&com.surface);
        result.code.push_str(&params.code);
        native_prelude(&mut result.code, selection);
        for name in &self.filters {
            let short = short_name(name);
            if !(result.imports.contains(short)
                || (selection.is_some() && result.types.contains(short)))
            {
                return Err(format!("missing {name} for {}", target.triple()).into());
            }
        }
        let imports = result
            .libraries
            .iter()
            .map(|lib| format!("-l{lib}\n"))
            .collect::<String>();
        write_changed(&output.with_extension("imports.txt"), &imports)?;
        println!(
            "imports={} abi_sites={} libraries={:?}",
            result.imports.len(),
            result.abi_count,
            result.libraries
        );
        Ok(write_changed(&output, &result.code)?)
    }
}

pub(super) fn is_macos_pe64_target() -> bool {
    env::var("TARGET").as_deref() == Ok("x86_64-apple-darwin")
}

pub(super) fn is_linux_aarch64_target() -> bool {
    env::var("TARGET").as_deref() == Ok("aarch64-unknown-linux-gnu")
}

fn paired_pe64_for_backend(backend: &str) -> Option<crate::Paired> {
    match backend {
        "x86_64" if is_macos_pe64_target() || is_linux_aarch64_target() => {
            Some(crate::Paired::Pe64)
        }
        "aarch64" if is_linux_aarch64_target() => Some(crate::Paired::Pe64Aarch64),
        _ => None,
    }
}

fn native_prelude(code: &mut String, selection: Option<(&str, &str)>) {
    if let Some((backend, memory)) = selection {
        code.push_str(&format!(
            r#"
#[allow(unused_imports)] pub use ::winelib::native as mem;
const _: () = assert!(::winelib::matches_selection({backend:?}, {memory:?}));
"#
        ));
    }
}

fn low_mem_prelude(code: &mut String, selection: Option<(&str, &str)>) {
    if let Some((backend, memory)) = selection {
        code.push_str(&format!(
            r#"
#[allow(unused_imports)] pub use ::winelib::wow64 as mem;
const _: () = assert!(::winelib::matches_selection({backend:?}, {memory:?}));
"#
        ));
    }
}

fn write_pair(
    output: &Path,
    mut code: String,
    pe: calls::Pe,
    app: &mut app::Pairing,
    selection: Option<(&str, &str)>,
    with_errors: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    match app.width {
        crate::Paired::Pe32 => {
            guest::add_pointer(&mut code, true);
            code.push_str("\n#[allow(unused_imports)] pub use ::winelib::wow64 as mem;\n");
        }
        crate::Paired::Pe64 | crate::Paired::Pe64Aarch64 => {
            if with_errors {
                guest::add_errors(&mut code, true);
            }
            if selection.is_some() {
                if app.use_low_mem {
                    low_mem_prelude(&mut code, selection);
                } else {
                    native_prelude(&mut code, selection);
                }
            } else if app.use_low_mem {
                code.push_str("\n#[allow(unused_imports)] pub use ::winelib::wow64 as mem;\n");
            } else {
                code.push_str("\n#[allow(unused_imports)] pub use ::winelib::native as mem;\n");
            }
        }
    }
    app.register(&pe, &code);
    let ext = match app.width {
        crate::Paired::Pe32 => "pe32",
        crate::Paired::Pe64 | crate::Paired::Pe64Aarch64 => "pe64",
    };
    let header_base = app.header_path.as_deref().unwrap_or(output);
    if let Some(parent) = header_base.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut changed = write_changed(&header_base.with_extension(format!("{ext}.h")), pe.header)?;
    changed |= write_changed(
        &header_base.with_extension(format!("{ext}.libs")),
        pe.libraries,
    )?;
    changed |= write_changed(&output.with_extension("imports.txt"), "")?;
    changed |= write_changed(output, code)?;
    Ok(changed)
}

fn short_name(filter: &str) -> &str {
    filter.strip_prefix("Windows.Win32.").unwrap_or(filter)
}

fn write_changed(path: &Path, content: impl AsRef<[u8]>) -> io::Result<bool> {
    let content = content.as_ref();
    if fs::read(path).as_deref().ok() == Some(content) {
        return Ok(false);
    }
    fs::write(path, content)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_native_loader_method_collisions() {
        let dir = env::temp_dir().join(format!("winelib-load-names-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        for name in ["load", "load_resident"] {
            let contract = format!(
                r#"pub type F = unsafe extern "system" fn();
                   pub mod exports {{ pub use super::F as {name}; }}"#
            );
            let mut bindings = builder();
            bindings
                .target(Target::X86_64)
                .standalone()
                .output(dir.join("api.rs"))
                .abi(&contract)
                .dynamic_library_name("Sample");
            let error = bindings.try_write().unwrap_err().to_string();
            assert!(
                error.contains(&format!("export {name} conflicts")),
                "{error}"
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reject_bad_contracts_before_writing() {
        let mut bindings = builder();
        bindings
            .target(Target::X86_64)
            .standalone()
            .output("unused.rs")
            .dynamic_library_name("Api");
        for (source, expected) in [
            ("pub struct Record { pub n: usize }", "#[repr(C)]"),
            ("#[repr(C)] pub struct Empty {}", "Empty requires at least one field"),
            ("#[repr(C)] pub struct S { #[cfg(windows)] pub p: u32 }", "unconditional"),
            ("pub type Bad = unsafe extern \"C\" fn();", "unsupported ABI"),
            ("pub type Bad = Option<u64>;", "unsupported ABI"),
            ("pub type Bad = [u32; usize::BITS];", "unsupported ABI"),
            ("pub type X = u32; pub mod exports { pub use super::X as f; }", "function pointer"),
            ("pub mod exports { pub use other::X as f; }", "pub use super"),
            ("#[repr(C)] pub struct S { pub size: u32 } pub type Bad = unsafe extern \"system\" fn(S);", "unsupported ABI"),
        ] {
            let error = bindings.abi(source).try_write().unwrap_err().to_string();
            assert!(error.contains(expected), "{source}: {error}");
        }
        bindings.abi("pub type F = unsafe extern \"system\" fn(); pub mod exports { pub use super::F as f; }");
        bindings.optional("typo");
        assert!(bindings
            .try_write()
            .unwrap_err()
            .to_string()
            .contains("typo"));
    }
}
