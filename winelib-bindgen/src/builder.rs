mod app;
use crate::{calls, guest, lower, valid_name, Target};
pub use app::{wow64_app, Wow64App};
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

/// A `windows-bindgen`-style builder for raw Linux Winelib bindings.
#[derive(Clone, Default)]
pub struct Bindgen {
    filters: BTreeSet<String>,
    target: Option<Target>,
    output: Option<PathBuf>,
    guest32: bool,
    wow64: bool,
    standalone: bool,
    abi: Option<String>,
    dynamic: Option<String>,
    optional: BTreeSet<String>,
}

impl Bindgen {
    /// Encode a shared Rust Windows ABI module as WinMD. A `no_std` build
    /// dependency can expose the very file it compiles as `include_str!(...)`.
    /// Use `dynamic_library_name` for native or `wow64` calls, or `guest32`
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
    /// Hand-wired `.wow64()` and `.guest32()` already use embedded types.
    pub fn standalone(&mut self) -> &mut Self {
        self.standalone = true;
        self
    }

    /// Allow a selected export to be absent and add a `has_<name>()` probe.
    /// Returns `Option<T>` natively or `winelib_error::Result<Option<Wow64Result<T>>>`
    /// across WoW64. Other exports are required.
    pub fn optional(&mut self, name: &str) -> &mut Self {
        self.optional.insert(name.to_owned());
        self
    }

    /// Generate PE32 data layouts for a Linux x86-64 consumer, without imports.
    /// Filters can name types directly or select a function's signature dependencies.
    pub fn guest32(&mut self) -> &mut Self {
        self.guest32 = true;
        self
    }

    /// Generate guest layouts, ELF64 call wrappers and a matching PE32 C dispatcher.
    /// Include the `.pe32.h` output in a MinGW bridge and link its `.pe32.libs`.
    /// With `abi` and `dynamic_library_name` the PE32 side resolves the DLL
    /// at run time and can forward scoped callbacks over the Unix call table.
    pub fn wow64(&mut self) -> &mut Self {
        self.wow64 = true;
        self
    }

    /// Select a native Win32 function (including its A/W suffix), a WinMD guest
    /// type, or an export from a dynamic Rust ABI. Omit for all ABI exports.
    /// Signature dependencies are included automatically.
    pub fn filter(&mut self, name: &str) -> &mut Self {
        self.filters([name])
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
    /// Panics on invalid selections, unsupported targets or generation errors.
    #[track_caller]
    pub fn write(&self) -> bool {
        self.try_write()
            .unwrap_or_else(|e| panic!("winelib-bindgen: {e}"))
    }

    fn try_write(&self) -> Result<bool, Box<dyn std::error::Error>> {
        self.generate(None)
    }

    fn generate(&self, app: Option<&mut app::Pairing>) -> Result<bool, Box<dyn std::error::Error>> {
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
        if self.guest32 && self.wow64 {
            return Err("choose either guest32 layouts or wow64 calls".into());
        }
        if (self.guest32 || self.wow64) && target != Target::X86_64 {
            return Err("Win32 guest bindings require a Linux x86-64 consumer".into());
        }
        let app_slot = app.as_ref().map(|pair| pair.slot);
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
            if self.wow64 {
                let (code, pe) = contract.wow64(
                    self.dynamic.as_deref().unwrap(),
                    &self.optional,
                    &metadata.bytes,
                    app_slot,
                )?;
                let mut changed = write_changed(&output.with_extension("winmd"), &metadata.bytes)?;
                changed |= write_pair(&output, code, pe, app)?;
                return Ok(changed);
            }
            let (code, libraries) = if let Some(name) = &self.dynamic {
                let mut code = contract.native(target, name, &self.optional)?;
                guest::add_errors(&mut code, !self.standalone);
                let mut imports = windows_bindgen::builder();
                imports.sys().filters([
                    "LoadLibraryW",
                    "GetProcAddress",
                    "FreeLibrary",
                    "GetLastError",
                ]);
                if target == Target::I386 {
                    // Only the inactive x64 FARPROC needs this alias; x86 returns i32.
                    imports.filter("!Windows.Win32.INT_PTR");
                }
                let (_, raw) = imports
                    .output(output.with_extension("loader.raw.rs"))
                    .write_diff();
                let loader = lower(&raw, target)?;
                (
                    crate::rust_abi::with_loader(code, loader.code),
                    loader
                        .libraries
                        .iter()
                        .map(|lib| format!("-l{lib}\n"))
                        .collect(),
                )
            } else {
                let mut code = contract.guest()?;
                guest::add_pointer(&mut code, false);
                (code, String::new())
            };
            write_changed(&output.with_extension("imports.txt"), &libraries)?;
            let changed = write_changed(&output.with_extension("winmd"), &metadata.bytes)?;
            return Ok(write_changed(&output, &code)? || changed);
        }
        if self.dynamic.is_some() || !self.optional.is_empty() {
            return Err("dynamic_library_name and optional require a Rust ABI".into());
        }
        if self.filters.is_empty() {
            return Err("no Win32 names requested".into());
        }
        for name in &self.filters {
            if !valid_name(short_name(name)) {
                return Err(format!("expected a Win32 name, got {name:?}").into());
            }
        }
        let (_, raw) = windows_bindgen::builder()
            .sys()
            .filters(&self.filters)
            .output(output.with_extension("raw.rs"))
            .write_diff();
        if self.guest32 || self.wow64 {
            let mut guest = guest::lower(&raw)?;
            for name in &self.filters {
                if !guest.names.contains(short_name(name)) {
                    return Err(format!("missing {name} for Win32 x86 guest").into());
                }
            }
            if self.wow64 {
                let requested = self.filters.iter().map(|s| short_name(s)).collect();
                let pe = calls::generate(&mut guest, &requested, app_slot)?;
                return write_pair(&output, guest.code, pe, app);
            }
            guest::add_pointer(&mut guest.code, false);
            write_changed(&output.with_extension("imports.txt"), "")?;
            return Ok(write_changed(&output, &guest.code)?);
        }
        let result = lower(&raw, target)?;
        for name in &self.filters {
            if !result.imports.contains(short_name(name)) {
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

fn write_pair(
    output: &Path,
    mut code: String,
    pe: calls::Pe,
    app: Option<&mut app::Pairing>,
) -> Result<bool, Box<dyn std::error::Error>> {
    guest::add_pointer(&mut code, app.is_some());
    if let Some(app) = app {
        code.push_str("\nuse ::winelib::wow64::Reply as Wow64Reply;\n");
        app.register(&pe, &code);
    } else {
        code.push_str("\nmod __winelib_reply {\n");
        code.push_str(include_str!("../../winelib/src/wow64/reply.rs"));
        code.push_str("}\npub use self::__winelib_reply::Wow64Reply;\n");
    }
    let mut changed = write_changed(&output.with_extension("pe32.h"), pe.header)?;
    changed |= write_changed(&output.with_extension("pe32.libs"), pe.libraries)?;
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
    fn reject_reply_module_as_a_dynamic_api_name() {
        let dir = env::temp_dir().join(format!("winelib-reply-name-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let err = builder().target(Target::X86_64).output(dir.join("api.rs"))
            .abi(r#"pub type F = unsafe extern "system" fn(); pub mod exports { pub use super::F as f; }"#)
            .dynamic_library_name("__winelib_reply").wow64().try_write().unwrap_err();
        fs::remove_dir_all(dir).unwrap();
        assert!(err
            .to_string()
            .contains("reserved WoW64 binding name __winelib_reply"));
    }

    #[test]
    fn reject_loader_method_collisions_on_both_backends() {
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
                .output(dir.join("api.rs"))
                .abi(&contract)
                .dynamic_library_name("Sample");
            for result in [bindings.try_write(), bindings.wow64().try_write()] {
                let error = result.unwrap_err().to_string();
                assert!(
                    error.contains(&format!("export {name} conflicts")),
                    "{error}"
                );
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reject_bad_contracts_before_writing() {
        let mut bindings = builder();
        bindings
            .target(Target::X86_64)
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
        assert!(bindings
            .wow64()
            .try_write()
            .unwrap_err()
            .to_string()
            .contains("typo"));
    }
}
