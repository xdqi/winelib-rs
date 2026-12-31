//! One explicit registry per application. Never discover dispatchers by
//! enumerating OUT_DIR: Cargo keeps obsolete files across build script runs.
use super::{calls, valid_name, write_changed, Bindgen};
use crate::Target;
use std::{collections::BTreeSet, env, fmt::Write, fs, path::Path};

const RESERVED_MODULES: &[&str] = &[
    "callback",
    "mem",
    "IS_WIN64",
    "IS_WIN32",
    "POINTER_WIDTH",
    "on_win64",
    "on_win32",
    "select_abi",
];

/// Windows ABI side targeted by [`App::bindings_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetAbi {
    /// 32-bit Windows (`i386` native or `wow64` / `dual` PE32 bridge).
    Win32,
    /// 64-bit Windows (`x86_64` native or `dual` Win64 side).
    Win64,
}

impl TargetAbi {
    /// Returns `true` for the 32-bit Windows ABI (`win32`).
    pub const fn is_win32(self) -> bool {
        matches!(self, Self::Win32)
    }

    /// Returns `true` for the 64-bit Windows ABI (`win64`).
    pub const fn is_win64(self) -> bool {
        matches!(self, Self::Win64)
    }
}

/// Select system and/or dynamic bindings for a single-target or `dual` application.
///
/// Generates `OUT_DIR/winelib.rs` with symmetric `win64` and/or `win32` trees
/// (and `OUT_DIR/winelib/bridge.h` + `bridge.libs` whenever a paired WoW64 PE32
/// side is active). `#[winelib::main]` includes `OUT_DIR/winelib.rs` automatically.
///
/// ```no_run
/// winelib_bindgen::app()
///     .bindings("windows", winelib_bindgen::builder().filter("GetCurrentThreadId"))
///     .write();
/// ```
pub fn app() -> App {
    App::default()
}

/// Unified application binding registry across `x86_64`, `i386`, `wow64` and `dual`.
#[derive(Clone, Default)]
pub struct App {
    win64: Vec<(String, Bindgen)>,
    win32: Vec<(String, Bindgen)>,
}

impl App {
    /// Register `module` on every active ABI side (`win64` and/or `win32`).
    pub fn bindings(&mut self, module: &str, bindings: &Bindgen) -> &mut Self {
        self.win64_bindings(module, bindings);
        self.win32_bindings(module, bindings)
    }

    /// Register `module` on the `win64` (`x86_64` / `dual`) side only.
    pub fn win64_bindings(&mut self, module: &str, bindings: &Bindgen) -> &mut Self {
        self.win64.push((module.to_owned(), bindings.clone()));
        self
    }

    /// Register `module` on the `win32` (`i386` / `wow64` / `dual`) side only.
    pub fn win32_bindings(&mut self, module: &str, bindings: &Bindgen) -> &mut Self {
        self.win32.push((module.to_owned(), bindings.clone()));
        self
    }

    /// Register `module` on both ABI sides using one callback that receives a
    /// fresh [`Bindgen`] for each [`TargetAbi`].
    pub fn bindings_with(
        &mut self,
        module: &str,
        mut configure: impl FnMut(TargetAbi, &mut Bindgen),
    ) -> &mut Self {
        let mut win64 = Bindgen::default();
        configure(TargetAbi::Win64, &mut win64);
        let mut win32 = Bindgen::default();
        configure(TargetAbi::Win32, &mut win32);
        self.win64.push((module.to_owned(), win64));
        self.win32.push((module.to_owned(), win32));
        self
    }

    /// Write `OUT_DIR/winelib.rs` plus the active side(s)' Rust modules and
    /// (for `wow64` and `dual`) PE32 bridge headers under `OUT_DIR/winelib/`.
    ///
    /// # Panics
    ///
    /// Panics on invalid or duplicate module names, conflicting dynamic API
    /// names, overridden binding targets/outputs/modes, missing active-side
    /// bindings, or generation/I/O errors.
    #[track_caller]
    pub fn write(&self) {
        let (target, memory) = crate::configure();
        println!("cargo::rustc-check-cfg=cfg(winelib_app)");
        println!("cargo::rustc-cfg=winelib_app");
        let out = env::var_os("OUT_DIR").expect("app requires Cargo's OUT_DIR");
        self.generate(Path::new(&out), target, memory)
            .unwrap_or_else(|e| panic!("winelib-bindgen: {e}"));
    }

    fn generate(
        &self,
        out: &Path,
        target: &str,
        memory: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        validate_side("win64", &self.win64, false)?;
        validate_side("win32", &self.win32, true)?;
        let (need_win64, need_win32, paired_win32) = match target {
            "x86_64" => (true, false, false),
            "i386" => (false, true, false),
            "wow64" => (false, true, true),
            "dual" => (true, true, true),
            _ => return Err(format!("unsupported WINELIB_TARGET {target:?}").into()),
        };
        if need_win64 && self.win64.is_empty() {
            return Err("app requires at least one win64 binding".into());
        }
        if need_win32 && self.win32.is_empty() {
            return Err("app requires at least one win32 binding".into());
        }
        let dir = out.join("winelib");
        fs::create_dir_all(&dir)?;
        let mut rust = format!(
            "const _: () = assert!(::winelib::matches_selection({target:?}, {memory:?}));\n"
        );
        if need_win64 {
            rust.push_str(
                r#"#[allow(unused_imports, dead_code)]
pub mod win64 {
    pub use ::winelib::native_callback as callback;
    pub use ::winelib::native as mem;
    pub const IS_WIN64: bool = true;
    pub const IS_WIN32: bool = false;
    pub const POINTER_WIDTH: usize = 64;
    pub use ::winelib::__winelib_keep as on_win64;
    pub use ::winelib::__winelib_drop as on_win32;
    pub use ::winelib::__winelib_select_win64 as select_abi;
"#,
            );
            for (slot, (name, binding)) in self.win64.iter().enumerate() {
                binding
                    .clone()
                    .target(Target::X86_64)
                    .output(dir.join(format!("win64_{slot}.rs")))
                    .generate(None, Some((target, memory)))?;
                writeln!(
                    rust,
                    r#"    #[allow(dead_code, non_camel_case_types, non_snake_case, non_upper_case_globals, clippy::upper_case_acronyms, clippy::type_complexity)]
    pub mod {name} {{ include!("winelib/win64_{slot}.rs"); }}"#
                )?;
            }
            rust.push_str("}\n");
        }
        if need_win32 && !paired_win32 {
            rust.push_str(
                r#"#[allow(unused_imports, dead_code)]
pub mod win32 {
    pub use ::winelib::native_callback as callback;
    pub use ::winelib::native as mem;
    pub const IS_WIN64: bool = false;
    pub const IS_WIN32: bool = true;
    pub const POINTER_WIDTH: usize = 32;
    pub use ::winelib::__winelib_drop as on_win64;
    pub use ::winelib::__winelib_keep as on_win32;
    pub use ::winelib::__winelib_select_win32 as select_abi;
"#,
            );
            for (slot, (name, binding)) in self.win32.iter().enumerate() {
                binding
                    .clone()
                    .target(Target::I386)
                    .output(dir.join(format!("win32_{slot}.rs")))
                    .generate(None, Some((target, memory)))?;
                writeln!(
                    rust,
                    r#"    #[allow(dead_code, non_camel_case_types, non_snake_case, non_upper_case_globals, clippy::upper_case_acronyms, clippy::type_complexity)]
    pub mod {name} {{ include!("winelib/win32_{slot}.rs"); }}"#
                )?;
            }
            rust.push_str("}\n");
        }
        if need_win32 && paired_win32 {
            rust.push_str(
                r#"#[allow(unused_imports, dead_code)]
pub mod win32 {
    pub use ::winelib::wow64_callback as callback;
    pub use ::winelib::wow64 as mem;
    pub const IS_WIN64: bool = false;
    pub const IS_WIN32: bool = true;
    pub const POINTER_WIDTH: usize = 32;
    pub use ::winelib::__winelib_drop as on_win64;
    pub use ::winelib::__winelib_keep as on_win32;
    pub use ::winelib::__winelib_select_win32 as select_abi;
"#,
            );
            let mut body = String::new();
            let (tag, count) = generate_paired(&dir, &self.win32, "    ", &mut body)?;
            rust.push_str(&body);
            rust.push_str("}\n");
            writeln!(
                rust,
                "#[allow(dead_code)]\nconst __WINELIB_TAG: u32 = {tag};\n#[allow(dead_code)]\nconst __WINELIB_COUNT: u32 = {count};"
            )?;
        }
        write_changed(&out.join("winelib.rs"), rust)?;
        Ok(())
    }
}

fn validate_side(
    side: &str,
    entries: &[(String, Bindgen)],
    check_unique_apis: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut names = BTreeSet::new();
    let mut apis = BTreeSet::new();
    for (name, binding) in entries {
        if !valid_name(name)
            || syn::parse_str::<syn::Ident>(name).is_err()
            || RESERVED_MODULES.contains(&name.as_str())
            || !names.insert(name)
        {
            return Err(format!("invalid or duplicate {side} module {name:?}").into());
        }
        if check_unique_apis {
            if let Some(api) = &binding.dynamic {
                if !apis.insert(api) {
                    return Err(format!("duplicate {side} API {api}").into());
                }
            }
        }
        if binding.standalone
            || binding.guest32
            || binding.target.is_some()
            || binding.output.is_some()
        {
            return Err("app sets its own mode, target and output".into());
        }
    }
    Ok(())
}

fn generate_paired(
    dir: &Path,
    entries: &[(String, Bindgen)],
    indent: &str,
    rust: &mut String,
) -> Result<(u32, u32), Box<dyn std::error::Error>> {
    let count = u32::try_from(entries.len())?;
    let mut header = String::new();
    let mut table = Vec::new();
    let mut pair = Pairing::default();
    for (slot, (name, binding)) in entries.iter().enumerate() {
        pair.slot = slot;
        binding
            .clone()
            .target(Target::X86_64)
            .output(dir.join(format!("slot{slot}.rs")))
            .generate(Some(&mut pair), None)?;
        writeln!(
            rust,
            r#"{indent}#[allow(dead_code, non_camel_case_types, non_snake_case, non_upper_case_globals, clippy::upper_case_acronyms, clippy::type_complexity)]
{indent}pub mod {name} {{ include!("winelib/slot{slot}.rs"); }}"#
        )?;
        let dispatch = if let Some(api) = &binding.dynamic {
            writeln!(header, "#include \"slot{slot}.pe32.h\"")?;
            format!("winelib_{api}_dispatch")
        } else {
            let dispatch = format!("winelib_system_dispatch_{slot}");
            writeln!(
                header,
                "#define winelib_wow64_dispatch {dispatch}\n#include \"slot{slot}.pe32.h\"\n#undef winelib_wow64_dispatch"
            )?;
            dispatch
        };
        table.push(format!("(uintptr_t){dispatch}"));
    }
    // Include ordering, ABI layouts, callbacks and export policy in the
    // pairing key. It detects accidental mixups, not malicious input.
    let tag = calls::tag(format!(
        "app-v3:worker-handshake:{rust}:{header}:{:?}",
        pair.keys
    ));
    writeln!(
        header,
        "#define WINELIB_BRIDGE_VERSION 3u\n#define WINELIB_TAG {tag}u\n#define WINELIB_COUNT {count}u\n#define WINELIB_DISPATCHERS {}",
        table.join(", ")
    )?;
    write_changed(&dir.join("bridge.h"), header)?;
    write_changed(
        &dir.join("bridge.libs"),
        pair.libraries.into_iter().collect::<String>(),
    )?;
    Ok((tag, count))
}

/// Select system and/or dynamic bindings for `#[winelib::main]`.
///
/// ```no_run
/// winelib_bindgen::wow64_app()
///     .bindings("windows", winelib_bindgen::builder().filter("GetCurrentThreadId"))
///     .write();
/// ```
pub fn wow64_app() -> Wow64App {
    Wow64App(Vec::new())
}

/// Paired Rust and MinGW bindings generated by the application build script.
pub struct Wow64App(Vec<(String, Bindgen)>);

impl Wow64App {
    /// Register a process-wide module. A system module must select at least
    /// one callable Win32 function, not just records. For layouts without
    /// calls use [`Bindgen::guest32`] separately. Dynamic DLL modules expose
    /// an owning type with a `load(path)` method.
    pub fn bindings(&mut self, module: &str, bindings: &Bindgen) -> &mut Self {
        self.0.push((module.to_owned(), bindings.clone()));
        self
    }

    /// Write `winelib.rs` plus the Rust modules, PE32 headers and library
    /// list under Cargo's `OUT_DIR`. The application entry attribute includes
    /// the Rust side; `cargo winelib` builds the matching PE32 side.
    ///
    /// # Panics
    ///
    /// Requires `WINELIB_TARGET=wow64` and at least one binding. Module names
    /// must be unique Rust identifiers, and loader names must be unique. Do
    /// not override a binding's target, output or mode. Generation and I/O
    /// errors also fail the build script.
    #[track_caller]
    pub fn write(&self) {
        let (target, memory) = crate::configure();
        assert_eq!(
            target, "wow64",
            "wow64_app requires WINELIB_TARGET=wow64 (use app() for dual)"
        );
        let out = env::var_os("OUT_DIR").expect("wow64_app requires Cargo's OUT_DIR");
        self.generate(Path::new(&out), memory)
            .unwrap_or_else(|e| panic!("winelib-bindgen: {e}"));
    }

    fn generate(&self, out: &Path, memory: &str) -> Result<(), Box<dyn std::error::Error>> {
        let count = u32::try_from(self.0.len())?;
        if count == 0 {
            return Err("wow64_app requires at least one binding".into());
        }
        let mut names = BTreeSet::new();
        let mut apis = BTreeSet::new();
        for (name, binding) in &self.0 {
            if !valid_name(name)
                || syn::parse_str::<syn::Ident>(name).is_err()
                || !names.insert(name)
            {
                return Err(format!("invalid or duplicate WoW64 module {name:?}").into());
            }
            if let Some(api) = &binding.dynamic {
                if !apis.insert(api) {
                    return Err(format!("duplicate WoW64 API {api}").into());
                }
            }
            if binding.standalone
                || binding.guest32
                || binding.target.is_some()
                || binding.output.is_some()
            {
                return Err("wow64_app sets its own mode, target and output".into());
            }
        }
        let dir = out.join("winelib");
        fs::create_dir_all(&dir)?;
        let mut rust = format!(
            "const _: () = assert!(::winelib::matches_selection(\"wow64\", {memory:?}));\n"
        );
        let (tag, count) = generate_paired(&dir, &self.0, "", &mut rust)?;
        writeln!(
            rust,
            "#[allow(dead_code)]\nconst __WINELIB_TAG: u32 = {tag};\n#[allow(dead_code)]\nconst __WINELIB_COUNT: u32 = {count};"
        )?;
        write_changed(&out.join("winelib.rs"), rust)?;
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Pairing {
    pub(super) slot: usize,
    libraries: BTreeSet<String>,
    keys: Vec<(u32, u32)>,
}

impl Pairing {
    pub(super) fn register(&mut self, pe: &calls::Pe, code: &str) {
        self.libraries
            .extend(pe.libraries.split_inclusive('\n').map(str::to_owned));
        self.keys.push((calls::tag(&pe.header), calls::tag(code)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder;

    #[test]
    fn reject_ambiguous_or_overridden_registrations() {
        let system = builder();
        let mut dynamic = builder();
        dynamic.dynamic_library_name("Sample");
        for (app, message) in [
            (&mut wow64_app(), "at least one"),
            (wow64_app().bindings("mod", &system), "invalid or duplicate"),
            (
                wow64_app().bindings("a", &system).bindings("a", &system),
                "duplicate WoW64 module",
            ),
            (
                wow64_app().bindings("a", &dynamic).bindings("b", &dynamic),
                "duplicate WoW64 API",
            ),
            (
                wow64_app().bindings("a", builder().output("elsewhere.rs")),
                "sets its own",
            ),
        ] {
            let error = app
                .generate(Path::new("unused"), "mixed")
                .unwrap_err()
                .to_string();
            assert!(error.contains(message), "{error}");
        }
    }

    #[test]
    fn app_enforces_per_side_uniqueness_and_reserved_names() {
        let mut sys = builder();
        sys.filter("GetCurrentThreadId");
        let mut dyn_api = builder();
        dyn_api.dynamic_library_name("Sample");

        for (a, target, expected) in [
            (app(), "dual", "at least one win64"),
            (
                {
                    let mut a = app();
                    a.win64_bindings("w", &sys);
                    a
                },
                "dual",
                "at least one win32",
            ),
            (
                {
                    let mut a = app();
                    a.bindings("w", &sys).win64_bindings("w", &sys);
                    a
                },
                "dual",
                "invalid or duplicate win64 module",
            ),
            (
                {
                    let mut a = app();
                    a.win32_bindings("w", &sys).win32_bindings("w", &sys);
                    a
                },
                "dual",
                "invalid or duplicate win32 module",
            ),
            (
                {
                    let mut a = app();
                    a.bindings("callback", &sys);
                    a
                },
                "dual",
                "invalid or duplicate win64 module",
            ),
            (
                {
                    let mut a = app();
                    a.bindings("on_win64", &sys);
                    a
                },
                "dual",
                "invalid or duplicate win64 module",
            ),
            (
                {
                    let mut a = app();
                    a.win32_bindings("a", &dyn_api)
                        .win32_bindings("b", &dyn_api);
                    a
                },
                "dual",
                "duplicate win32 API",
            ),
            (
                {
                    let mut a = app();
                    a.bindings("w", builder().output("x.rs"));
                    a
                },
                "dual",
                "sets its own",
            ),
        ] {
            let error = a
                .generate(Path::new("unused"), target, "mixed")
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn app_generates_dual_and_single_target_trees_with_same_name_customization() {
        let root = env::temp_dir().join(format!("winelib-app-gen-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let mut b64 = builder();
        b64.filters(["GetCurrentThreadId", "GetSystemTime"]);
        let mut b32 = builder();
        b32.filter("GetCurrentThreadId");

        let dual_dir = root.join("dual");
        let mut dual = app();
        dual.win64_bindings("win", &b64)
            .win32_bindings("win", &b32)
            .bindings_with("extra", |abi, b| {
                b.filter("GetCurrentProcessId");
                if abi.is_win64() {
                    b.filter("GetTickCount64");
                }
            });
        dual.generate(&dual_dir, "dual", "mixed").unwrap();

        let winelib_rs = fs::read_to_string(dual_dir.join("winelib.rs")).unwrap();
        assert!(winelib_rs.contains(r#"matches_selection("dual", "mixed")"#));
        assert!(winelib_rs.contains("pub mod win64"));
        assert!(winelib_rs.contains("pub mod win32"));
        assert!(winelib_rs.contains("pub use ::winelib::native_callback as callback;"));
        assert!(winelib_rs.contains("pub use ::winelib::wow64_callback as callback;"));
        assert!(winelib_rs.contains("pub use ::winelib::__winelib_keep as on_win64;"));
        assert!(winelib_rs.contains("pub use ::winelib::__winelib_keep as on_win32;"));
        assert!(winelib_rs.contains("const __WINELIB_TAG: u32"));
        assert!(winelib_rs.contains("const __WINELIB_COUNT: u32 = 2;"));

        let win64_0 = fs::read_to_string(dual_dir.join("winelib/win64_0.rs")).unwrap();
        assert!(win64_0.contains("pub unsafe fn GetSystemTime"));
        assert!(win64_0.contains("::winelib::thread::require_native()"));
        let win64_1 = fs::read_to_string(dual_dir.join("winelib/win64_1.rs")).unwrap();
        assert!(win64_1.contains("pub unsafe fn GetTickCount64"));

        let slot0 = fs::read_to_string(dual_dir.join("winelib/slot0.rs")).unwrap();
        assert!(!slot0.contains("GetSystemTime"));
        assert!(slot0.contains("pub unsafe fn GetCurrentThreadId"));
        let slot1 = fs::read_to_string(dual_dir.join("winelib/slot1.rs")).unwrap();
        assert!(!slot1.contains("GetTickCount64"));
        assert!(slot1.contains("pub unsafe fn GetCurrentProcessId"));

        let bridge_h = fs::read_to_string(dual_dir.join("winelib/bridge.h")).unwrap();
        assert!(bridge_h.contains("WINELIB_COUNT 2u"));
        assert!(dual_dir.join("winelib/bridge.libs").exists());

        // Single-target x86_64 emits only win64 and no bridge.h.
        let x64_dir = root.join("x64");
        dual.generate(&x64_dir, "x86_64", "native").unwrap();
        let x64_rs = fs::read_to_string(x64_dir.join("winelib.rs")).unwrap();
        assert!(x64_rs.contains("pub mod win64"));
        assert!(!x64_rs.contains("pub mod win32"));
        assert!(!x64_dir.join("winelib/bridge.h").exists());

        // Single-target wow64 emits only win32 + bridge.h.
        let wow_dir = root.join("wow64");
        dual.generate(&wow_dir, "wow64", "mixed").unwrap();
        let wow_rs = fs::read_to_string(wow_dir.join("winelib.rs")).unwrap();
        assert!(!wow_rs.contains("pub mod win64"));
        assert!(wow_rs.contains("pub mod win32"));
        assert!(wow_dir.join("winelib/bridge.h").exists());

        // Single-target i386 emits only native win32 and no bridge.h.
        let i386_dir = root.join("i386");
        dual.generate(&i386_dir, "i386", "native").unwrap();
        let i386_rs = fs::read_to_string(i386_dir.join("winelib.rs")).unwrap();
        assert!(!i386_rs.contains("pub mod win64"));
        assert!(i386_rs.contains("pub mod win32"));
        assert!(i386_rs.contains("pub use ::winelib::native_callback as callback;"));
        assert!(!i386_dir.join("winelib/bridge.h").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
