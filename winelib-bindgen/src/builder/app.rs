//! One explicit registry per application. Never discover dispatchers by
//! enumerating OUT_DIR: Cargo keeps obsolete files across build script runs.
use super::{calls, valid_name, write_changed, Bindgen};
use crate::Target;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::{self, Write},
    fs, io,
    path::{Component, Path, PathBuf},
    sync::Mutex,
};

const RESERVED_MODULES: &[&str] = &[
    "callback",
    "mem",
    "IS_WIN64",
    "IS_WIN32",
    "IS_AARCH64",
    "POINTER_WIDTH",
    "TARGET",
    "MEMORY",
    "on_win64",
    "on_win32",
    "on_aarch64",
    "select_abi",
];

/// Windows ABI side targeted by [`App::bindings_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetAbi {
    /// 32-bit Windows (`i386` native or `wow64` / `dual` PE32 bridge).
    Win32,
    /// 64-bit x86-64 Windows (`x86_64` native, macOS PE64, or ARM64EC PE64).
    Win64,
    /// 64-bit pure ARM64 Windows (`aarch64` PE64 on Linux ARM64).
    Aarch64,
}

impl TargetAbi {
    /// Returns `true` for the 32-bit Windows ABI (`win32`).
    pub const fn is_win32(self) -> bool {
        matches!(self, Self::Win32)
    }

    /// Returns `true` for the 64-bit x86-64 Windows ABI (`win64`).
    pub const fn is_win64(self) -> bool {
        matches!(self, Self::Win64)
    }

    /// Returns `true` for the 64-bit pure ARM64 Windows ABI (`aarch64`).
    pub const fn is_aarch64(self) -> bool {
        matches!(self, Self::Aarch64)
    }
}

/// Select system and/or dynamic bindings for a single-target or `dual` application.
///
/// Generates `OUT_DIR/winelib.rs` with symmetric `win64`, `aarch64`, and/or
/// `win32` trees (and paired bridge headers under `OUT_DIR/winelib/` whenever a
/// bridged side is active). `#[winelib::main]` includes `OUT_DIR/winelib.rs`
/// automatically.
///
/// ```no_run
/// winelib_bindgen::app()
///     .bindings("windows", winelib_bindgen::builder().filter("GetCurrentThreadId"))
///     .write();
/// ```
pub fn app() -> App {
    App::default()
}

/// Unified application binding registry across `x86_64`, `aarch64`, `i386`, `wow64` and `dual`.
#[derive(Clone, Default)]
pub struct App {
    win64: Vec<(String, Bindgen)>,
    win32: Vec<(String, Bindgen)>,
    aarch64: Vec<(String, Bindgen)>,
}

impl App {
    /// Register `module` on every active ABI side (`win64`, `win32`, and `aarch64`).
    pub fn bindings(&mut self, module: &str, bindings: &Bindgen) -> &mut Self {
        self.win64_bindings(module, bindings);
        self.win32_bindings(module, bindings);
        self.aarch64_bindings(module, bindings)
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

    /// Register `module` on the pure ARM64 (`aarch64` / ARM64 `dual`) side only.
    pub fn aarch64_bindings(&mut self, module: &str, bindings: &Bindgen) -> &mut Self {
        self.aarch64.push((module.to_owned(), bindings.clone()));
        self
    }

    /// Register `module` on all ABI sides using one callback that receives a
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
        let mut aarch64 = Bindgen::default();
        configure(TargetAbi::Aarch64, &mut aarch64);
        self.win64.push((module.to_owned(), win64));
        self.win32.push((module.to_owned(), win32));
        self.aarch64.push((module.to_owned(), aarch64));
        self
    }

    /// Write `OUT_DIR/winelib.rs` plus the active side(s)' Rust modules and
    /// paired bridge headers under `OUT_DIR/winelib/`.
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
        let is_arm64 = super::is_linux_aarch64_target();
        let paired_win64 =
            matches!(target, "x86_64" | "dual") && (super::is_macos_pe64_target() || is_arm64);
        let paired_aarch64 = matches!(target, "aarch64" | "dual") && is_arm64;
        self.generate_for_host(
            Path::new(&out),
            target,
            memory,
            paired_win64,
            paired_aarch64,
            is_arm64,
        )
        .unwrap_or_else(|e| panic!("winelib-bindgen: {e}"));
        if (target == "x86_64" && paired_win64) || (target == "aarch64" && paired_aarch64) {
            println!("cargo::rustc-cfg=winelib_pe64");
        }
    }

    #[cfg(test)]
    fn generate(
        &self,
        out: &Path,
        target: &str,
        memory: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.generate_for(out, target, memory, false)
    }

    #[cfg(test)]
    fn generate_for(
        &self,
        out: &Path,
        target: &str,
        memory: &str,
        paired_win64: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.generate_for_host(out, target, memory, paired_win64, false, false)
    }

    fn generate_for_host(
        &self,
        out: &Path,
        target: &str,
        memory: &str,
        paired_win64: bool,
        paired_aarch64: bool,
        use_low_mem: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if paired_win64 && !matches!(target, "x86_64" | "dual") {
            return Err("paired Win64 app requires WINELIB_TARGET=x86_64 or dual".into());
        }
        if paired_aarch64 && !matches!(target, "aarch64" | "dual") {
            return Err("paired AArch64 app requires WINELIB_TARGET=aarch64 or dual".into());
        }
        validate_side("win64", &self.win64, paired_win64)?;
        validate_side("win32", &self.win32, true)?;
        validate_side("aarch64", &self.aarch64, paired_aarch64)?;
        let (need_win64, need_aarch64, need_win32, paired_win32) = match target {
            "x86_64" => (true, false, false, false),
            "aarch64" => (false, true, false, false),
            "i386" => (false, false, true, false),
            "wow64" => (false, false, true, true),
            "dual" => (true, paired_aarch64, true, true),
            _ => return Err(format!("unsupported WINELIB_TARGET {target:?}").into()),
        };
        if need_win64 && self.win64.is_empty() {
            return Err("app requires at least one win64 binding".into());
        }
        if need_aarch64 && self.aarch64.is_empty() {
            return Err("app requires at least one aarch64 binding".into());
        }
        if need_win32 && self.win32.is_empty() {
            return Err("app requires at least one win32 binding".into());
        }
        let dir = out.join("winelib");
        fs::create_dir_all(&dir)?;
        let mut rust = format!(
            "const _: () = assert!(::winelib::matches_selection({target:?}, {memory:?}));\n"
        );
        let mem_mod = if use_low_mem { "wow64" } else { "native" };
        if need_win64 && !paired_win64 {
            rust.push_str(
                r#"#[allow(unused_imports, dead_code)]
pub mod win64 {
    pub use ::winelib::native_callback as callback;
    pub use ::winelib::native as mem;
    pub const IS_WIN64: bool = true;
    pub const IS_WIN32: bool = false;
    pub const IS_AARCH64: bool = false;
    pub const POINTER_WIDTH: usize = 64;
    pub const TARGET: &str = env!("WINELIB_APP_TARGET");
    pub const MEMORY: &str = env!("WINELIB_APP_MEMORY");
    pub use ::winelib::__winelib_keep as on_win64;
    pub use ::winelib::__winelib_drop as on_win32;
    pub use ::winelib::__winelib_drop as on_aarch64;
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
        if need_win64 && paired_win64 {
            let (bridge_dir, rel_prefix) = if target == "dual" {
                let d = dir.join("win64");
                fs::create_dir_all(&d)?;
                (d, "winelib/win64")
            } else {
                (dir.clone(), "winelib")
            };
            writeln!(
                rust,
                r#"#[allow(unused_imports, dead_code)]
pub mod win64 {{
    pub use ::winelib::pe64_callback as callback;
    pub use ::winelib::{mem_mod} as mem;
    pub const IS_WIN64: bool = true;
    pub const IS_WIN32: bool = false;
    pub const IS_AARCH64: bool = false;
    pub const POINTER_WIDTH: usize = 64;
    pub const TARGET: &str = env!("WINELIB_APP_TARGET");
    pub const MEMORY: &str = env!("WINELIB_APP_MEMORY");
    pub use ::winelib::__winelib_keep as on_win64;
    pub use ::winelib::__winelib_drop as on_win32;
    pub use ::winelib::__winelib_drop as on_aarch64;
    pub use ::winelib::__winelib_select_win64 as select_abi;"#
            )?;
            let mut body = String::new();
            let (tag, count) = generate_paired_with(
                &bridge_dir,
                rel_prefix,
                &self.win64,
                "    ",
                &mut body,
                crate::Paired::Pe64,
                Some(memory),
                use_low_mem,
            )?;
            rust.push_str(&body);
            rust.push_str("}\n");
            if target == "dual" {
                writeln!(
                    rust,
                    "#[allow(dead_code)]\nconst __WINELIB_WIN64_TAG: u32 = {tag};\n#[allow(dead_code)]\nconst __WINELIB_WIN64_COUNT: u32 = {count};"
                )?;
            } else {
                write_changed(&out.join("winelib_pe64.rs"), pe64_entry_file(tag, count))?;
            }
        }
        if need_aarch64 {
            let (bridge_dir, rel_prefix) = if target == "dual" {
                let d = dir.join("aarch64");
                fs::create_dir_all(&d)?;
                (d, "winelib/aarch64")
            } else {
                (dir.clone(), "winelib")
            };
            writeln!(
                rust,
                r#"#[allow(unused_imports, dead_code)]
pub mod aarch64 {{
    pub use ::winelib::aarch64_callback as callback;
    pub use ::winelib::{mem_mod} as mem;
    pub const IS_WIN64: bool = false;
    pub const IS_WIN32: bool = false;
    pub const IS_AARCH64: bool = true;
    pub const POINTER_WIDTH: usize = 64;
    pub const TARGET: &str = env!("WINELIB_APP_TARGET");
    pub const MEMORY: &str = env!("WINELIB_APP_MEMORY");
    pub use ::winelib::__winelib_drop as on_win64;
    pub use ::winelib::__winelib_drop as on_win32;
    pub use ::winelib::__winelib_keep as on_aarch64;
    pub use ::winelib::__winelib_select_aarch64 as select_abi;"#
            )?;
            let mut body = String::new();
            let (tag, count) = generate_paired_with(
                &bridge_dir,
                rel_prefix,
                &self.aarch64,
                "    ",
                &mut body,
                crate::Paired::Pe64Aarch64,
                Some(memory),
                use_low_mem,
            )?;
            rust.push_str(&body);
            rust.push_str("}\n");
            if target == "dual" {
                writeln!(
                    rust,
                    "#[allow(dead_code)]\nconst __WINELIB_AARCH64_TAG: u32 = {tag};\n#[allow(dead_code)]\nconst __WINELIB_AARCH64_COUNT: u32 = {count};"
                )?;
            } else {
                write_changed(&out.join("winelib_pe64.rs"), pe64_entry_file(tag, count))?;
            }
        }
        if need_win32 && !paired_win32 {
            rust.push_str(
                r#"#[allow(unused_imports, dead_code)]
pub mod win32 {
    pub use ::winelib::native_callback as callback;
    pub use ::winelib::native as mem;
    pub const IS_WIN64: bool = false;
    pub const IS_WIN32: bool = true;
    pub const IS_AARCH64: bool = false;
    pub const POINTER_WIDTH: usize = 32;
    pub const TARGET: &str = env!("WINELIB_APP_TARGET");
    pub const MEMORY: &str = env!("WINELIB_APP_MEMORY");
    pub use ::winelib::__winelib_drop as on_win64;
    pub use ::winelib::__winelib_keep as on_win32;
    pub use ::winelib::__winelib_drop as on_aarch64;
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
    pub const IS_AARCH64: bool = false;
    pub const POINTER_WIDTH: usize = 32;
    pub const TARGET: &str = env!("WINELIB_APP_TARGET");
    pub const MEMORY: &str = env!("WINELIB_APP_MEMORY");
    pub use ::winelib::__winelib_drop as on_win64;
    pub use ::winelib::__winelib_keep as on_win32;
    pub use ::winelib::__winelib_drop as on_aarch64;
    pub use ::winelib::__winelib_select_win32 as select_abi;
"#,
            );
            let mut body = String::new();
            let (tag, count) = generate_paired_with(
                &dir,
                "winelib",
                &self.win32,
                "    ",
                &mut body,
                crate::Paired::Pe32,
                None,
                true,
            )?;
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

fn bridge_ext(width: crate::Paired) -> &'static str {
    match width {
        crate::Paired::Pe32 => "pe32",
        crate::Paired::Pe64 | crate::Paired::Pe64Aarch64 => "pe64",
    }
}

fn push_bridge_slot(
    header: &mut String,
    table: &mut Vec<String>,
    slot: usize,
    dynamic: Option<&str>,
    ext: &str,
) -> fmt::Result {
    let dispatch = if let Some(api) = dynamic {
        writeln!(header, "#include \"slot{slot}.{ext}.h\"")?;
        format!("winelib_{api}_dispatch")
    } else {
        let dispatch = format!("winelib_system_dispatch_{slot}");
        writeln!(
            header,
            "#define winelib_wow64_dispatch {dispatch}\n#include \"slot{slot}.{ext}.h\"\n#undef winelib_wow64_dispatch"
        )?;
        dispatch
    };
    table.push(format!("(uintptr_t){dispatch}"));
    Ok(())
}

fn write_bridge_files(
    dir: &Path,
    mut header: String,
    version: u32,
    tag: u32,
    count: u32,
    table: &[String],
    libraries: &BTreeSet<String>,
) -> io::Result<bool> {
    writeln!(
        header,
        "#define WINELIB_BRIDGE_VERSION {version}u\n#define WINELIB_TAG {tag}u\n#define WINELIB_COUNT {count}u\n#define WINELIB_DISPATCHERS {}",
        table.join(", ")
    )
    .expect("string formatting cannot fail");
    let mut changed = write_changed(&dir.join("bridge.h"), header)?;
    let libs: String = libraries.iter().map(String::as_str).collect();
    changed |= write_changed(&dir.join("bridge.libs"), libs)?;
    Ok(changed)
}

fn pe64_entry_file(tag: u32, count: u32) -> String {
    format!(
        "#[allow(dead_code)]\nconst __WINELIB_TAG: u32 = {tag};\n#[allow(dead_code)]\nconst __WINELIB_COUNT: u32 = {count};\n"
    )
}

#[allow(clippy::too_many_arguments)]
fn generate_paired_with(
    dir: &Path,
    rel_prefix: &str,
    entries: &[(String, Bindgen)],
    indent: &str,
    rust: &mut String,
    width: crate::Paired,
    memory: Option<&str>,
    use_low_mem: bool,
) -> Result<(u32, u32), Box<dyn std::error::Error>> {
    let count = u32::try_from(entries.len())?;
    let ext = bridge_ext(width);
    let mut header = String::new();
    let mut table = Vec::new();
    let mut pair = Pairing {
        width,
        use_low_mem,
        ..Default::default()
    };
    let consumer = if use_low_mem && width.is_64() {
        Target::Aarch64
    } else {
        Target::X86_64
    };
    for (slot, (name, binding)) in entries.iter().enumerate() {
        pair.slot = slot;
        binding
            .clone()
            .target(consumer)
            .output(dir.join(format!("slot{slot}.rs")))
            .generate(Some(&mut pair), None)?;
        writeln!(
            rust,
            r#"{indent}#[allow(dead_code, non_camel_case_types, non_snake_case, non_upper_case_globals, clippy::upper_case_acronyms, clippy::type_complexity)]
{indent}pub mod {name} {{ include!("{rel_prefix}/slot{slot}.rs"); }}"#
        )?;
        push_bridge_slot(
            &mut header,
            &mut table,
            slot,
            binding.dynamic.as_deref(),
            ext,
        )?;
    }
    // Include ordering, ABI layouts, callbacks and export policy in the
    // pairing key. It detects accidental mixups, not malicious input.
    let (version, tag) = match width {
        crate::Paired::Pe32 => (
            3u32,
            calls::tag(format!(
                "app-v3:worker-handshake:{rust}:{header}:{:?}",
                pair.keys
            )),
        ),
        crate::Paired::Pe64 => (
            4u32,
            calls::tag(format!(
                "app-v4:{}:worker-handshake:{rust}:{header}:{:?}",
                memory.unwrap_or_default(),
                pair.keys
            )),
        ),
        crate::Paired::Pe64Aarch64 => (
            4u32,
            calls::tag(format!(
                "app-v4-aarch64:{}:worker-handshake:{rust}:{header}:{:?}",
                memory.unwrap_or_default(),
                pair.keys
            )),
        ),
    };
    write_bridge_files(dir, header, version, tag, count, &table, &pair.libraries)?;
    Ok((tag, count))
}

static PE64_SESSION: Mutex<BTreeMap<PathBuf, Pe64Session>> = Mutex::new(BTreeMap::new());

#[derive(Default)]
struct Pe64Session {
    slots: Vec<Pe64Slot>,
}

struct Pe64Slot {
    output: PathBuf,
    dynamic: Option<String>,
    libraries: BTreeSet<String>,
    header_key: u32,
    code_key: u32,
}

fn normalize_path(path: &Path) -> io::Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    let mut out = PathBuf::new();
    for component in abs.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

pub(super) fn write_pe64_builder(
    binding: &Bindgen,
    backend: &str,
    memory: &str,
    width: crate::Paired,
    use_low_mem: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let output_raw = match &binding.output {
        Some(path) => path.clone(),
        None => PathBuf::from(env::var_os("OUT_DIR").ok_or("set OUT_DIR or call .output()")?)
            .join("bindings.rs"),
    };
    let output_key = normalize_path(&output_raw)?;
    let out_root = match env::var_os("OUT_DIR") {
        Some(out) => normalize_path(Path::new(&out))?,
        None => output_key
            .parent()
            .ok_or("output path requires a parent directory")?
            .to_path_buf(),
    };
    write_pe64_builder_with(
        binding,
        &out_root,
        &output_key,
        backend,
        memory,
        width,
        use_low_mem,
    )
}

fn write_pe64_builder_with(
    binding: &Bindgen,
    out_root: &Path,
    output_key: &Path,
    backend: &str,
    memory: &str,
    width: crate::Paired,
    use_low_mem: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut sessions = PE64_SESSION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let existing = sessions.get(out_root);
    let existing_idx =
        existing.and_then(|s| s.slots.iter().position(|slot| slot.output == output_key));
    let slot = existing_idx.unwrap_or_else(|| existing.map_or(0, |s| s.slots.len()));
    if let Some(api) = &binding.dynamic {
        if let Some(session) = existing {
            if session
                .slots
                .iter()
                .enumerate()
                .any(|(i, s)| Some(i) != existing_idx && s.dynamic.as_deref() == Some(api.as_str()))
            {
                return Err(format!("duplicate win64 API {api}").into());
            }
        }
    }
    let dir = out_root.join("winelib");
    let mut pairing = Pairing {
        slot,
        width,
        use_low_mem,
        header_path: Some(dir.join(format!("slot{slot}.rs"))),
        ..Default::default()
    };
    let mut changed = binding.generate(Some(&mut pairing), Some((backend, memory)))?;
    let (header_key, code_key) = pairing.keys.pop().ok_or("missing PE64 pairing key")?;
    let entry = Pe64Slot {
        output: output_key.to_path_buf(),
        dynamic: binding.dynamic.clone(),
        libraries: pairing.libraries,
        header_key,
        code_key,
    };
    let session = sessions.entry(out_root.to_path_buf()).or_default();
    if let Some(idx) = existing_idx {
        session.slots[idx] = entry;
    } else {
        session.slots.push(entry);
    }
    let count = u32::try_from(session.slots.len())?;
    let mut header = String::new();
    let mut table = Vec::with_capacity(session.slots.len());
    let mut libraries = BTreeSet::new();
    let mut slot_keys = Vec::with_capacity(session.slots.len());
    for (idx, item) in session.slots.iter().enumerate() {
        libraries.extend(item.libraries.iter().cloned());
        slot_keys.push((&item.output, item.header_key, item.code_key));
        push_bridge_slot(
            &mut header,
            &mut table,
            idx,
            item.dynamic.as_deref(),
            "pe64",
        )?;
    }
    let tag_kind = match width {
        crate::Paired::Pe64Aarch64 => "builder-v4-aarch64",
        _ => "builder-v4",
    };
    let tag = calls::tag(format!("{tag_kind}:{memory}:{header}:{slot_keys:?}"));
    changed |= write_bridge_files(&dir, header, 4, tag, count, &table, &libraries)?;
    changed |= write_changed(
        &out_root.join("winelib_pe64.rs"),
        pe64_entry_file(tag, count),
    )?;
    Ok(changed)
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
        let (tag, count) = generate_paired_with(
            &dir,
            "winelib",
            &self.0,
            "",
            &mut rust,
            crate::Paired::Pe32,
            None,
            true,
        )?;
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
    pub(super) width: crate::Paired,
    pub(super) use_low_mem: bool,
    pub(super) header_path: Option<PathBuf>,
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

    #[test]
    fn app_generates_pe64_win64_tree_and_validates_duplicate_apis() {
        let root = env::temp_dir().join(format!("winelib-pe64-app-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);

        let mut sys = builder();
        sys.filters(["GetCurrentThreadId", "GetTickCount64"]).com(
            "objectarray.h",
            "IObjectArray",
            |i| i.s_ok(&["GetCount"]).implement(),
        );
        let mut dyn_api = builder();
        dyn_api
            .abi(
                r#"pub type Scale = unsafe extern "system" fn(i32, i32) -> i32;
                   pub mod exports { pub use super::Scale as scale; }"#,
            )
            .dynamic_library_name("Sample");

        let dup_err = app()
            .win64_bindings("a", &dyn_api)
            .win64_bindings("b", &dyn_api)
            .generate_for(&root.join("dup"), "x86_64", "native", true)
            .unwrap_err()
            .to_string();
        assert!(dup_err.contains("duplicate win64 API Sample"), "{dup_err}");

        let pe64_dir = root.join("pe64");
        app()
            .win64_bindings("win", &sys)
            .win64_bindings("sample", &dyn_api)
            .generate_for(&pe64_dir, "x86_64", "native", true)
            .unwrap();

        let winelib_rs = fs::read_to_string(pe64_dir.join("winelib.rs")).unwrap();
        assert!(winelib_rs.contains(r#"matches_selection("x86_64", "native")"#));
        assert!(winelib_rs.contains("pub mod win64"));
        assert!(winelib_rs.contains("pub use ::winelib::pe64_callback as callback;"));
        assert!(winelib_rs.contains("pub use ::winelib::native as mem;"));
        assert!(winelib_rs.contains("pub mod win"));
        assert!(winelib_rs.contains("pub mod sample"));
        assert!(!winelib_rs.contains("__WINELIB_TAG"));
        assert!(!winelib_rs.contains("__WINELIB_COUNT"));

        let pe64_rs = fs::read_to_string(pe64_dir.join("winelib_pe64.rs")).unwrap();
        assert!(pe64_rs.contains("const __WINELIB_TAG: u32 ="));
        assert!(pe64_rs.contains("const __WINELIB_COUNT: u32 = 2;"));

        let bridge_h = fs::read_to_string(pe64_dir.join("winelib/bridge.h")).unwrap();
        assert!(bridge_h.contains("#define winelib_wow64_dispatch winelib_system_dispatch_0"));
        assert!(bridge_h.contains("#include \"slot0.pe64.h\""));
        assert!(bridge_h.contains("#include \"slot1.pe64.h\""));
        assert!(bridge_h.contains("#define WINELIB_BRIDGE_VERSION 4u"));
        assert!(bridge_h.contains("#define WINELIB_COUNT 2u"));
        assert!(bridge_h
            .contains("(uintptr_t)winelib_system_dispatch_0, (uintptr_t)winelib_Sample_dispatch"));
        assert_eq!(
            fs::read_to_string(pe64_dir.join("winelib/bridge.libs")).unwrap(),
            "-lkernel32\n"
        );
        let slot0_rs = fs::read_to_string(pe64_dir.join("winelib/slot0.rs")).unwrap();
        assert!(slot0_rs.contains("pub use ::winelib::native as mem;"));
        assert!(!slot0_rs.contains("matches_selection"));
        assert!(pe64_dir.join("winelib/slot0.pe64.h").exists());
        assert!(pe64_dir.join("winelib/slot1.pe64.h").exists());

        // Linux ARM64 3-way dual emits isolated win32, win64, and aarch64 bridges
        // and routes mem to ::winelib::wow64 on every side.
        let arm64_dual = root.join("arm64-dual");
        app()
            .bindings("win", &sys)
            .bindings("sample", &dyn_api)
            .generate_for_host(&arm64_dual, "dual", "mixed", true, true, true)
            .unwrap();
        let arm64_rs = fs::read_to_string(arm64_dual.join("winelib.rs")).unwrap();
        assert!(arm64_rs.contains("pub mod win64"));
        assert!(arm64_rs.contains("pub mod aarch64"));
        assert!(arm64_rs.contains("pub mod win32"));
        assert!(arm64_rs.contains("pub use ::winelib::pe64_callback as callback;"));
        assert!(arm64_rs.contains("pub use ::winelib::aarch64_callback as callback;"));
        assert!(arm64_rs.contains("pub use ::winelib::wow64_callback as callback;"));
        assert!(arm64_rs.contains("const __WINELIB_WIN64_TAG: u32 ="));
        assert!(arm64_rs.contains("const __WINELIB_AARCH64_TAG: u32 ="));
        assert!(arm64_rs.contains("const __WINELIB_TAG: u32 ="));
        assert!(arm64_dual.join("winelib/bridge.h").exists());
        assert!(arm64_dual.join("winelib/win64/bridge.h").exists());
        assert!(arm64_dual.join("winelib/aarch64/bridge.h").exists());
        let aarch64_slot = fs::read_to_string(arm64_dual.join("winelib/aarch64/slot0.rs")).unwrap();
        assert!(aarch64_slot.contains("pub use ::winelib::wow64 as mem;"));
        assert!(aarch64_slot.contains("::winelib::thread::require_aarch64();"));
        for slot in [slot0_rs, aarch64_slot] {
            assert!(slot.contains("fn GetCount(&self) -> Result<u32>"));
            assert!(slot.contains("fn __com_IObjectArray_GetAt("));
            assert!(!slot.contains("fn IObjectArray_GetAt("));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn macos_dual_app_generates_pe64_and_pe32_bridges() {
        if env::var_os("WINELIB_MACOS_DUAL_APP_CHILD").is_some() {
            let mut b64 = builder();
            b64.filters(["GetCurrentThreadId", "GetCurrentProcessId"]);
            let mut b32 = builder();
            b32.filter("GetCurrentThreadId");
            app()
                .win64_bindings("win", &b64)
                .win32_bindings("win", &b32)
                .write();
            return;
        }
        let dir = env::temp_dir().join(format!("winelib-macos-dual-app-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let output = std::process::Command::new(env::current_exe().unwrap())
            .args([
                "--nocapture",
                "--exact",
                "builder::app::tests::macos_dual_app_generates_pe64_and_pe32_bridges",
            ])
            .env("WINELIB_MACOS_DUAL_APP_CHILD", "1")
            .env("OUT_DIR", &dir)
            .env("TARGET", "x86_64-apple-darwin")
            .env("WINELIB_TARGET", "dual")
            .env_remove("WINELIB_MEMORY")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("cargo::rustc-cfg=winelib_app"), "{stdout}");
        assert!(
            !stdout.contains("cargo::rustc-cfg=winelib_pe64"),
            "{stdout}"
        );
        assert!(
            stdout.contains("cargo::rustc-cfg=winelib_target=\"dual\""),
            "{stdout}"
        );
        assert!(
            stdout.contains("cargo::rustc-cfg=winelib_memory=\"mixed\""),
            "{stdout}"
        );

        let winelib_rs = fs::read_to_string(dir.join("winelib.rs")).unwrap();
        assert!(winelib_rs.contains(r#"matches_selection("dual", "mixed")"#));
        assert!(winelib_rs.contains("pub mod win64"));
        assert!(winelib_rs.contains("pub mod win32"));
        assert!(!winelib_rs.contains("pub mod aarch64"));
        assert!(winelib_rs.contains("pub use ::winelib::pe64_callback as callback;"));
        assert!(winelib_rs.contains("pub use ::winelib::native as mem;"));
        assert!(winelib_rs.contains("pub use ::winelib::wow64_callback as callback;"));
        assert!(winelib_rs.contains("pub use ::winelib::wow64 as mem;"));
        assert!(winelib_rs.contains("const __WINELIB_WIN64_TAG: u32 ="));
        assert!(winelib_rs.contains("const __WINELIB_WIN64_COUNT: u32 = 1;"));
        assert!(winelib_rs.contains("const __WINELIB_TAG: u32 ="));
        assert!(winelib_rs.contains("const __WINELIB_COUNT: u32 = 1;"));

        let pe64_h = fs::read_to_string(dir.join("winelib/win64/bridge.h")).unwrap();
        assert!(pe64_h.contains("#define WINELIB_BRIDGE_VERSION 4u"));
        let pe32_h = fs::read_to_string(dir.join("winelib/bridge.h")).unwrap();
        assert!(pe32_h.contains("#define WINELIB_BRIDGE_VERSION 3u"));
        assert!(dir.join("winelib/win64/slot0.pe64.h").exists());
        assert!(dir.join("winelib/win64/slot0.rs").exists());
        assert!(dir.join("winelib/slot0.pe32.h").exists());
        assert!(dir.join("winelib/slot0.rs").exists());
        assert!(!dir.join("winelib_pe64.rs").exists());
        assert!(!dir.join("winelib/aarch64").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pe64_builder_aggregates_slots_and_is_idempotent() {
        if let Ok(dir_str) = env::var("WINELIB_PE64_BUILDER_CHILD") {
            let dir = Path::new(&dir_str);
            let abi = r#"
                pub type Scale = unsafe extern "system" fn(i32, i32) -> i32;
                pub mod exports {
                    pub use super::Scale as scale_v1;
                    pub use super::Scale as scale_v2;
                }
            "#;
            let mut sample = builder();
            sample
                .abi(abi)
                .dynamic_library_name("Sample")
                .optional("scale_v1")
                .optional("scale_v2");
            assert!(sample.write());

            let mut windows = builder();
            windows
                .filters(["GetCurrentThreadId", "GetLastError"])
                .output(dir.join("windows.rs"));
            assert!(windows.write());

            let mut strict = builder();
            strict
                .abi(abi)
                .dynamic_library_name("Strict")
                .filter("scale_v2")
                .output(dir.join("strict.rs"));
            assert!(strict.write());

            assert_eq!(
                fs::read(dir.join("bindings.winmd")).unwrap(),
                fs::read(dir.join("strict.winmd")).unwrap(),
            );

            // Rewriting the first builder keeps its slot and returns false.
            assert!(!sample.write());

            // A duplicate dynamic API at another output fails before mutating bridge files.
            let before_h = fs::read_to_string(dir.join("winelib/bridge.h")).unwrap();
            let before_pe64 = fs::read_to_string(dir.join("winelib_pe64.rs")).unwrap();
            let dup_out = dir.join("dup.rs");
            let mut dup = builder();
            dup.abi(abi).dynamic_library_name("Sample").output(&dup_out);
            let err = dup.try_write().unwrap_err().to_string();
            assert!(err.contains("duplicate win64 API Sample"), "{err}");
            assert!(!dup_out.exists());
            assert_eq!(
                fs::read_to_string(dir.join("winelib/bridge.h")).unwrap(),
                before_h
            );
            assert_eq!(
                fs::read_to_string(dir.join("winelib_pe64.rs")).unwrap(),
                before_pe64
            );
            return;
        }

        let dir = env::temp_dir().join(format!("winelib-pe64-builder-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();

        let output = std::process::Command::new(env::current_exe().unwrap())
            .args([
                "--nocapture",
                "--exact",
                "builder::app::tests::pe64_builder_aggregates_slots_and_is_idempotent",
            ])
            .env("WINELIB_PE64_BUILDER_CHILD", &dir)
            .env("OUT_DIR", &dir)
            .env("TARGET", "x86_64-apple-darwin")
            .env("WINELIB_TARGET", "x86_64")
            .env_remove("WINELIB_MEMORY")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("1 passed"), "{stdout}");
        assert!(stdout.contains("cargo::rustc-cfg=winelib_pe64"), "{stdout}");

        let bridge_h = fs::read_to_string(dir.join("winelib/bridge.h")).unwrap();
        assert!(bridge_h.contains("#define WINELIB_BRIDGE_VERSION 4u"));
        assert!(bridge_h.contains("#define WINELIB_COUNT 3u"));
        assert!(bridge_h.contains(
            "(uintptr_t)winelib_Sample_dispatch, (uintptr_t)winelib_system_dispatch_1, (uintptr_t)winelib_Strict_dispatch"
        ));
        assert_eq!(
            fs::read_to_string(dir.join("winelib/bridge.libs")).unwrap(),
            "-lkernel32\n"
        );
        let pe64_rs = fs::read_to_string(dir.join("winelib_pe64.rs")).unwrap();
        assert!(pe64_rs.contains("const __WINELIB_COUNT: u32 = 3;"));
        let bindings = fs::read_to_string(dir.join("bindings.rs")).unwrap();
        assert!(bindings.contains(r#"matches_selection("x86_64", "native")"#));
        assert!(!bindings.contains("pub fn close("));
        assert!(!bindings.contains("allow(dead_code)"));
        assert!(dir.join("windows.rs").exists());
        assert!(dir.join("strict.rs").exists());
        assert!(dir.join("winelib/slot0.pe64.h").exists());
        assert!(dir.join("winelib/slot1.pe64.h").exists());
        assert!(dir.join("winelib/slot2.pe64.h").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
