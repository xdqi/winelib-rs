//! Resolve the development configuration with Cargo, not a second TOML loader.
use crate::{output, Result};
use serde_json::Value;
use std::{
    env, fs,
    os::unix::{fs::DirBuilderExt, process::CommandExt},
    path::Path,
    process::Command,
};
use winelib_bindgen::{
    selection::{pointer_width, resolve},
    Target,
};

const PROBE: &str = "CARGO_WINELIB_CONFIG_PROBE";
const TARGET: &str = "WINELIB_TARGET";
const MEMORY: &str = "WINELIB_MEMORY";

#[cfg(target_os = "macos")]
const DEFAULT_HOST_TARGET: Option<&str> = Some("x86_64-apple-darwin");
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const DEFAULT_HOST_TARGET: Option<&str> = Some("aarch64-unknown-linux-gnu");
#[cfg(all(target_os = "linux", target_arch = "x86"))]
const DEFAULT_HOST_TARGET: Option<&str> = Some("i686-unknown-linux-gnu");
#[cfg(not(any(
    target_os = "macos",
    target_arch = "x86",
    all(target_os = "linux", target_arch = "aarch64")
)))]
const DEFAULT_HOST_TARGET: Option<&str> = None;

pub fn normalize_host_target(host: Option<&str>) -> Result<Option<&'static str>> {
    match host {
        None => Ok(DEFAULT_HOST_TARGET),
        Some("aarch64" | "aarch64-unknown-linux-gnu") => Ok(Some("aarch64-unknown-linux-gnu")),
        Some("x86_64" | "x86_64-unknown-linux-gnu") => Ok(Some("x86_64-unknown-linux-gnu")),
        Some("i686" | "i686-unknown-linux-gnu") => Ok(Some("i686-unknown-linux-gnu")),
        Some("x86_64-apple-darwin") => Ok(Some("x86_64-apple-darwin")),
        Some(other) => Err(format!(
            "unsupported --target {other:?}; expected x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu, i686-unknown-linux-gnu or x86_64-apple-darwin"
        )
        .into()),
    }
}

fn input(key: &str) -> Result<Option<String>> {
    env::var_os(key)
        .map(|v| {
            v.into_string()
                .map_err(|_| format!("invalid UTF-8 in {key}").into())
        })
        .transpose()
}

// Stable Cargo does not have `cargo config get`. Its rustc version/target
// probes during metadata resolution do receive the merged Cargo environment.
// Never install this wrapper on the build itself or dump unrelated variables.
pub fn probe() -> Result<()> {
    if let Some(path) = env::var_os(PROBE) {
        fs::write(path, serde_json::to_vec(&[input(TARGET)?, input(MEMORY)?])?)?;
        let mut args = env::args_os().skip(1);
        return Err(Command::new(args.next().ok_or("missing rustc")?)
            .args(args)
            .env_remove(PROBE)
            .exec()
            .into());
    }
    Ok(())
}

pub fn cargo(manifest: &Path) -> Result<Command> {
    let mut cargo = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cargo.current_dir(manifest.parent().ok_or("missing project directory")?);
    for key in ["CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR", "CARGO_HOME"] {
        if let Some(path) = env::var_os(key) {
            cargo.env(key, std::path::absolute(path)?);
        }
    }
    Ok(cargo)
}

#[derive(Debug, Clone, Copy)]
pub struct Selection {
    pub target: &'static str,
    pub memory: &'static str,
    pub laa: bool,
    pub host_target: Option<&'static str>,
}

impl Selection {
    pub fn discover(
        manifest: &Path,
        lock: &str,
        host_target: Option<&str>,
        target: Option<&str>,
        memory: Option<&str>,
        laa: Option<bool>,
    ) -> Result<(Self, Value)> {
        let host = normalize_host_target(host_target)?;
        // An explicit backend resets *both* inputs, even if the development
        // selection has the same target. Pass overrides to the probe so a
        // conflicting force=true cannot silently undo them in the real build.
        let (target, memory) = if target.is_some() {
            let (t, m) = resolve(host, target, memory)?;
            (Some(t.to_owned()), Some(m.to_owned()))
        } else {
            (input(TARGET)?, memory.map(str::to_owned).or(input(MEMORY)?))
        };
        let mut cmd = cargo(manifest)?;
        for (key, value) in [(TARGET, &target), (MEMORY, &memory)] {
            if let Some(value) = value {
                cmd.env(key, value);
            }
        }
        let dir = std::path::absolute(env::temp_dir())?.join(format!(
            "winelib-config-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        let path = dir.join("selection");
        cmd.args(["metadata", "--format-version=1", lock, "--manifest-path"])
            .arg(manifest)
            .env("CARGO_CACHE_RUSTC_INFO", "0")
            .env("RUSTC_WRAPPER", env::current_exe()?)
            .env(PROBE, &path);
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let bytes = output(&mut cmd);
        let pair = fs::read(&path);
        fs::remove_dir_all(dir)?;
        let info = serde_json::from_slice(&bytes?)?;
        let [effective_target, effective_memory]: [Option<String>; 2] = serde_json::from_slice(
            &pair.map_err(|e| format!("could not determine Cargo's Winelib configuration: {e}"))?,
        )?;
        for (key, expected, actual) in [
            (TARGET, target, &effective_target),
            (MEMORY, memory, &effective_memory),
        ] {
            if expected.is_some() && expected != *actual {
                return Err(format!(
                    "conflicting Cargo override for {key}; use non-forced [env] defaults"
                )
                .into());
            }
        }
        Ok((
            Self::new_for_host(
                host,
                effective_target.as_deref(),
                effective_memory.as_deref(),
                laa,
            )?,
            info,
        ))
    }

    #[cfg(test)]
    fn new(target: Option<&str>, memory: Option<&str>, laa: Option<bool>) -> Result<Self> {
        Self::new_for_host(DEFAULT_HOST_TARGET, target, memory, laa)
    }

    pub(crate) fn new_for_host(
        host_target: Option<&'static str>,
        target: Option<&str>,
        memory: Option<&str>,
        laa: Option<bool>,
    ) -> Result<Self> {
        let (target, memory) = resolve(host_target, target, memory)?;
        let laa = match (target, memory, laa) {
            ("wow64" | "dual", "mixed", value) => value.unwrap_or(true),
            ("wow64" | "dual", "low31", Some(true)) | ("wow64" | "dual", "low32", Some(false)) => {
                return Err(
                    format!("large-address-aware flag conflicts with --memory {memory}").into(),
                );
            }
            ("wow64" | "dual", _, _) => memory == "low32",
            (_, _, Some(_)) => {
                return Err("large-address-aware switches require --abi wow64 or dual".into())
            }
            _ => false,
        };
        Ok(Self {
            target,
            memory,
            laa,
            host_target,
        })
    }

    pub fn is_dual(self) -> bool {
        self.target == "dual"
    }

    pub fn has_wow64(self) -> bool {
        matches!(self.target, "wow64" | "dual")
    }

    pub fn is_macos(self) -> bool {
        self.host_target == Some("x86_64-apple-darwin")
    }

    pub fn is_macos_pe64(self) -> bool {
        self.is_macos() && self.target == "x86_64"
    }

    pub fn is_macos_dual(self) -> bool {
        self.is_macos() && self.target == "dual"
    }

    pub fn is_linux_arm64(self) -> bool {
        self.host_target == Some("aarch64-unknown-linux-gnu")
    }

    pub fn is_arm64_pe64(self) -> bool {
        self.is_linux_arm64() && matches!(self.target, "x86_64" | "aarch64")
    }

    pub fn is_arm64_dual(self) -> bool {
        self.is_linux_arm64() && self.target == "dual"
    }

    pub fn is_pe64(self) -> bool {
        self.is_macos_pe64() || self.is_arm64_pe64()
    }

    pub fn has_pe64_unix(self) -> bool {
        self.is_pe64() || self.is_arm64_dual() || self.is_macos_dual()
    }

    pub fn is_cross(self) -> bool {
        let native_triple = if cfg!(target_os = "macos") {
            "x86_64-apple-darwin"
        } else if cfg!(target_arch = "aarch64") {
            "aarch64-unknown-linux-gnu"
        } else if cfg!(target_arch = "x86") {
            "i686-unknown-linux-gnu"
        } else {
            "x86_64-unknown-linux-gnu"
        };
        match self.host_target {
            Some(t) => {
                t != native_triple
                    && !(native_triple == "x86_64-unknown-linux-gnu"
                        && t == "i686-unknown-linux-gnu")
            }
            None => false,
        }
    }

    pub fn arch(self) -> Target {
        if self.is_linux_arm64() {
            Target::Aarch64
        } else if self.target == "i386" {
            Target::I386
        } else {
            Target::X86_64
        }
    }

    pub fn unix_arch_dir(self) -> &'static str {
        match self.arch() {
            Target::I386 => "i386-unix",
            Target::X86_64 => "x86_64-unix",
            Target::Aarch64 => "aarch64-unix",
        }
    }

    pub fn rust_triple(self) -> &'static str {
        if self.is_macos() {
            "x86_64-apple-darwin"
        } else {
            self.arch().triple()
        }
    }

    pub fn host_cc(self) -> String {
        if self.is_linux_arm64() && self.is_cross() {
            env::var("CC_aarch64_unknown_linux_gnu")
                .or_else(|_| env::var("WINELIB_AARCH64_CC"))
                .unwrap_or_else(|_| "aarch64-linux-gnu-gcc".into())
        } else {
            "cc".into()
        }
    }

    pub fn host_nm(self) -> String {
        if self.is_linux_arm64() && self.is_cross() {
            env::var("WINELIB_AARCH64_NM").unwrap_or_else(|_| "aarch64-linux-gnu-nm".into())
        } else {
            "nm".into()
        }
    }

    pub fn base(self) -> Option<u64> {
        match self.memory {
            "low31" => Some(0x3100_0000),
            "low32" => Some(0xb100_0000),
            _ => None,
        }
    }

    pub fn configure(self, cmd: &mut Command) {
        cmd.env(TARGET, self.target).env(MEMORY, self.memory);
        if self.is_linux_arm64()
            && self.is_cross()
            && env::var_os("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER").is_none()
        {
            cmd.env(
                "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER",
                self.host_cc(),
            );
        }
    }

    pub fn marker(self) -> String {
        format!("__winelib_v3_{}_{}", self.target, self.memory)
    }

    pub fn check_artifact(self, file: &Path) -> Result<bool> {
        self.check_symbols(
            file,
            self.target == "wow64"
                || self.is_pe64()
                || self.is_arm64_dual()
                || self.is_macos_dual(),
            false,
        )
    }

    pub fn check_symbols(self, file: &Path, dynamic: bool, linked: bool) -> Result<bool> {
        let mut cmd = Command::new(self.host_nm());
        #[cfg(not(target_os = "macos"))]
        if dynamic {
            cmd.arg("-D");
        }
        #[cfg(target_os = "macos")]
        let _ = dynamic;
        let symbols =
            String::from_utf8(output(cmd.args(["-g", "-j", "--defined-only"]).arg(file))?)?;
        let lines: Vec<&str> = symbols
            .lines()
            .map(|line| {
                if self.is_macos() {
                    line.strip_prefix('_').unwrap_or(line)
                } else {
                    line
                }
            })
            .collect();
        let markers: Vec<_> = lines
            .iter()
            .copied()
            .filter(|name| {
                name.strip_prefix("__winelib_v")
                    .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
            })
            .collect();
        // A hand-written native main is still allowed for standalone bindings.
        if !(markers.is_empty() && self.memory == "native") && markers != [self.marker()] {
            return Err(format!("Winelib artifact mismatch: expected {}, found {markers:?}; rebuild with #[winelib::main]", self.marker()).into());
        }
        if self.has_wow64() && !lines.contains(&"__wine_unix_call_wow64_funcs") {
            return Err("missing WoW64 Unix table; use #[winelib::main]".into());
        }
        if self.has_pe64_unix() && !lines.contains(&"__wine_unix_call_funcs") {
            return Err("missing PE64 Unix table; use #[winelib::main]".into());
        }
        if self.is_dual() {
            if !lines.contains(&"winelib_dual_select") {
                return Err("missing dual selection entry; use #[winelib::main]".into());
            }
            // macOS dual has no native main: it exports the dual selector and
            // both paired Unix tables instead of winelib_rust_main.
            if !self.is_arm64_dual() && !self.is_macos_dual() {
                let rust_entry = if linked { "winelib_rust_main" } else { "main" };
                if !lines.contains(&rust_entry) {
                    return Err(format!(
                        "missing dual Rust entry {rust_entry}; use #[winelib::main]"
                    )
                    .into());
                }
            }
        } else if self.target != "wow64" && !self.is_pe64() && !lines.contains(&"main") {
            return Err("missing native main; use #[winelib::main]".into());
        }
        Ok(!markers.is_empty())
    }

    // Build-script cfgs are per package, including cached outputs. Reject a
    // partial or foreign selection anywhere in the application graph.
    pub fn check_cfgs(self, msg: &Value) -> Result<bool> {
        let cfgs = msg["cfgs"]
            .as_array()
            .ok_or("missing Cargo build-script cfgs")?;
        // A shared runtime advertises all the capabilities of the Rust target.
        // Only the application and its generated binding crates select a policy.
        let (target, memory) = if cfgs.iter().any(|v| v == "winelib_capabilities") {
            if self.target == "i386" {
                ("i386", "native")
            } else {
                ("dual", "mixed")
            }
        } else {
            (self.target, self.memory)
        };
        let expected = [
            ("winelib_target", target),
            ("winelib_memory", memory),
            ("winelib_pointer_width", pointer_width(target)),
        ];
        let mut count = 0;
        for (key, value) in expected {
            let mut matches = cfgs
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| s.split('=').next() == Some(key))
                .peekable();
            if matches.peek().is_some() {
                if !matches.all(|s| s == format!("{key}=\"{value}\"")) {
                    return Err(format!("conflicting {key} in {}", msg["package_id"]).into());
                }
                count += 1;
            }
        }
        if count != 0 && count != expected.len() {
            return Err(
                format!("incomplete Winelib configuration in {}", msg["package_id"]).into(),
            );
        }
        Ok(count != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_policy_and_laa_rules() {
        for memory in ["native", "low31", "low32"] {
            let sel = Selection::new(Some("x86_64"), Some(memory), None).unwrap();
            assert_eq!(sel.target, "x86_64");
            assert_eq!(sel.memory, memory);
            assert!(!sel.laa);
            assert!(!sel.has_wow64());
            assert_eq!(sel.is_macos_pe64(), cfg!(target_os = "macos"));
            for laa in [false, true] {
                assert!(Selection::new(Some("x86_64"), Some(memory), Some(laa)).is_err());
            }
        }
        let wow = Selection::new(Some("wow64"), Some("mixed"), Some(false)).unwrap();
        assert!(wow.has_wow64());
        assert!(!wow.laa);
        assert!(!wow.is_macos_pe64());
    }

    #[test]
    fn linux_arm64_selection_policy_and_triples() {
        let host = normalize_host_target(Some("aarch64-unknown-linux-gnu")).unwrap();
        let default = Selection::new_for_host(host, None, None, None).unwrap();
        assert_eq!(default.target, "x86_64");
        assert_eq!(default.memory, "mixed");
        assert!(default.is_linux_arm64());
        assert!(default.is_pe64());
        assert!(default.has_pe64_unix());
        assert_eq!(default.arch(), Target::Aarch64);
        assert_eq!(default.rust_triple(), "aarch64-unknown-linux-gnu");
        assert_eq!(default.unix_arch_dir(), "aarch64-unix");

        for target in ["x86_64", "aarch64", "wow64", "dual"] {
            let sel = Selection::new_for_host(host, Some(target), None, None).unwrap();
            assert_eq!(sel.memory, "mixed");
            assert_eq!(sel.has_wow64(), matches!(target, "wow64" | "dual"));
            assert_eq!(sel.is_pe64(), matches!(target, "x86_64" | "aarch64"));
            assert_eq!(
                sel.has_pe64_unix(),
                matches!(target, "x86_64" | "aarch64" | "dual")
            );
            assert_eq!(sel.is_arm64_dual(), target == "dual");
            assert!(Selection::new_for_host(host, Some(target), Some("native"), None).is_err());
        }
        assert!(Selection::new_for_host(host, Some("i386"), None, None).is_err());
        assert!(Selection::new_for_host(host, Some("aarch64"), Some("mixed"), Some(true)).is_err());
        let dual_low31 = Selection::new_for_host(host, Some("dual"), Some("low31"), None).unwrap();
        assert!(!dual_low31.laa);
        assert_eq!(dual_low31.base(), Some(0x3100_0000));
    }

    #[test]
    fn macos_dual_selection_policy_and_derived_values() {
        let host = normalize_host_target(Some("x86_64-apple-darwin")).unwrap();
        let mixed = Selection::new_for_host(host, Some("dual"), None, None).unwrap();
        assert_eq!((mixed.target, mixed.memory), ("dual", "mixed"));
        assert!(mixed.is_macos());
        assert!(mixed.is_macos_dual());
        assert!(!mixed.is_macos_pe64());
        assert!(mixed.is_dual());
        assert!(mixed.has_wow64());
        assert!(mixed.has_pe64_unix());
        assert!(mixed.laa);
        assert_eq!(mixed.base(), None);
        assert_eq!(mixed.marker(), "__winelib_v3_dual_mixed");
        assert_eq!(mixed.rust_triple(), "x86_64-apple-darwin");
        assert_eq!(mixed.unix_arch_dir(), "x86_64-unix");
        assert_eq!(mixed.arch(), Target::X86_64);
        assert_eq!(mixed.is_cross(), !cfg!(target_os = "macos"));

        let no_laa =
            Selection::new_for_host(host, Some("dual"), Some("mixed"), Some(false)).unwrap();
        assert!(!no_laa.laa);
        assert!(
            Selection::new_for_host(host, Some("dual"), Some("mixed"), Some(true))
                .unwrap()
                .laa
        );

        let low31 = Selection::new_for_host(host, Some("dual"), Some("low31"), None).unwrap();
        assert!(!low31.laa);
        assert_eq!(low31.base(), Some(0x3100_0000));
        assert_eq!(low31.marker(), "__winelib_v3_dual_low31");
        assert!(Selection::new_for_host(host, Some("dual"), Some("low31"), Some(true)).is_err());

        let low32 = Selection::new_for_host(host, Some("dual"), Some("low32"), None).unwrap();
        assert!(low32.laa);
        assert_eq!(low32.base(), Some(0xb100_0000));
        assert_eq!(low32.marker(), "__winelib_v3_dual_low32");
        assert!(Selection::new_for_host(host, Some("dual"), Some("low32"), Some(false)).is_err());

        assert!(Selection::new_for_host(host, Some("dual"), Some("native"), None).is_err());
        assert!(!Selection::new_for_host(host, Some("wow64"), None, None)
            .unwrap()
            .is_macos_dual());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_dual_symbol_validation_requires_both_tables_without_main() {
        let dir = env::temp_dir().join(format!("winelib-sel-dual-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let src = dir.join("bridge.c");
        let dylib = dir.join("libbridge.dylib");

        let host = normalize_host_target(Some("x86_64-apple-darwin")).unwrap();
        let sel = Selection::new_for_host(host, Some("dual"), Some("mixed"), None).unwrap();
        assert!(sel.is_macos_dual());

        let marker = sel.marker();
        let valid = format!(
            "int {marker} = 0;\n\
             int winelib_dual_select(int *c) {{ *c = 0; return 0; }}\n\
             void *const __wine_unix_call_funcs[3] = {{0}};\n\
             void *const __wine_unix_call_wow64_funcs[3] = {{0}};\n"
        );
        fs::write(&src, &valid).unwrap();
        let compile = || {
            let status = Command::new("cc")
                .args(["-arch", "x86_64", "-shared"])
                .arg(&src)
                .arg("-o")
                .arg(&dylib)
                .status()
                .unwrap();
            assert!(status.success());
        };
        compile();
        assert!(sel.check_artifact(&dylib).unwrap());

        fs::write(
            &src,
            format!(
                "int {marker} = 0;\n\
                 int winelib_dual_select(int *c) {{ *c = 0; return 0; }}\n\
                 void *const __wine_unix_call_funcs[3] = {{0}};\n"
            ),
        )
        .unwrap();
        compile();
        assert!(sel
            .check_artifact(&dylib)
            .unwrap_err()
            .to_string()
            .contains("missing WoW64 Unix table"));

        fs::write(
            &src,
            format!(
                "int {marker} = 0;\n\
                 int winelib_dual_select(int *c) {{ *c = 0; return 0; }}\n\
                 void *const __wine_unix_call_wow64_funcs[3] = {{0}};\n"
            ),
        )
        .unwrap();
        compile();
        assert!(sel
            .check_artifact(&dylib)
            .unwrap_err()
            .to_string()
            .contains("missing PE64 Unix table"));

        fs::write(
            &src,
            format!(
                "int {marker} = 0;\n\
                 void *const __wine_unix_call_funcs[3] = {{0}};\n\
                 void *const __wine_unix_call_wow64_funcs[3] = {{0}};\n"
            ),
        )
        .unwrap();
        compile();
        assert!(sel
            .check_artifact(&dylib)
            .unwrap_err()
            .to_string()
            .contains("missing dual selection entry"));

        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_pe64_symbol_validation_requires_unix_table_without_main() {
        let dir = env::temp_dir().join(format!("winelib-sel-sym-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let src = dir.join("bridge.c");
        let dylib = dir.join("libbridge.dylib");

        let sel = Selection::new(Some("x86_64"), Some("native"), None).unwrap();
        assert!(sel.is_macos_pe64());

        // Valid PE64 Unix bridge module: marker + __wine_unix_call_funcs, no `main`.
        let marker = sel.marker();
        fs::write(
            &src,
            format!("int {marker} = 0;\nvoid *const __wine_unix_call_funcs[3] = {{0}};\n"),
        )
        .unwrap();
        let status = Command::new("cc")
            .args(["-arch", "x86_64", "-shared"])
            .arg(&src)
            .arg("-o")
            .arg(&dylib)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(sel.check_artifact(&dylib).unwrap());

        // Missing __wine_unix_call_funcs must be rejected even if `main` exists.
        fs::write(
            &src,
            format!("int {marker} = 0;\nint main(void) {{ return 0; }}\n"),
        )
        .unwrap();
        let status = Command::new("cc")
            .args(["-arch", "x86_64", "-shared"])
            .arg(&src)
            .arg("-o")
            .arg(&dylib)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(sel
            .check_artifact(&dylib)
            .unwrap_err()
            .to_string()
            .contains("missing PE64 Unix table"));

        fs::remove_dir_all(dir).unwrap();
    }
}
