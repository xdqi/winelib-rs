//! Compile offline x64 consumers of the actual Winelib runtime. Ask Cargo
//! for artifact paths: host proc macros and target libraries need not share
//! a directory, and Cargo 1.101 no longer puts everything in debug/deps.
use std::{
    collections::BTreeSet,
    env,
    path::{Path, PathBuf},
    process::Command,
};
use winelib_bindgen::Target;

/// Rust triple used to build and compile the runtime fixtures on this host.
pub fn runtime_triple() -> &'static str {
    if cfg!(target_os = "macos") {
        "x86_64-apple-darwin"
    } else {
        Target::X86_64.triple()
    }
}

/// Locate the 32-bit MinGW cross compiler, preferring `PATH` and falling back
/// to `MSYS2_CROSS_PREFIX`, `/opt/msys2-cross` and Homebrew prefixes.
pub fn mingw32_gcc() -> PathBuf {
    if let Some(path) = env::var_os("PATH") {
        for dir in env::split_paths(&path) {
            let candidate = dir.join("i686-w64-mingw32-gcc");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    let prefixes = [
        env::var_os("MSYS2_CROSS_PREFIX").map(PathBuf::from),
        Some(PathBuf::from("/opt/msys2-cross")),
        Some(PathBuf::from("/opt/homebrew")),
        Some(PathBuf::from("/usr/local")),
    ];
    for prefix in prefixes.into_iter().flatten() {
        let candidate = prefix.join("bin/i686-w64-mingw32-gcc");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("i686-w64-mingw32-gcc")
}

pub fn runtime_rustc(dir: &Path, source: &str, backend: &str) -> Command {
    let triple = runtime_triple();
    let build = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("runtime-{backend}"));
    let mut cargo = Command::new(env!("CARGO"));
    cargo
        .args([
            "build",
            "--frozen",
            "-p",
            "winelib",
            "--lib",
            "--message-format=json-render-diagnostics",
            "--target",
            triple,
            "--target-dir",
        ])
        .arg(build)
        .env("WINELIB_TARGET", backend)
        .env(
            "WINELIB_MEMORY",
            if backend == "wow64" {
                "mixed"
            } else {
                "native"
            },
        );
    if backend == "wow64" {
        cargo.args(["--features", "wow64"]);
    }
    let output = cargo.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut runtime = None;
    let mut dependencies = BTreeSet::new();
    for line in String::from_utf8(output.stdout).unwrap().lines() {
        let message: serde_json::Value = serde_json::from_str(line).unwrap();
        if message["reason"] != "compiler-artifact" {
            continue;
        }
        for file in message["filenames"].as_array().unwrap() {
            let path = Path::new(file.as_str().unwrap());
            match path.extension().and_then(|ext| ext.to_str()) {
                Some("rlib") if message["target"]["name"] == "winelib" => {
                    assert!(runtime.replace(path.to_owned()).is_none());
                }
                Some("rlib" | "so" | "dylib") => {
                    dependencies.insert(path.parent().unwrap().to_owned());
                }
                _ => (),
            }
        }
    }
    let runtime = runtime.expect("missing Winelib runtime artifact");
    let mut rustc = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    rustc
        .current_dir(dir)
        .args([
            "--edition=2021",
            "-Dwarnings",
            "-O",
            "--target",
            triple,
            source,
            "--extern",
        ])
        .arg(format!("runtime={}", runtime.display()));
    rustc
        .arg("--cfg")
        .arg(format!("winelib_target={backend:?}"));
    for dep in dependencies {
        rustc.arg("-L").arg(format!("dependency={}", dep.display()));
    }
    rustc
}
