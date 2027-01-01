//! Use the public CLI and a Rust-only consumer, not the standalone C probe.
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

// Builds need no Wine tools; locate a runtime Wine for the isolated runner.
fn runtime_wine() -> PathBuf {
    if let Some(root) = env::var_os("WINELIB_WINE_ROOT") {
        return PathBuf::from(root);
    }
    let mut loaders: Vec<PathBuf> = env::split_paths(&env::var_os("PATH").unwrap())
        .flat_map(|dir| [dir.join("wine64"), dir.join("wine")])
        .collect();
    #[cfg(target_os = "macos")]
    loaders.extend(
        [
            "/Applications/Wine Devel.app/Contents/Resources/wine/bin/wine",
            "/Applications/Wine Staging.app/Contents/Resources/wine/bin/wine",
            "/Applications/Wine Stable.app/Contents/Resources/wine/bin/wine",
            "/Applications/Wine Crossover.app/Contents/Resources/wine/bin/wine",
        ]
        .map(PathBuf::from),
    );
    loaders.extend([
        Path::new("/opt/wine-devel/bin/wine").to_path_buf(),
        Path::new("/opt/wine-staging/bin/wine").to_path_buf(),
        Path::new("/opt/wine-stable/bin/wine").to_path_buf(),
    ]);
    let loader = loaders
        .into_iter()
        .find(|p| p.is_file())
        .unwrap_or_else(|| Path::new("/usr/lib/wine/wine64").to_path_buf())
        .canonicalize()
        .unwrap();
    // WineHQ: <root>/bin/wine or <root>/lib(w64)/wine/<arch>-unix/wine.
    // Debian: /usr/bin/wine64 (wrapper) or /usr/lib/wine/wine64 -> /usr.
    let mut dir = loader.parent();
    while let Some(current) = dir {
        if current.join("bin").is_dir()
            || current.join("lib/wine").is_dir()
            || current.join("lib64/wine").is_dir()
            || current == Path::new("/usr")
        {
            return current.to_path_buf();
        }
        dir = current.parent();
    }
    loader
}

// Match the CLI's cross-compiler fallback when PATH omits the MinGW tools.
fn mingw32_gcc() -> PathBuf {
    let mut dirs: Vec<PathBuf> =
        env::split_paths(&env::var_os("PATH").unwrap_or_default()).collect();
    if let Some(prefix) = env::var_os("MSYS2_CROSS_PREFIX").filter(|p| !p.is_empty()) {
        dirs.push(PathBuf::from(prefix).join("bin"));
    }
    dirs.extend([
        PathBuf::from("/opt/msys2-cross/bin"),
        PathBuf::from("/opt/llvm-mingw/bin"),
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ]);
    dirs.into_iter()
        .map(|dir| dir.join("i686-w64-mingw32-gcc"))
        .find(|path| path.is_file())
        .unwrap_or_else(|| PathBuf::from("i686-w64-mingw32-gcc"))
}

#[test]
#[ignore = "requires new WoW64, MinGW, Windows i686 Rust std and the isolated runner"]
fn ordinary() {
    run(false);
}

#[test]
#[ignore = "requires new WoW64, MinGW, Windows i686 Rust std and the isolated runner"]
fn large_address_aware() {
    run(true);
}

fn run(laa: bool) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let target = env::temp_dir().join(format!("winelib-runtime-{laa}-{}", std::process::id()));
    fs::create_dir(&target).unwrap();
    let status = Command::new(env!("CARGO"))
        .current_dir(root.join("tests/dll"))
        .args([
            "build",
            "--release",
            "--frozen",
            "-p",
            "sample-provider",
            "--target",
            "i686-pc-windows-gnu",
        ])
        .env("CARGO_TARGET_DIR", &target)
        .status()
        .unwrap();
    assert!(status.success());
    let dll = target.join("i686-pc-windows-gnu/release/sample_provider.dll");
    let cli = |action: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"));
        cmd.args([
            "winelib",
            action,
            "--target",
            "wow64",
            "--frozen",
            "--manifest-path",
        ])
        .arg(root.join("../hello-wow64/Cargo.toml"))
        .env("CARGO_TARGET_DIR", &target);
        if laa {
            cmd.args(["--release", "--large-address-aware"]);
        } else {
            cmd.arg("--no-large-address-aware");
        }
        cmd
    };
    let app = target
        .join("winelib/wow64")
        .join(if laa { "release" } else { "debug" })
        .join("hello_wow64/app");
    let staged = app.join("i386-windows/sample_provider.dll");
    assert!(cli("build")
        .arg("--dll")
        .arg(&dll)
        .status()
        .unwrap()
        .success());
    for file in [
        "i386-windows/hello_wow64.exe",
        "i386-windows/winelib_bridge.dll",
        "x86_64-unix/winelib_bridge.so",
    ] {
        assert!(fs::metadata(app.join(file)).unwrap().len() > 0);
    }
    assert_eq!(fs::read(&staged).unwrap(), fs::read(&dll).unwrap());
    // The second build also needs the cached build-script-executed event.
    let result = cli("run").arg("--dll").arg(&dll).output().unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    let address = stdout
        .lines()
        .find_map(|line| line.strip_prefix("WoW64 row=0x"))
        .and_then(|hex| u32::from_str_radix(hex, 16).ok());
    assert!(
        result.status.success()
            && address.is_some_and(|p| p != 0 && (p >> 31 != 0) == laa)
            && stdout
                .lines()
                .any(|line| line == "WoW64 system calls passed")
            && stdout
                .lines()
                .any(|line| line == "WoW64 nested callbacks passed (64 rounds)")
            && stdout.lines().any(|line| line == "clean-exit"),
        "{}\n{stdout}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(cli("build").status().unwrap().success());
    assert!(app.join("i386-windows/winelib_bridge.dll").is_file());
    assert!(!staged.try_exists().unwrap());
    fs::remove_dir_all(target).unwrap();
}

#[test]
#[ignore = "requires new WoW64, MinGW and the isolated runner, but no Windows Rust target"]
fn system_only_preserves_application_exit_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let dir = env::temp_dir().join(format!("winelib-exit-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::create_dir(dir.join("src")).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        format!(
            r#"[workspace]
[package]
name = "exit-check"
version = "0.0.0"
edition = "2021"
[dependencies]
winelib = {{ path = {:?}, features = ["wow64"] }}
[build-dependencies]
winelib-bindgen = {{ path = {:?} }}
"#,
            root.join("winelib"),
            root.join("winelib-bindgen")
        ),
    )
    .unwrap();
    fs::write(
        dir.join("build.rs"),
        r#"
fn main() {
    use winelib_bindgen::builder;
    use std::io::Write;
    winelib_bindgen::wow64_app()
        .bindings("win", builder().filters(["GetCurrentThreadId", "OpenThread", "WaitForSingleObject", "CloseHandle", "lstrlenA", "CreateThread", "GetLastError", "SetLastError", "CallWindowProcW"]))
        .bindings("math", builder().filter("MulDiv")).write();
    // Only this fixture has a substitute worker entry and stack-release hook.
    let header = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("winelib/bridge.h");
    std::fs::OpenOptions::new().append(true).open(header).unwrap()
        .write_all(include_bytes!("early.h")).unwrap();
    println!("cargo::rustc-link-arg=-Wl,--wrap=munmap");
}"#,
    )
    .unwrap();
    fs::write(dir.join("early.h"), include_str!("wow64/early.h")).unwrap();
    fs::write(
        dir.join("src/lifecycle.rs"),
        include_str!("wow64/lifecycle.rs"),
    )
    .unwrap();
    fs::write(
        dir.join("src/lib.rs"),
        r#"
mod lifecycle;
#[derive(Debug, PartialEq)]
enum AppError {
    Library(winelib::Error),
    Negative(i32),
}

impl From<winelib::Error> for AppError {
    fn from(error: winelib::Error) -> Self { Self::Library(error) }
}

fn checked(value: i32) -> Result<i32, AppError> {
    let input = win::mem::new(value)?;
    if *input < 0 { return Err(AppError::Negative(*input)); }
    Ok(*input)
}

#[winelib::main]
fn main() -> i32 {
    assert!(matches!(win::mem::wstr("a\0b"),Err(winelib::Error::InteriorNul)));
    assert_eq!(checked(-7), Err(AppError::Negative(-7)));
    assert_eq!(checked(9), Ok(9));
    let tid = unsafe { win::GetCurrentThreadId() };
    assert_eq!(tid, winelib::startup_thread_id());
    lifecycle::check();
    let code = unsafe { math::MulDiv(74, 1, 2) };
    println!("returning code {code}");
    code
}"#,
    )
    .unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"))
        .current_dir(&dir)
        .env("CARGO_TARGET_DIR", dir.join("target"))
        .args(["run", "--release", "--target", "wow64"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.code() == Some(37) && stdout.lines().any(|s| s == "returning code 37"),
        "{}\n{stdout}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
    let app = dir.join("target/winelib/wow64/release/exit_check/app");
    assert!(Command::new(mingw32_gcc())
        .args(["-O2", "-Wall", "-Werror", "-Wl,--large-address-aware"])
        .arg(root.join("cargo-winelib/tests/wow64/late.c"))
        .arg("-o")
        .arg(app.join("i386-windows/late.exe"))
        .status()
        .unwrap()
        .success());
    let wine_root = runtime_wine();
    // Each case has a private read-only marker and a fresh prefix. Do not
    // share a mutable switch between concurrently running processes.
    let run = |case: &str, exe: &str, trace: bool| {
        let staged = dir.join(case);
        fs::create_dir(&staged).unwrap();
        for name in ["i386-windows", "x86_64-unix"] {
            fs::create_dir(staged.join(name)).unwrap();
            for file in fs::read_dir(app.join(name)).unwrap() {
                let file = file.unwrap();
                fs::copy(file.path(), staged.join(name).join(file.file_name())).unwrap();
            }
        }
        match case {
            "late" => (),
            "early" | "cleanup" => fs::write(staged.join(case), b"").unwrap(),
            _ => fs::write(staged.join("negative"), case).unwrap(),
        }
        let mut runner = include_str!("../src/isolated-run.sh").to_owned();
        if trace {
            // Only trace the application, not prefix creation.
            runner = runner.replace(
                "WINEDLLPATH=/app timeout",
                "WINEDEBUG=+virtual WINEDLLPATH=/app timeout",
            );
        }
        Command::new("bash")
            .args(["-c", &runner, "lifecycle"])
            .arg(staged)
            .args([exe, "wow64"])
            .arg(&wine_root)
            .output()
            .unwrap()
    };
    let reject = |case: &str, expected: &str| {
        let failed = run(case, "i386-windows/exit_check.exe", false);
        let stderr = String::from_utf8_lossy(&failed.stderr);
        assert!(
            !failed.status.success()
                && stderr.contains(expected)
                && stderr.matches("oversized result body entered").count()
                    == usize::from(case == "oversized")
                && !stderr.contains("invalid callback entered")
                && !stderr.contains("invalid call continued"),
            "{case}: {}\n{stderr}",
            failed.status
        );
    };
    std::thread::scope(|s| {
        s.spawn(|| reject("foreign", "lstrlenA"));
        reject("linux", "winelib:");
    });
    std::thread::scope(|s| {
        s.spawn(|| {
            reject(
                "oversized",
                "oversized callback result: 2147483648 does not fit i32",
            )
        });
        reject("wide-argument", "exceeds u32");
    });
    std::thread::scope(|s| {
        for (case, marker, diagnostic) in [
            (
                "early",
                "failed start returned ownership to creator",
                "fixture: thread exited before worker entry",
            ),
            (
                "cleanup",
                "joined after uncertain stack release",
                "failed to release application stack",
            ),
        ] {
            let run = &run;
            s.spawn(move || {
                let out = run(case, "i386-windows/exit_check.exe", false);
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(
                    out.status.code() == Some(37)
                        && stdout.matches(marker).count() == 1
                        && stderr.matches(diagnostic).count() == 1,
                    "{case}: {}\n{stdout}\n{stderr}",
                    out.status
                );
            });
        }
    });
    let late = std::thread::scope(|s| {
        s.spawn(|| reject("unattached", "WoW64 callback failed"));
        run("late", "i386-windows/late.exe", true)
    });
    assert!(String::from_utf8_lossy(&late.stderr).contains("trace:virtual:"));
    let stdout = String::from_utf8_lossy(&late.stdout);
    assert!(
        late.status.success()
            && stdout.contains("late growth and release passed")
            && stdout.matches("returning code").count() == 1,
        "{}\n{stdout}\n{}",
        late.status,
        String::from_utf8_lossy(&late.stderr)
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "requires i686 MinGW"]
fn reject_missing_or_stale_generated_protocol() {
    let dir = env::temp_dir().join(format!("winelib-protocol-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let bridge = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/wow64/bridge.c");
    fs::write(dir.join("callbacks.h"), "#define WINELIB_CALLBACKS 0u\n").unwrap();
    let reply = include_str!("../../winelib-bindgen/src/reply.h.in");
    for version in [
        "",
        "#define WINELIB_BRIDGE_VERSION 1u",
        "#define WINELIB_BRIDGE_VERSION 2u",
        "#define WINELIB_BRIDGE_VERSION 3u",
    ] {
        fs::write(dir.join("bridge.h"), format!("NTSYSAPI LONG NTAPI NtCallbackReturn(void*,ULONG,LONG);\n{reply}\n#define WINELIB_LAA 1\n{version}\n#define WINELIB_TAG 1u\n#define WINELIB_COUNT 1u\n#define WINELIB_DISPATCHERS 1u\n")).unwrap();
        let out = Command::new(mingw32_gcc())
            .args(["-std=c11", "-fsyntax-only", "-I"])
            .arg(&dir)
            .arg(&bridge)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        if version.ends_with("3u") {
            assert!(out.status.success(), "{stderr}");
        } else {
            assert!(
                !out.status.success() && stderr.contains("WoW64 protocol mismatch"),
                "{stderr}"
            );
        }
    }
    fs::remove_dir_all(dir).unwrap();
}
