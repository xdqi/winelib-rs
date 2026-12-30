//! Use the public CLI and a Rust-only consumer, not the standalone C probe.
use std::{env, fs, path::Path, process::Command};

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
    winelib_bindgen::wow64_app()
        .bindings("win", builder().filter("GetCurrentThreadId"))
        .bindings("math", builder().filter("MulDiv")).write();
}"#,
    )
    .unwrap();
    fs::write(
        dir.join("src/lib.rs"),
        r#"
#[derive(Debug, PartialEq)]
enum AppError {
    Library(winelib::Error),
    Negative(i32),
}

impl From<winelib::Error> for AppError {
    fn from(error: winelib::Error) -> Self { Self::Library(error) }
}

fn checked(wine: &winelib::Wow64, bytes: u32, value: i32) -> Result<i32, AppError> {
    wine.try_with_arena(bytes, |arena| {
        let input = arena.alloc(value)?;
        if *input < 0 { return Err(AppError::Negative(*input)); }
        Ok(*input)
    })
}

#[winelib::main(wow64)]
fn main(wine: &winelib::Wow64) -> i32 {
    use winelib::Error::{ArenaExhausted, InvalidLayout};
    assert_eq!(checked(wine, 0, 1), Err(AppError::Library(InvalidLayout)));
    assert_eq!(checked(wine, 1, 1), Err(AppError::Library(ArenaExhausted)));
    assert_eq!(checked(wine, 4096, -7), Err(AppError::Negative(-7)));
    assert_eq!(checked(wine, 4096, 9), Ok(9));
    wine.with_arena(4096, |_| Ok(())).unwrap();
    // The closure need not convert library errors, and setup must not call it.
    let skipped = wine.with_arena_outcome(0, |_| -> Result<(), i32> { panic!("unexpected visit") });
    assert_eq!(skipped.unwrap_err(), InvalidLayout);
    let out: winelib::ArenaOutcome<(), i32> = wine.with_arena_outcome(4096, |_| Err(-7)).unwrap();
    assert_eq!((out.result, out.cleanup), (Err(-7), Ok(())));
    let tid = unsafe { win::bind(wine).GetCurrentThreadId().unwrap().value };
    assert_eq!(tid, wine.current_thread_id());
    let code = unsafe { math::bind(wine).MulDiv(74, 1, 2).unwrap().value };
    println!("returning code {code}");
    code
}"#,
    )
    .unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"))
        .current_dir(&dir)
        .env("CARGO_TARGET_DIR", dir.join("target"))
        .args(["run", "--target", "wow64"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.code() == Some(37) && stdout.lines().any(|s| s == "returning code 37"),
        "{}\n{stdout}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "requires i686 MinGW"]
fn reject_missing_or_stale_generated_protocol() {
    let dir = env::temp_dir().join(format!("winelib-protocol-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let bridge = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/wow64/bridge.c");
    for version in [
        "",
        "#define WINELIB_BRIDGE_VERSION 1u",
        "#define WINELIB_BRIDGE_VERSION 2u",
    ] {
        fs::write(dir.join("bridge.h"), format!("{version}\n#define WINELIB_TAG 1u\n#define WINELIB_COUNT 1u\n#define WINELIB_DISPATCHERS 1u\n")).unwrap();
        let out = Command::new("i686-w64-mingw32-gcc")
            .args(["-std=c11", "-fsyntax-only", "-I"])
            .arg(&dir)
            .arg(&bridge)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        if version.ends_with("2u") {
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
