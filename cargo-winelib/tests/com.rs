//! Drive the same COM application in two disposable CLI sandboxes.
use std::{fs, path::Path, process::Command};

#[test]
#[ignore = "requires Wine, winegcc and the isolated runner"]
fn native_x64() {
    run("x86_64", "native", 8);
}

#[test]
#[ignore = "requires new WoW64, i686 MinGW and the isolated runner"]
fn paired_x86() {
    run("wow64", "mixed", 4);
}

fn run(backend: &str, memory: &str, bytes: u32) {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("com-{backend}-{}", std::process::id()));
    fs::create_dir(&target).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"))
        .args([
            "winelib",
            "run",
            "--release",
            "--frozen",
            "--target",
            backend,
            "--memory",
            memory,
            "--manifest-path",
        ])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/com/Cargo.toml"))
        .env("CARGO_TARGET_DIR", &target)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    let expected = format!(
        "COM PASS backend={backend} slot={bytes} apartments=2 nested=32 written=8 destroyed=2"
    );
    assert!(
        result.status.success()
            && stdout.lines().any(|line| line == expected)
            && stdout.lines().any(|line| line == "clean-exit"),
        "{}\n{stdout}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
    fs::remove_dir_all(target).unwrap();
}
