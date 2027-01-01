use std::{fs, path::Path, process::Command};

// Run with `cargo test -p cargo-winelib --test imports -- --ignored` on a host with a runtime Wine installation.
#[test]
#[ignore = "requires a runtime Wine loader and the isolated runner"]
fn unix_and_winsock_share_a_process() {
    check("x86_64", 64);
}

#[cfg(not(target_os = "macos"))]
#[test]
#[ignore = "requires Linux i686 Rust std, multilib and a 32-bit runtime Wine loader"]
fn i386_unix_and_winsock_share_a_process() {
    check("i386", 32);
}

fn check(arch: &str, bits: usize) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sockets");
    let target =
        std::env::temp_dir().join(format!("winelib-sockets-{arch}-{}", std::process::id()));
    fs::create_dir(&target).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"))
        .args(["run", "--target", arch, "--frozen", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", &target)
        .output()
        .unwrap();
    fs::remove_dir_all(target).unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    let expected = format!("socket checks passed ({bits}-bit)");
    assert!(
        result.status.success() && stdout.lines().any(|line| line == expected),
        "{}\n{stdout}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
}
