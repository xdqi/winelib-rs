use std::{fs, path::Path, process::Command};

// Run with `cargo test -p cargo-winelib --test imports -- --ignored` on a Wine host.
#[test]
#[ignore = "requires winegcc, Wine Unix import libraries and the isolated runner"]
fn unix_and_winsock_share_a_process() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sockets");
    let target = std::env::temp_dir().join(format!("winelib-sockets-{}", std::process::id()));
    fs::create_dir(&target).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"))
        .args(["run", "--frozen", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", &target)
        .output()
        .unwrap();
    fs::remove_dir_all(target).unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success() && stdout.lines().any(|line| line == "socket checks passed"),
        "{}\n{stdout}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
}
