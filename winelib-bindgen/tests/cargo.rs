use std::{path::Path, process::Command};

#[test]
fn example_checks_without_cargo_winelib() {
    check("../hello-wine");
}

#[test]
fn shared_dll_abi_checks_without_wine() {
    check("../cargo-winelib/tests/dll");
}

fn check(path: &str) {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    let mut cmd = Command::new(env!("CARGO"));
    cmd.current_dir(example)
        .args(["check", "--lib", "--frozen"]);
    if cfg!(target_os = "macos") {
        cmd.args(["--target", "x86_64-apple-darwin"]);
    }
    assert!(cmd.status().unwrap().success());
}

#[test]
fn wow64_runtime_checks_without_wine_or_mingw() {
    check("../hello-wow64");
}
