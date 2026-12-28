use std::{path::Path, process::Command};

#[test]
fn example_checks_without_cargo_winelib() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../hello-wine");
    let status = Command::new(env!("CARGO"))
        .current_dir(example)
        .args(["check", "--lib", "--frozen"])
        .status()
        .unwrap();
    assert!(status.success());
}
