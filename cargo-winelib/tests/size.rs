use std::{
    fs,
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

const CLI: &str = env!("CARGO_BIN_EXE_cargo-winelib");

fn temp_dir(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "cargo-winelib-size-cli-{tag}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn size_reports_each_file_and_total_for_a_directory() {
    let dir = temp_dir("dir");
    fs::create_dir_all(dir.join("nested")).unwrap();
    fs::write(dir.join("launcher"), b"#!").unwrap();
    fs::write(dir.join("nested/library.so"), b"12345").unwrap();
    let output = Command::new(CLI)
        .args(["winelib", "size"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        stdout,
        format!(
            "         2  {}\n         5  {}\n         7  total (2 files)\n",
            dir.join("launcher").display(),
            dir.join("nested/library.so").display()
        )
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn size_reports_sections_for_the_test_binary() {
    let exe = std::env::current_exe().unwrap();
    let bytes = fs::metadata(&exe).unwrap().len();
    let output = Command::new(CLI).args(["size"]).arg(&exe).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains(&format!("{bytes:>10}  {}\n", exe.display())),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("{bytes:>10}  total (1 file)\n")),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("\nSections of {}:\n", exe.display())),
        "{stdout}"
    );
    assert!(
        stdout
            .lines()
            .any(|line| line.ends_with("  .text") || line.ends_with("  __TEXT,__text")),
        "{stdout}"
    );
}

#[test]
fn size_rejects_missing_arguments_and_paths() {
    let output = Command::new(CLI)
        .args(["winelib", "size"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("usage"));

    let dir = temp_dir("missing");
    let absent = dir.join("absent");
    let output = Command::new(CLI)
        .args(["winelib", "size"])
        .arg(&absent)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("absent"));
    fs::remove_dir_all(dir).unwrap();
}
