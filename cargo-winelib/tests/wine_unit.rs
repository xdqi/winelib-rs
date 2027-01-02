//! Real Wine regression tests for the custom unit-test entry point.
use std::{fs, path::Path, process::Command};

#[test]
#[ignore = "requires a dual-capable Wine installation, sandbox and PE toolchain"]
fn test_entry_selects_backends_and_propagates_failure() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let target = std::env::temp_dir().join(format!("winelib-unit-{}", std::process::id()));
    fs::create_dir(&target).unwrap();
    let run = |args: &[&str], success: bool| {
        let output = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"))
            .args([
                "test",
                "--test",
                "dual",
                "--abi",
                "dual",
                "--frozen",
                "--manifest-path",
            ])
            .arg(root.join("Cargo.toml"))
            .args(args)
            .env("CARGO_TARGET_DIR", &target)
            .output()
            .unwrap();
        let log = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.status.success(), success, "{log}");
        assert!(!log.contains("DUAL_MAIN_ENTERED"), "{log}");
        log
    };
    let list = run(&["--list"], true);
    assert!(
        list.contains("::startup_thread: test") && list.contains("::intentional_failure: test"),
        "{list}"
    );
    let log = run(&["--backend", "all", "--single-file"], true);
    let count = if cfg!(target_arch = "aarch64") { 3 } else { 2 };
    assert_eq!(
        log.matches("1 passed; 0 failed; 1 skipped").count(),
        count,
        "{log}"
    );
    let isolated_all = run(&["--backend", "all", "--isolate", "startup_thread"], true);
    assert_eq!(
        isolated_all
            .matches("1 passed; 0 failed; 0 skipped")
            .count(),
        count,
        "{isolated_all}"
    );
    let failure = run(
        &["--backend", "wow64", "--ignored", "intentional_failure"],
        false,
    );
    assert!(
        failure.contains("0 passed; 1 failed; 0 skipped"),
        "{failure}"
    );
    let filtered = run(&["--list", "--skip", "intentional_failure"], true);
    assert!(
        filtered.contains("::startup_thread: test")
            && !filtered.contains("::intentional_failure: test")
    );
    let exact = run(&["--exact", "startup_thread"], false);
    assert!(exact.contains("no Wine test named startup_thread"));
    let isolated = run(
        &[
            "--backend",
            "wow64",
            "--test-threads=2",
            "--include-ignored",
            "--timeout",
            "20",
        ],
        false,
    );
    assert!(
        isolated.contains("Running 2 isolated cases")
            && isolated.contains("1 passed; 0 failed")
            && isolated.contains("0 passed; 1 failed"),
        "{isolated}"
    );
    fs::remove_dir_all(target).unwrap();
}
