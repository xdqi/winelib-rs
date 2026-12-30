//! Native Windows DLL + Winelib caller, built from the same no_std crate.
use std::{env, fs, path::Path, process::Command};

#[test]
#[ignore = "requires Windows GNU Rust std, MinGW, Wine and the isolated runner"]
fn native_x64() {
    run("x86_64", "x86_64-pc-windows-gnu", 64);
}

#[test]
#[ignore = "also requires i686 Linux Rust std, multilib and 32-bit Unix Wine"]
fn native_i386() {
    run("i386", "i686-pc-windows-gnu", 32);
}

fn run(arch: &str, windows: &str, bits: usize) {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dll");
    let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("winelib-dll-{arch}-{}", std::process::id()));
    fs::create_dir(&target).unwrap();
    let build = Command::new(env!("CARGO"))
        .current_dir(&fixture)
        .args([
            "build",
            "--release",
            "--frozen",
            "-p",
            "sample-provider",
            "--target",
            windows,
        ])
        .env("CARGO_TARGET_DIR", &target)
        .status()
        .unwrap();
    assert!(build.success());
    let mut app = target.join("winelib");
    if bits == 32 {
        app.push("i386");
    }
    app.push("release/dll_check/app");
    fs::create_dir_all(&app).unwrap();
    // Independent module identities so a resident success cannot mask a failed load.
    for name in [
        "sample_provider.dll",
        "sample_strict.dll",
        "sample_creator.dll",
        "sample_tls.dll",
        "sample_unattached.dll",
    ] {
        fs::copy(
            target.join(windows).join("release/sample_provider.dll"),
            app.join(name),
        )
        .unwrap();
    }
    let policies: &[&str] = if bits == 64 {
        &["native", "low31", "low32"]
    } else {
        &["native"]
    };
    for &policy in policies {
        let result = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"))
            .args([
                "run",
                "--release",
                "--target",
                arch,
                "--memory",
                policy,
                "--frozen",
                "--manifest-path",
            ])
            .arg(fixture.join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", &target)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&result.stdout);
        let expected = format!("dynamic DLL checks passed ({bits}-bit, {policy})");
        assert!(
            result.status.success()
                && stdout.lines().any(|line| line == expected)
                && stdout.lines().any(|line| line == "clean-exit"),
            "{arch}/{policy}: {}\n{stdout}\n{}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        );
    }
    fs::remove_dir_all(target).unwrap();
}
