//! Native Windows DLL + Winelib caller, built from the same no_std crate.
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

#[test]
#[ignore = "requires Windows GNU Rust std, MinGW, Wine and the isolated runner"]
fn native_x64() {
    run("x86_64", "x86_64-pc-windows-gnu", 64);
}

#[cfg(not(target_os = "macos"))]
#[test]
#[ignore = "requires Linux i686 Rust std, multilib and 32-bit Unix Wine"]
fn native_i386() {
    run("i386", "i686-pc-windows-gnu", 32);
}

fn launcher_from(stdout: &str) -> &str {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("Winelib: "))
        .expect("missing Winelib launcher path")
}

// Single-ELF launchers sit directly in the app directory; paired sidecar
// launchers sit in the PE architecture subdirectory.
fn app_dir(launcher: &Path, single: bool) -> PathBuf {
    let parent = launcher.parent().unwrap();
    if single {
        return parent.to_path_buf();
    }
    let sidecar = parent
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| matches!(name, "i386-windows" | "x86_64-windows" | "aarch64-windows"));
    if sidecar {
        parent.parent().unwrap().to_path_buf()
    } else {
        parent.to_path_buf()
    }
}

// Independent module identities so a resident success cannot mask a failed load.
const PROVIDERS: [&str; 5] = [
    "sample_provider.dll",
    "sample_strict.dll",
    "sample_creator.dll",
    "sample_tls.dll",
    "sample_unattached.dll",
];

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
    let provider = target.join(windows).join("release/sample_provider.dll");
    let staged = target.join("staged");
    fs::create_dir(&staged).unwrap();
    for name in PROVIDERS {
        fs::copy(&provider, staged.join(name)).unwrap();
    }
    let policies: &[&str] = if bits == 64 {
        &["native", "low31", "low32"]
    } else {
        &["native"]
    };
    let macos = cfg!(target_os = "macos");
    for &policy in policies {
        let single = macos && matches!(policy, "low31" | "low32");
        let cli = |action: &str| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"));
            cmd.args([
                action,
                "--release",
                "--target",
                arch,
                "--memory",
                policy,
                "--frozen",
                "--manifest-path",
            ])
            .arg(fixture.join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", &target);
            if single {
                cmd.arg("--single-elf");
            }
            if macos {
                for name in PROVIDERS {
                    cmd.arg("--dll").arg(staged.join(name));
                }
            }
            cmd
        };
        let result = if macos {
            cli("run").output().unwrap()
        } else {
            // Native bundles are written in place, so build once to locate the
            // app directory from the CLI instead of assuming its layout.
            let built = cli("build").output().unwrap();
            let stdout = String::from_utf8_lossy(&built.stdout);
            assert!(
                built.status.success(),
                "{arch}/{policy} build: {}\n{stdout}\n{}",
                built.status,
                String::from_utf8_lossy(&built.stderr)
            );
            let app = app_dir(Path::new(launcher_from(&stdout)), single);
            for name in PROVIDERS {
                fs::copy(&provider, app.join(name)).unwrap();
            }
            cli("run").output().unwrap()
        };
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
        if macos {
            let app = app_dir(Path::new(launcher_from(&stdout)), single);
            for name in PROVIDERS {
                assert!(
                    app.join("x86_64-windows").join(name).is_file(),
                    "provider not staged under {}",
                    app.display()
                );
            }
        }
    }
    fs::remove_dir_all(target).unwrap();
}
