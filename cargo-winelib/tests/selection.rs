//! Configuration tests run without Wine or a cross compiler.
use std::{env, fs, process::Command};
use winelib_bindgen::selection::{pointer_width, resolve};

#[test]
fn target_and_policy_matrix_is_independent_of_the_build_script_host() {
    let x64 = "x86_64-unknown-linux-gnu";
    let x86 = "i686-unknown-linux-gnu";
    assert_eq!(resolve(None, None, None).unwrap(), ("x86_64", "native"));
    assert_eq!(resolve(Some(x86), None, None).unwrap(), ("i386", "native"));
    assert_eq!(
        resolve(Some(x64), Some("wow64"), None).unwrap(),
        ("wow64", "mixed")
    );
    assert_eq!(
        resolve(Some(x64), Some("dual"), None).unwrap(),
        ("dual", "mixed")
    );
    for (target, triple, width, supported) in [
        ("x86_64", x64, "64", &["native", "low31", "low32"][..]),
        ("i386", x86, "32", &["native"][..]),
        ("wow64", x64, "32", &["mixed", "low31", "low32"][..]),
        ("dual", x64, "dual", &["mixed", "low31", "low32"][..]),
    ] {
        assert_eq!(pointer_width(target), width);
        for memory in ["native", "mixed", "low31", "low32", "", "LOW32"] {
            for rust in [x86, x64, "x86_64-pc-windows-gnu", "aarch64-apple-darwin"] {
                assert_eq!(
                    resolve(Some(rust), Some(target), Some(memory)).is_ok(),
                    triple == rust && supported.contains(&memory),
                    "{rust} {target} {memory}"
                );
            }
        }
    }
    assert!(resolve(None, Some("i686"), None).is_err());
    assert!(resolve(Some(x64), Some("aarch64"), None).is_err());
    assert!(resolve(Some(x86), Some("aarch64"), None).is_err());
    let arm64 = "aarch64-unknown-linux-gnu";
    assert_eq!(pointer_width("aarch64"), "64");
    assert_eq!(
        resolve(Some(arm64), None, None).unwrap(),
        ("x86_64", "mixed")
    );
    for target in ["x86_64", "aarch64", "wow64", "dual"] {
        assert_eq!(
            resolve(Some(arm64), Some(target), None).unwrap(),
            (target, "mixed")
        );
        for memory in ["mixed", "low31", "low32"] {
            assert_eq!(
                resolve(Some(arm64), Some(target), Some(memory)).unwrap(),
                (target, memory)
            );
        }
        for memory in ["native", "", "LOW32"] {
            assert!(
                resolve(Some(arm64), Some(target), Some(memory)).is_err(),
                "{arm64} {target} {memory}"
            );
        }
    }
    assert!(resolve(Some(arm64), Some("i386"), None).is_err());
    let mac = "x86_64-apple-darwin";
    assert_eq!(
        resolve(Some(mac), None, None).unwrap(),
        ("x86_64", "native")
    );
    for memory in ["native", "low31", "low32"] {
        assert_eq!(
            resolve(Some(mac), Some("x86_64"), Some(memory)).unwrap(),
            ("x86_64", memory)
        );
    }
    assert!(resolve(Some(mac), Some("x86_64"), Some("mixed")).is_err());
    for memory in ["mixed", "low31", "low32"] {
        assert_eq!(
            resolve(Some(mac), Some("wow64"), Some(memory)).unwrap(),
            ("wow64", memory)
        );
    }
    assert!(resolve(Some(mac), Some("wow64"), Some("native")).is_err());
    assert_eq!(
        resolve(Some(mac), Some("dual"), None).unwrap(),
        ("dual", "mixed")
    );
    for memory in ["mixed", "low31", "low32"] {
        assert_eq!(
            resolve(Some(mac), Some("dual"), Some(memory)).unwrap(),
            ("dual", memory)
        );
    }
    let err = resolve(Some(mac), Some("dual"), Some("native")).unwrap_err();
    assert!(
        err.contains("not supported on x86_64-apple-darwin"),
        "{err}"
    );
    for target in ["i386", "aarch64"] {
        assert!(resolve(Some(mac), Some(target), None).is_err());
    }
}

#[test]
fn cargo_defaults_cli_overrides_and_rejections_from_outside_the_project() {
    let dir = env::temp_dir().join(format!("winelib-selection-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let project = dir.join("workspace/app");
    fs::create_dir_all(project.join("src")).unwrap();
    fs::create_dir_all(dir.join("workspace/.cargo")).unwrap();
    fs::write(
        dir.join("workspace/Cargo.toml"),
        "[workspace]\nmembers=['app']\nresolver='2'\n",
    )
    .unwrap();
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname='fixture'\nversion='0.0.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(project.join("src/lib.rs"), "").unwrap();
    let config = dir.join("workspace/.cargo/config.toml");
    let cli = |args: &[&str], vars: &[(&str, &str)], expected: &str| {
        // `build` no longer needs Wine, so it would run cargo/rustc and fail
        // on the fixture's missing `i686` std instead of stopping quickly.
        // `run` discovers a runtime only after printing the selection, and
        // WINELIB_WINE_ROOT points at a missing prefix: discovery fails there.
        let output = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"))
            .current_dir(&dir)
            .env_remove("WINELIB_TARGET")
            .env_remove("WINELIB_MEMORY")
            .env("WINELIB_WINE_ROOT", dir.join("no-wine"))
            .env("CARGO_TARGET_DIR", "output")
            .envs(vars.iter().copied())
            .args([
                "winelib",
                "run",
                "--manifest-path",
                "workspace/app/Cargo.toml",
            ])
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains(expected),
            "{args:?}: {stderr}"
        );
    };
    // Stop at toolchain discovery; only successful selections reach it.
    let defaults = "[env]\nWINELIB_TARGET='wow64'\nWINELIB_MEMORY='low31'\n";
    #[cfg(not(target_os = "macos"))]
    {
        cli(&[], &[], "Winelib selection: x86_64/native");
        fs::write(&config, defaults).unwrap();
        cli(&[], &[], "Winelib selection: wow64/low31");
        cli(
            &["--memory", "mixed"],
            &[],
            "Winelib selection: wow64/mixed",
        );
        cli(
            &["--target", "x86_64"],
            &[],
            "Winelib selection: x86_64/native",
        );
        cli(
            &["--target", "wow64"],
            &[],
            "Winelib selection: wow64/mixed",
        );
        cli(
            &[],
            &[("WINELIB_TARGET", "x86_64"), ("WINELIB_MEMORY", "low32")],
            "Winelib selection: x86_64/low32",
        );
        cli(&["--target", "i386"], &[], "Winelib selection: i386/native");
        cli(&["--target", "dual"], &[], "Winelib selection: dual/mixed");
        cli(
            &["--target", "dual", "--no-large-address-aware"],
            &[],
            "Winelib selection: dual/mixed",
        );
        cli(
            &["--target", "dual", "--large-address-aware"],
            &[],
            "Winelib selection: dual/mixed",
        );
        cli(
            &["--target", "dual", "--memory", "low31"],
            &[],
            "Winelib selection: dual/low31",
        );
        cli(
            &["--target", "dual", "--memory", "low32"],
            &[],
            "Winelib selection: dual/low32",
        );
        for args in [
            &["--target", "i386", "--memory", "low31"][..],
            &["--target", "x86_64", "--memory", "mixed"],
            &["--target", "dual", "--memory", "native"],
            &["--memory", "native"],
        ] {
            cli(args, &[], "unsupported WINELIB_MEMORY");
        }
        for flag in ["--large-address-aware", "--no-large-address-aware"] {
            cli(&["--target", "x86_64", flag], &[], "require --target wow64");
        }
        cli(
            &["--large-address-aware", "--no-large-address-aware"],
            &[],
            "conflicting",
        );
        cli(
            &["--large-address-aware"],
            &[],
            "conflicts with --memory low31",
        );
        cli(
            &[
                "--target",
                "dual",
                "--memory",
                "low31",
                "--large-address-aware",
            ],
            &[],
            "conflicts with --memory low31",
        );
        cli(
            &["--memory", "low32", "--no-large-address-aware"],
            &[],
            "conflicts with --memory low32",
        );
        cli(
            &[
                "--target",
                "dual",
                "--memory",
                "low32",
                "--no-large-address-aware",
            ],
            &[],
            "conflicts with --memory low32",
        );
    }
    #[cfg(target_os = "macos")]
    {
        cli(&[], &[], "Winelib selection: x86_64/native");
        fs::write(&config, defaults).unwrap();
        cli(&[], &[], "Winelib selection: wow64/low31");
        cli(
            &["--memory", "mixed"],
            &[],
            "Winelib selection: wow64/mixed",
        );
        cli(
            &["--target", "x86_64"],
            &[],
            "Winelib selection: x86_64/native",
        );
        cli(
            &["--target", "x86_64", "--memory", "low31"],
            &[],
            "Winelib selection: x86_64/low31",
        );
        cli(
            &["--target", "wow64"],
            &[],
            "Winelib selection: wow64/mixed",
        );
        cli(
            &[],
            &[("WINELIB_TARGET", "x86_64"), ("WINELIB_MEMORY", "low32")],
            "Winelib selection: x86_64/low32",
        );
        cli(
            &[],
            &[("WINELIB_TARGET", "wow64"), ("WINELIB_MEMORY", "low32")],
            "Winelib selection: wow64/low32",
        );
        cli(&["--target", "dual"], &[], "Winelib selection: dual/mixed");
        cli(
            &["--target", "dual", "--no-large-address-aware"],
            &[],
            "Winelib selection: dual/mixed",
        );
        cli(
            &["--target", "dual", "--large-address-aware"],
            &[],
            "Winelib selection: dual/mixed",
        );
        cli(
            &["--target", "dual", "--memory", "low31"],
            &[],
            "Winelib selection: dual/low31",
        );
        cli(
            &["--target", "dual", "--memory", "low32"],
            &[],
            "Winelib selection: dual/low32",
        );
        cli(
            &["--target", "i386"],
            &[],
            "not supported on x86_64-apple-darwin",
        );
        for args in [
            &["--memory", "native"][..],
            &["--target", "x86_64", "--memory", "mixed"],
            &["--target", "dual", "--memory", "native"],
        ] {
            cli(args, &[], "WINELIB_MEMORY");
        }
        for flag in ["--large-address-aware", "--no-large-address-aware"] {
            cli(&["--target", "x86_64", flag], &[], "require --target wow64");
        }
        cli(
            &[
                "--target",
                "dual",
                "--large-address-aware",
                "--no-large-address-aware",
            ],
            &[],
            "conflicting",
        );
        cli(
            &["--large-address-aware"],
            &[],
            "conflicts with --memory low31",
        );
        cli(
            &[
                "--target",
                "dual",
                "--memory",
                "low31",
                "--large-address-aware",
            ],
            &[],
            "conflicts with --memory low31",
        );
        cli(
            &["--memory", "low32", "--no-large-address-aware"],
            &[],
            "conflicts with --memory low32",
        );
        cli(
            &[
                "--target",
                "dual",
                "--memory",
                "low32",
                "--no-large-address-aware",
            ],
            &[],
            "conflicts with --memory low32",
        );
    }
    assert_eq!(fs::read_to_string(&config).unwrap(), defaults);
    fs::write(&config,"[env]\nWINELIB_TARGET={value='wow64',force=true}\nWINELIB_MEMORY={value='low31',force=true}\n").unwrap();
    cli(
        &["--target", "x86_64"],
        &[],
        "conflicting Cargo override for WINELIB_TARGET",
    );
    cli(
        &[],
        &[("WINELIB_MEMORY", "mixed")],
        "conflicting Cargo override for WINELIB_MEMORY",
    );
    cli(
        &["--memory", "low32"],
        &[],
        "conflicting Cargo override for WINELIB_MEMORY",
    );
    fs::remove_dir_all(dir).unwrap();
}
