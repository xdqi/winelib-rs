//! Exercise direct ELF launch via the same isolated runner as `cargo winelib run`.
use std::{env, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn checked(command: &mut Command) -> String {
    let output = command.output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn exercise(target: &str, memory: &str, laa: bool) {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let dir = env::temp_dir().join(format!(
        "single-elf-{}-{target}-{memory}-{laa}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    let wow = target == "wow64";
    let example = if wow { "hello-wow64" } else { "hello-wine" };
    let cli = |action: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"));
        c.current_dir(repo)
            .env("CARGO_TARGET_DIR", &dir)
            .args([
                action,
                "--single-elf",
                "--target",
                target,
                "--memory",
                memory,
                "--frozen",
                "--manifest-path",
            ])
            .arg(format!("{example}/Cargo.toml"));
        if wow {
            c.arg(if laa {
                "--large-address-aware"
            } else {
                "--no-large-address-aware"
            });
        }
        c
    };
    let mut cmd = cli("run");
    if wow {
        checked(
            Command::new(env!("CARGO"))
                .current_dir(repo.join("cargo-winelib/tests/dll"))
                .env("CARGO_TARGET_DIR", &dir)
                .args([
                    "build",
                    "--release",
                    "--frozen",
                    "--target",
                    "i686-pc-windows-gnu",
                    "-p",
                    "sample-provider",
                ]),
        );
        cmd.arg("--dll")
            .arg(dir.join("i686-pc-windows-gnu/release/sample_provider.dll"));
    }
    let stdout = checked(&mut cmd);
    assert!(stdout.contains("clean-exit"));
    if wow {
        assert!(stdout.contains("WoW64 nested callbacks passed (64 rounds)"));
        let row = stdout
            .lines()
            .find_map(|s| s.strip_prefix("WoW64 row=0x"))
            .unwrap();
        assert_eq!(u32::from_str_radix(row, 16).unwrap() >> 31 != 0, laa);
    } else {
        assert_eq!(stdout.matches("hello-wine: linux-pid=").count(), 2);
    }
    let exe = Path::new(
        stdout
            .lines()
            .find_map(|s| s.strip_prefix("Winelib: "))
            .unwrap(),
    );
    assert_eq!(exe.extension().unwrap(), "dll");
    assert_ne!(fs::metadata(exe).unwrap().permissions().mode() & 0o111, 0);
    let bytes = fs::read(exe).unwrap();
    if cfg!(target_os = "macos") {
        assert_eq!(&bytes[..4], &0xfeed_facfu32.to_le_bytes());
    } else {
        assert_eq!(b"\x7fELF", &bytes[..4]);
        assert_eq!(bytes[4], if target == "i386" { 1 } else { 2 });
    }
    if wow {
        // A second link must not retain a provider omitted from --dll.
        let bare = checked(&mut cli("run"));
        assert!(bare.contains("WoW64 system calls passed") && !bare.contains("nested callbacks"));
        assert!(!fs::read(exe)
            .unwrap()
            .windows(b"__wine_load_unix_lib".len())
            .any(|w| w == b"__wine_load_unix_lib"));
    }
    assert_eq!(fs::read_dir(exe.parent().unwrap()).unwrap().count(), 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "requires native Wine and the isolated runner"]
fn native_x64() {
    exercise("x86_64", "native", false);
}

#[cfg(not(target_os = "macos"))]
#[test]
#[ignore = "requires Linux i686 Rust std, multilib and i386 Wine"]
fn native_i386() {
    exercise("i386", "native", false);
}

#[test]
#[ignore = "requires native Wine and OpenSSL development files"]
fn native_low() {
    exercise("x86_64", "low31", false);
    exercise("x86_64", "low32", false);
}

#[test]
#[ignore = "requires new WoW64, MinGW, i686 Windows Rust std and the isolated runner"]
fn wow64_mixed() {
    exercise("wow64", "mixed", false);
    exercise("wow64", "mixed", true);
}

#[test]
#[ignore = "requires new WoW64, MinGW, i686 Windows Rust std and OpenSSL development files"]
fn wow64_low() {
    exercise("wow64", "low31", false);
    exercise("wow64", "low32", true);
}
