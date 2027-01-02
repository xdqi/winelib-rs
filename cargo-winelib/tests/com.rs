//! Each case runs both package formats in separate disposable CLI sandboxes.
use std::{fs, io::Read, os::unix::fs::PermissionsExt, path::Path, process::Command};

#[test]
#[ignore = "requires runtime Wine and the isolated runner"]
fn native_x64() {
    run("x86_64", "native", &[]);
}

#[cfg(not(target_os = "macos"))]
#[test]
#[ignore = "requires Linux i686 Rust std, multilib and i386 Wine"]
fn native_i386() {
    run("i386", "native", &[]);
}

#[test]
#[ignore = "requires native Wine, OpenSSL development files and the isolated runner"]
fn native_low31() {
    run("x86_64", "low31", &[]);
}

#[test]
#[ignore = "requires native Wine, OpenSSL development files and the isolated runner"]
fn native_low32() {
    run("x86_64", "low32", &[]);
}

#[test]
#[ignore = "requires new WoW64, i686 MinGW and the isolated runner"]
fn paired_x86() {
    run("wow64", "mixed", &["--laa", "on"]);
}

#[test]
#[ignore = "requires new WoW64, i686 MinGW and the isolated runner"]
fn paired_no_laa() {
    run("wow64", "mixed", &["--laa", "off"]);
}

#[test]
#[ignore = "requires new WoW64, MinGW, OpenSSL development files and the isolated runner"]
fn paired_low31() {
    run("wow64", "low31", &[]);
}

#[test]
#[ignore = "requires new WoW64, MinGW, OpenSSL development files and the isolated runner"]
fn paired_low32() {
    run("wow64", "low32", &[]);
}

fn run(backend: &str, memory: &str, flags: &[&str]) {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "com-{backend}-{memory}-{}-{}",
        flags.join("-"),
        std::process::id()
    ));
    fs::create_dir(&target).unwrap();
    let bytes = if backend == "x86_64" { 8 } else { 4 };
    let expected = format!(
        "COM PASS backend={backend} memory={memory} slot={bytes} apartments=2 nested=32 written=8 destroyed=2 bstr=ok"
    );
    let formats: &[bool] = if cfg!(target_os = "macos") && matches!(memory, "low31" | "low32") {
        &[true]
    } else {
        &[false, true]
    };
    for &single in formats {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"));
        cmd.args([
            "winelib",
            "run",
            "--release",
            "--frozen",
            "--abi",
            match backend {
                "x86_64" => "win64",
                "i386" => "win32",
                other => other,
            },
            "--memory",
            memory,
        ])
        .args(flags)
        .arg("--manifest-path")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/com/Cargo.toml"))
        .env("CARGO_TARGET_DIR", &target);
        if single {
            cmd.arg("--single-file");
        }
        let result = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(
            result.status.success()
                && stdout.lines().any(|line| line == expected)
                && stdout.lines().any(|line| line == "clean-exit"),
            "{cmd:?}: {}\n{stdout}\n{}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        );
        let exe = Path::new(
            stdout
                .lines()
                .find_map(|s| s.strip_prefix("Winelib: "))
                .unwrap(),
        );
        if single {
            assert_eq!(exe.file_name().unwrap(), "com_roundtrip.dll");
            assert_eq!(fs::read_dir(exe.parent().unwrap()).unwrap().count(), 1);
            assert_ne!(fs::metadata(exe).unwrap().permissions().mode() & 0o111, 0);
            check_elf(exe, backend);
        } else if backend == "wow64" {
            assert_eq!(
                exe.file_name().unwrap(),
                if memory == "mixed" {
                    "com_roundtrip.exe"
                } else {
                    "launch"
                }
            );
        } else if cfg!(target_os = "macos") {
            assert_eq!(exe.file_name().unwrap(), "com_roundtrip.exe");
            assert_eq!(exe.parent().unwrap().file_name().unwrap(), "x86_64-windows");
            let root = exe.parent().unwrap().parent().unwrap();
            check_elf(&root.join("x86_64-unix/winelib_bridge.so"), backend);
        } else {
            assert_eq!(exe.file_name().unwrap(), "com_roundtrip.exe");
            check_elf(&exe.with_extension("exe.so"), backend);
        }
        println!("{expected} single={single} {flags:?}");
    }
    fs::remove_dir_all(target).unwrap();
}

fn check_elf(path: &Path, backend: &str) {
    let mut header = [0; 5];
    fs::File::open(path)
        .unwrap()
        .read_exact(&mut header)
        .unwrap();
    if cfg!(target_os = "macos") {
        assert_eq!(&header[..4], &0xfeed_facfu32.to_le_bytes());
    } else {
        assert_eq!(&header[..4], b"\x7fELF");
        assert_eq!(header[4], if backend == "i386" { 1 } else { 2 });
    }
}
