//! End-to-end Wine runtime verification for `--target dual` across default
//! bundle and `--single-elf` packaging, `mixed` (LAA on/off), `low31` and `low32`.
use std::{
    env, fs,
    io::Read,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type Job = (&'static str, Box<dyn FnOnce() + Send>);

fn wine_root() -> PathBuf {
    if let Some(root) = env::var_os("WINELIB_WINE_ROOT") {
        return PathBuf::from(root);
    }
    let mut extra = vec![
        Path::new("/opt/wine-devel/bin/wine").to_path_buf(),
        Path::new("/opt/wine-staging/bin/wine").to_path_buf(),
        Path::new("/opt/wine-stable/bin/wine").to_path_buf(),
    ];
    if cfg!(target_os = "macos") {
        extra.extend([
            Path::new("/Applications/Wine Devel.app/Contents/Resources/wine/bin/wine")
                .to_path_buf(),
            Path::new("/Applications/Wine Staging.app/Contents/Resources/wine/bin/wine")
                .to_path_buf(),
            Path::new("/Applications/Wine Stable.app/Contents/Resources/wine/bin/wine")
                .to_path_buf(),
            Path::new("/Applications/Wine Crossover.app/Contents/Resources/wine/bin/wine")
                .to_path_buf(),
        ]);
    }
    let loader = env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .flat_map(|dir| [dir.join("wine64"), dir.join("wine")])
        .chain(extra)
        .find(|p| p.is_file())
        .unwrap_or_else(|| Path::new("/usr/lib/wine/wine64").to_path_buf())
        .canonicalize()
        .unwrap();
    // WineHQ: <root>/bin/wine or <root>/lib(w64)/wine/<arch>-unix/wine.
    // Debian: /usr/bin/wine64 (wrapper) or /usr/lib/wine/wine64 -> /usr.
    let mut dir = loader.parent();
    while let Some(current) = dir {
        if current.join("bin").is_dir()
            || current.join("lib/wine").is_dir()
            || current.join("lib64/wine").is_dir()
            || current == Path::new("/usr")
        {
            return current.to_path_buf();
        }
        dir = current.parent();
    }
    loader
}

fn find_mingw(name: &str) -> Option<PathBuf> {
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    if cfg!(target_os = "macos") {
        let mut dirs = Vec::new();
        if let Some(prefix) = env::var_os("MSYS2_CROSS_PREFIX") {
            dirs.push(PathBuf::from(prefix).join("bin"));
        }
        dirs.extend([
            PathBuf::from("/opt/msys2-cross/bin"),
            PathBuf::from("/opt/llvm-mingw/bin"),
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
        ]);
        for dir in dirs {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn checked(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{cmd:?}: {}\n{stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

fn build_sample_providers(target: &Path) -> (PathBuf, PathBuf) {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut built = Vec::new();
    for (triple, linker_env, gcc) in [
        (
            "x86_64-pc-windows-gnu",
            "CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER",
            "x86_64-w64-mingw32-gcc",
        ),
        (
            "i686-pc-windows-gnu",
            "CARGO_TARGET_I686_PC_WINDOWS_GNU_LINKER",
            "i686-w64-mingw32-gcc",
        ),
    ] {
        let mut cmd = Command::new(env!("CARGO"));
        cmd.current_dir(manifest_dir.join("tests/dll"))
            .env("CARGO_TARGET_DIR", target)
            .args([
                "build",
                "--release",
                "--frozen",
                "--target",
                triple,
                "-p",
                "sample-provider",
            ]);
        if env::var_os(linker_env).is_none() {
            if let Some(cc) = find_mingw(gcc) {
                cmd.env(linker_env, cc);
            }
        }
        checked(&mut cmd);
        let path = target.join(triple).join("release/sample_provider.dll");
        assert!(path.is_file(), "missing {}", path.display());
        built.push(path);
    }
    (built.remove(0), built.remove(0))
}

fn check_elf64(path: &Path) {
    if cfg!(target_os = "macos") {
        let mut header = [0u8; 8];
        fs::File::open(path)
            .unwrap()
            .read_exact(&mut header)
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(header[0..4].try_into().unwrap()),
            0xfeed_facf,
            "{} is not 64-bit Mach-O",
            path.display()
        );
        assert_eq!(
            u32::from_le_bytes(header[4..8].try_into().unwrap()),
            0x0100_0007,
            "{} is not x86-64 Mach-O",
            path.display()
        );
        return;
    }
    let mut header = [0u8; 5];
    fs::File::open(path)
        .unwrap()
        .read_exact(&mut header)
        .unwrap();
    assert_eq!(&header[..4], b"\x7fELF", "{} is not ELF", path.display());
    assert_eq!(header[4], 2, "{} is not ELF64", path.display());
}

fn isolated(app: &Path, exe: &str, arch: &str, wine: &Path, args: &[&str]) -> Output {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let runner = if cfg!(target_os = "macos") {
        "src/isolated-run-macos.sh"
    } else {
        "src/isolated-run.sh"
    };
    Command::new("bash")
        .arg(root.join(runner))
        .arg(app)
        .args([exe, arch])
        .arg(wine)
        .args(args)
        .output()
        .unwrap()
}

fn sample_dll_arg(staged: &Path, rel: &str) -> String {
    if cfg!(target_os = "macos") {
        let full = staged.join(rel).canonicalize().unwrap();
        format!("Z:{}", full.to_str().unwrap().replace('/', "\\"))
    } else {
        format!(r"Z:\app\{}", rel.replace('/', "\\"))
    }
}

fn combined(out: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn parse_row_addr(stdout: &str) -> u64 {
    let hex = stdout
        .lines()
        .find_map(|l| l.strip_prefix("DUAL row=0x"))
        .unwrap_or_else(|| panic!("missing DUAL row= line in:\n{stdout}"));
    u64::from_str_radix(hex, 16).unwrap()
}

fn parse_addrs(stdout: &str) -> (u64, u64, u64) {
    let line = stdout
        .lines()
        .find(|l| l.starts_with("DUAL addrs "))
        .unwrap_or_else(|| panic!("missing DUAL addrs line in:\n{stdout}"));
    let field = |k: &str| {
        let hex = line
            .split_whitespace()
            .find_map(|w| w.strip_prefix(k))
            .unwrap_or_else(|| panic!("missing {k} in {line}"));
        u64::from_str_radix(hex, 16).unwrap()
    };
    (field("code=0x"), field("stack=0x"), field("heap=0x"))
}

fn assert_low_addrs(stdout: &str, memory: &str) {
    let limit = match memory {
        "low31" => 1u64 << 31,
        "low32" => 1u64 << 32,
        _ => return,
    };
    let (code, stack, heap) = parse_addrs(stdout);
    assert!(code < limit, "{memory}: code={code:#x} >= {limit:#x}");
    assert!(stack < limit, "{memory}: stack={stack:#x} >= {limit:#x}");
    assert!(heap < limit, "{memory}: heap={heap:#x} >= {limit:#x}");
}

fn assert_early_exit(exe: &Path, code: i32) {
    let out = Command::new(exe)
        .env("WINEPREFIX", "/nonexistent")
        .env("WINESERVER", "/nonexistent")
        .env("WINE_LIBDIR", "/nonexistent")
        .args(["--exit", &code.to_string()])
        .output()
        .unwrap();
    let text = combined(&out);
    assert_eq!(
        out.status.code(),
        Some(code),
        "early exit on {}: {}\n{text}",
        exe.display(),
        out.status
    );
    assert!(
        text.contains("DUAL_MAIN_ENTERED"),
        "expected DUAL_MAIN_ENTERED in:\n{text}"
    );
    assert!(!text.contains("DUAL PASS"), "unexpected Wine boot:\n{text}");
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let ty = entry.file_type().unwrap();
        if ty.is_symlink() {
            symlink(fs::read_link(&from).unwrap(), &to).unwrap();
        } else if ty.is_dir() {
            copy_tree(&from, &to);
        } else {
            fs::copy(&from, &to).unwrap();
        }
    }
}

fn build_dual(
    target_dir: &Path,
    single: bool,
    memory: &str,
    release: bool,
    laa: Option<bool>,
    dlls: &[&Path],
) -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dual/Cargo.toml");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"));
    cmd.env("CARGO_TARGET_DIR", target_dir)
        .args(["build", "--target", "dual", "--memory", memory, "--frozen"])
        .arg("--manifest-path")
        .arg(&manifest);
    if single {
        cmd.arg("--single-elf");
    }
    if release {
        cmd.arg("--release");
    }
    if let Some(enabled) = laa {
        cmd.arg(if enabled {
            "--large-address-aware"
        } else {
            "--no-large-address-aware"
        });
    }
    for dll in dlls {
        cmd.arg("--dll").arg(dll);
    }
    let stdout = checked(&mut cmd);
    let path = stdout
        .lines()
        .find_map(|s| s.strip_prefix("Winelib: "))
        .unwrap_or_else(|| panic!("missing Winelib: line in:\n{stdout}"));
    PathBuf::from(path)
}

fn run_bundle_case(name: &str, memory: &str, release: bool, laa: Option<bool>, full_matrix: bool) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let _temp = Temp(dir.clone());
    let wine = wine_root();
    let expect_laa = laa.unwrap_or(memory != "low31");

    let (pe64, pe32) = if full_matrix {
        let (a, b) = build_sample_providers(&dir);
        (Some(a), Some(b))
    } else {
        (None, None)
    };

    let mut dlls: Vec<&Path> = Vec::new();
    if let Some(p) = pe32.as_deref() {
        dlls.push(p);
    }
    if cfg!(target_os = "macos") {
        if let Some(p) = pe64.as_deref() {
            dlls.push(p);
        }
    }
    let launch = build_dual(&dir, false, memory, release, laa, &dlls);
    assert_eq!(launch.file_name().unwrap(), "launch");
    let app = launch.parent().unwrap().to_path_buf();
    check_elf64(&launch);
    assert_ne!(
        fs::metadata(&launch).unwrap().permissions().mode() & 0o111,
        0
    );
    if cfg!(target_os = "macos") {
        check_elf64(&app.join("x86_64-unix/winelib_bridge.so"));
        assert!(app.join("x86_64-windows/dual_check.exe").is_file());
        assert!(app.join("x86_64-windows/winelib_bridge.dll").is_file());
        assert!(app.join("i386-windows/dual_check.exe").is_file());
        assert!(app.join("i386-windows/winelib_bridge.dll").is_file());
        if let Some(pe64_path) = &pe64 {
            assert_eq!(
                fs::read(app.join("x86_64-windows/sample_provider.dll")).unwrap(),
                fs::read(pe64_path).unwrap()
            );
        }
    } else {
        let exe_so = app.join("dual_check.exe.so");
        check_elf64(&exe_so);
        assert!(app.join("i386-windows/dual_check.exe").is_file());
        assert!(app.join("i386-windows/winelib_bridge.dll").is_file());
        let link = app.join("x86_64-unix/winelib_bridge.so");
        assert_eq!(
            fs::read_link(&link).unwrap(),
            Path::new("../dual_check.exe.so")
        );
    }
    if let Some(pe32_path) = &pe32 {
        assert_eq!(
            fs::read(app.join("i386-windows/sample_provider.dll")).unwrap(),
            fs::read(pe32_path).unwrap()
        );
    }

    // 1. Early exit without Wine.
    assert_early_exit(&launch, 37);

    // Stage a copy with PE64 sample_provider.dll under x86_64-windows/ when testing custom DLLs.
    let staged = dir.join("staged-app");
    copy_tree(&app, &staged);
    if !cfg!(target_os = "macos") {
        if let Some(pe64_path) = &pe64 {
            fs::create_dir_all(staged.join("x86_64-windows")).unwrap();
            fs::copy(pe64_path, staged.join("x86_64-windows/sample_provider.dll")).unwrap();
        }
    }

    let expected_pass = |abi: &str, width: u32, launched: &str, payload: &str, dll: bool| {
        format!(
            "DUAL PASS abi={abi} width={width} memory={memory} launched={launched} payload={payload} dll={dll}"
        )
    };

    // 2. Run Win64 and WoW64 (and extra checks when full_matrix is enabled) in parallel batches on the SAME built artifact.
    let mut jobs: Vec<Job> = Vec::new();
    {
        let staged = staged.clone();
        let wine = wine.clone();
        let memory = memory.to_string();
        let has_dll = pe64.is_some();
        let expected = expected_pass("win64", 64, "none", "moved-payload-64", has_dll);
        jobs.push((
            "win64",
            Box::new(move || {
                let dll_arg =
                    has_dll.then(|| sample_dll_arg(&staged, "x86_64-windows/sample_provider.dll"));
                let args: Vec<&str> = match dll_arg.as_deref() {
                    Some(path) => vec!["--win64", "--sample-dll", path],
                    None => vec!["--win64"],
                };
                let out = isolated(&staged, "launch", "dual", &wine, &args);
                let text = combined(&out);
                assert!(
                    out.status.success()
                        && text.lines().any(|l| l == expected)
                        && text.lines().any(|l| l == "clean-exit"),
                    "win64 failed: {}\n{text}",
                    out.status
                );
                assert_low_addrs(&text, &memory);
            }),
        ));
    }
    {
        let staged = staged.clone();
        let wine = wine.clone();
        let memory = memory.to_string();
        let has_dll = pe32.is_some();
        let expected = expected_pass("wow64", 32, "none", "moved-payload-32", has_dll);
        jobs.push((
            "wow64",
            Box::new(move || {
                let dll_arg =
                    has_dll.then(|| sample_dll_arg(&staged, "i386-windows/sample_provider.dll"));
                let args: Vec<&str> = match dll_arg.as_deref() {
                    Some(path) => vec!["--wow64", "--sample-dll", path],
                    None => vec!["--wow64"],
                };
                let out = isolated(&staged, "launch", "dual", &wine, &args);
                let text = combined(&out);
                assert!(
                    out.status.success()
                        && text.lines().any(|l| l == expected)
                        && text.lines().any(|l| l == "clean-exit"),
                    "wow64 failed: {}\n{text}",
                    out.status
                );
                assert_low_addrs(&text, &memory);
                let row = parse_row_addr(&text);
                assert!(row > 0 && row <= u32::MAX as u64, "bad WoW64 row {row:#x}");
                assert_eq!(
                    (row >> 31) != 0,
                    expect_laa,
                    "WoW64 LAA mismatch: row={row:#x}, expect_laa={expect_laa}"
                );
            }),
        ));
    }

    if full_matrix {
        // Pre-Wine WINE_LIBDIR override failure (proves ntdll.so not loaded prior to selection).
        {
            let app = app.clone();
            let wine = wine.clone();
            jobs.push((
                "set-libdir-fail",
                Box::new(move || {
                    let out = isolated(
                        &app,
                        "launch",
                        "dual",
                        &wine,
                        &["--set-libdir", "/nonexistent", "--win64"],
                    );
                    let text = combined(&out);
                    assert!(
                        !out.status.success()
                            && text.contains("DUAL_MAIN_ENTERED")
                            && !text.contains("DUAL PASS"),
                        "set-libdir should fail after main(): {}\n{text}",
                        out.status
                    );
                }),
            ));
        }
        // Pre-Wine multi-threaded fail-closed.
        {
            let app = app.clone();
            let wine = wine.clone();
            jobs.push((
                "spawn-leak",
                Box::new(move || {
                    let out = isolated(&app, "launch", "dual", &wine, &["--spawn-leak", "--win64"]);
                    let text = combined(&out);
                    assert!(
                        !out.status.success()
                            && text.contains("DUAL_MAIN_ENTERED")
                            && !text.contains("DUAL PASS"),
                        "spawn-leak should fail closed: {}\n{text}",
                        out.status
                    );
                }),
            ));
        }

        if memory == "mixed" {
            // Pre-Wine WINEPREFIX selection.
            {
                let app = app.clone();
                let wine = wine.clone();
                let expected = expected_pass("win64", 64, "none", "moved-payload-64", false);
                let prefix = if cfg!(target_os = "macos") {
                    dir.join("selected-prefix").to_str().unwrap().to_owned()
                } else {
                    "/test/selected-prefix".to_owned()
                };
                jobs.push((
                    "set-prefix",
                    Box::new(move || {
                        let out = isolated(
                            &app,
                            "launch",
                            "dual",
                            &wine,
                            &["--set-prefix", &prefix, "--win64"],
                        );
                        let text = combined(&out);
                        assert!(
                            out.status.success()
                                && text.contains(&format!("DUAL prefix={prefix} ready=true"))
                                && (cfg!(target_os = "macos")
                                    || text.contains(&format!(
                                        "created the configuration directory '{prefix}'"
                                    )))
                                && text.lines().any(|l| l == expected)
                                && text.lines().any(|l| l == "clean-exit"),
                            "set-prefix failed: {}\n{text}",
                            out.status
                        );
                    }),
                ));
            }
            // Cross-mode fail-closed (both directions).
            for (label, flag) in [("cross-win64", "--win64"), ("cross-wow64", "--wow64")] {
                let app = app.clone();
                let wine = wine.clone();
                jobs.push((
                    label,
                    Box::new(move || {
                        let out = isolated(&app, "launch", "dual", &wine, &[flag, "--cross-call"]);
                        let text = combined(&out);
                        assert!(
                            !out.status.success() && !text.contains("DUAL PASS"),
                            "{label} should fail closed: {}\n{text}",
                            out.status
                        );
                    }),
                ));
            }
            // Bypassed direct launch: matching succeeds with launched=*, mismatching fails closed.
            {
                let app = app.clone();
                let wine = wine.clone();
                let expected = expected_pass("win64", 64, "win64", "moved-payload-64", false);
                jobs.push((
                    "bypass-win64-ok",
                    Box::new(move || {
                        let (exe, arch) = if cfg!(target_os = "macos") {
                            ("x86_64-windows/dual_check.exe", "win64")
                        } else {
                            ("dual_check.exe.so", "wow64")
                        };
                        let out = isolated(&app, exe, arch, &wine, &["--win64"]);
                        let text = combined(&out);
                        assert!(
                            out.status.success()
                                && text.lines().any(|l| l == expected)
                                && text.lines().any(|l| l == "clean-exit"),
                            "bypass win64 ok failed: {}\n{text}",
                            out.status
                        );
                    }),
                ));
            }
            {
                let app = app.clone();
                let wine = wine.clone();
                jobs.push((
                    "bypass-win64-mismatch",
                    Box::new(move || {
                        let (exe, arch) = if cfg!(target_os = "macos") {
                            ("x86_64-windows/dual_check.exe", "win64")
                        } else {
                            ("dual_check.exe.so", "wow64")
                        };
                        let out = isolated(&app, exe, arch, &wine, &["--wow64"]);
                        let text = combined(&out);
                        assert!(
                            !out.status.success() && !text.contains("DUAL PASS"),
                            "bypass win64 mismatch should fail closed: {}\n{text}",
                            out.status
                        );
                    }),
                ));
            }
            {
                let app = app.clone();
                let wine = wine.clone();
                let expected = expected_pass("wow64", 32, "wow64", "moved-payload-32", false);
                jobs.push((
                    "bypass-wow64-ok",
                    Box::new(move || {
                        let out = isolated(
                            &app,
                            "i386-windows/dual_check.exe",
                            "wow64",
                            &wine,
                            &["--wow64"],
                        );
                        let text = combined(&out);
                        assert!(
                            out.status.success()
                                && text.lines().any(|l| l == expected)
                                && text.lines().any(|l| l == "clean-exit"),
                            "bypass wow64 ok failed: {}\n{text}",
                            out.status
                        );
                    }),
                ));
            }
            {
                let app = app.clone();
                let wine = wine.clone();
                jobs.push((
                    "bypass-wow64-mismatch",
                    Box::new(move || {
                        let out = isolated(
                            &app,
                            "i386-windows/dual_check.exe",
                            "wow64",
                            &wine,
                            &["--win64"],
                        );
                        let text = combined(&out);
                        assert!(
                            !out.status.success() && !text.contains("DUAL PASS"),
                            "bypass wow64 mismatch should fail closed: {}\n{text}",
                            out.status
                        );
                    }),
                ));
            }
        } else {
            // Constrained low31/low32 MUST reject bypassed launch BEFORE user main() runs.
            for (label, exe) in [
                ("bypass-low-win64", "dual_check.exe.so"),
                ("bypass-low-wow64", "i386-windows/dual_check.exe"),
            ] {
                let app = app.clone();
                let wine = wine.clone();
                jobs.push((
                    label,
                    Box::new(move || {
                        let out = isolated(&app, exe, "wow64", &wine, &["--exit", "0"]);
                        let text = combined(&out);
                        assert!(
                            !out.status.success() && !text.contains("DUAL_MAIN_ENTERED"),
                            "{label} should fail before user main(): {}\n{text}",
                            out.status
                        );
                    }),
                ));
            }
        }
    }

    // Run up to 2 isolated Wine jobs concurrently to keep tmpfs/RAM pressure low.
    let mut iter = jobs.into_iter();
    loop {
        let batch: Vec<_> = iter.by_ref().take(2).collect();
        if batch.is_empty() {
            break;
        }
        std::thread::scope(|scope| {
            for (_, job) in batch {
                scope.spawn(job);
            }
        });
    }

    // Verify `cargo-winelib run --target dual ... -- --win64` CLI forwarding and cleanup when --dll is omitted.
    if full_matrix && memory == "mixed" {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dual/Cargo.toml");
        let stdout = checked(
            Command::new(env!("CARGO_BIN_EXE_cargo-winelib"))
                .env("CARGO_TARGET_DIR", &dir)
                .args([
                    "run",
                    "--target",
                    "dual",
                    "--memory",
                    memory,
                    "--frozen",
                    "--manifest-path",
                ])
                .arg(&manifest)
                .args(if release { &["--release"][..] } else { &[][..] })
                .args(["--", "--win64"]),
        );
        assert!(
            stdout.contains(&expected_pass(
                "win64",
                64,
                "none",
                "moved-payload-64",
                false
            )) && stdout.contains("clean-exit"),
            "cargo-winelib run failed:\n{stdout}"
        );
        assert!(
            !app.join("i386-windows/sample_provider.dll")
                .try_exists()
                .unwrap(),
            "stale sample_provider.dll retained after bare rebuild"
        );
    }
}

fn run_single_elf_case(
    name: &str,
    memory: &str,
    release: bool,
    laa: Option<bool>,
    full_matrix: bool,
) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let _temp = Temp(dir.clone());
    let wine = wine_root();
    let expect_laa = laa.unwrap_or(memory != "low31");

    let (pe64, pe32) = if full_matrix {
        let (a, b) = build_sample_providers(&dir);
        (Some(a), Some(b))
    } else {
        (None, None)
    };

    let mut dlls: Vec<&Path> = Vec::new();
    if let Some(p) = pe32.as_deref() {
        dlls.push(p);
    }
    if cfg!(target_os = "macos") {
        if let Some(p) = pe64.as_deref() {
            dlls.push(p);
        }
    }
    let exe = build_dual(&dir, true, memory, release, laa, &dlls);
    assert_eq!(exe.file_name().unwrap(), "dual_check.dll");
    check_elf64(&exe);
    assert_ne!(fs::metadata(&exe).unwrap().permissions().mode() & 0o111, 0);
    let app = exe.parent().unwrap().to_path_buf();
    if pe32.is_none() && (!cfg!(target_os = "macos") || pe64.is_none()) {
        assert_eq!(fs::read_dir(&app).unwrap().count(), 1);
    } else {
        if pe32.is_some() {
            assert!(app.join("i386-windows/sample_provider.dll").is_file());
        }
        if cfg!(target_os = "macos") && pe64.is_some() {
            assert!(app.join("x86_64-windows/sample_provider.dll").is_file());
        }
    }

    // 1. Early exit without Wine.
    assert_early_exit(&exe, 41);

    // Stage copy with PE64 sample_provider.dll for Win64 custom DLL check.
    let staged = dir.join("staged-single");
    copy_tree(&app, &staged);
    if !cfg!(target_os = "macos") {
        if let Some(pe64_path) = &pe64 {
            fs::create_dir_all(staged.join("x86_64-windows")).unwrap();
            fs::copy(pe64_path, staged.join("x86_64-windows/sample_provider.dll")).unwrap();
        }
    }

    // Relocated + Unicode/space renamed copy (preserving any sealed --dll sidecars).
    let renamed_dir = dir.join("relocated");
    copy_tree(&app, &renamed_dir);
    let renamed_name = "renamed テスト app.dll";
    fs::rename(
        renamed_dir.join("dual_check.dll"),
        renamed_dir.join(renamed_name),
    )
    .unwrap();

    let expected_pass = |abi: &str, width: u32, payload: &str, dll: bool| {
        format!(
            "DUAL PASS abi={abi} width={width} memory={memory} launched=none payload={payload} dll={dll}"
        )
    };

    let mut jobs: Vec<Job> = Vec::new();
    {
        let staged = staged.clone();
        let wine = wine.clone();
        let memory = memory.to_string();
        let has_dll = pe64.is_some();
        let expected = expected_pass("win64", 64, "moved-payload-64", has_dll);
        jobs.push((
            "single-win64",
            Box::new(move || {
                let dll_arg =
                    has_dll.then(|| sample_dll_arg(&staged, "x86_64-windows/sample_provider.dll"));
                let args: Vec<&str> = match dll_arg.as_deref() {
                    Some(path) => vec!["--win64", "--sample-dll", path],
                    None => vec!["--win64"],
                };
                let out = isolated(&staged, "dual_check.dll", "dual", &wine, &args);
                let text = combined(&out);
                assert!(
                    out.status.success()
                        && text.lines().any(|l| l == expected)
                        && text.lines().any(|l| l == "clean-exit"),
                    "single win64 failed: {}\n{text}",
                    out.status
                );
                assert_low_addrs(&text, &memory);
            }),
        ));
    }
    {
        let staged = staged.clone();
        let wine = wine.clone();
        let memory = memory.to_string();
        let has_dll = pe32.is_some();
        let expected = expected_pass("wow64", 32, "moved-payload-32", has_dll);
        jobs.push((
            "single-wow64",
            Box::new(move || {
                let dll_arg =
                    has_dll.then(|| sample_dll_arg(&staged, "i386-windows/sample_provider.dll"));
                let args: Vec<&str> = match dll_arg.as_deref() {
                    Some(path) => vec!["--wow64", "--sample-dll", path],
                    None => vec!["--wow64"],
                };
                let out = isolated(&staged, "dual_check.dll", "dual", &wine, &args);
                let text = combined(&out);
                assert!(
                    out.status.success()
                        && text.lines().any(|l| l == expected)
                        && text.lines().any(|l| l == "clean-exit"),
                    "single wow64 failed: {}\n{text}",
                    out.status
                );
                assert_low_addrs(&text, &memory);
                let row = parse_row_addr(&text);
                assert!(row > 0 && row <= u32::MAX as u64, "bad WoW64 row {row:#x}");
                assert_eq!(
                    (row >> 31) != 0,
                    expect_laa,
                    "single WoW64 LAA mismatch: row={row:#x}, expect_laa={expect_laa}"
                );
            }),
        ));
    }

    if full_matrix {
        // Relocated + Unicode/space renamed copy on BOTH Win64 and WoW64.
        for (label, flag, abi, width, payload) in [
            ("renamed-win64", "--win64", "win64", 64, "moved-payload-64"),
            ("renamed-wow64", "--wow64", "wow64", 32, "moved-payload-32"),
        ] {
            let renamed_dir = renamed_dir.clone();
            let wine = wine.clone();
            let memory = memory.to_string();
            let expected = expected_pass(abi, width, payload, false);
            jobs.push((
                label,
                Box::new(move || {
                    let out = isolated(&renamed_dir, renamed_name, "dual", &wine, &[flag]);
                    let text = combined(&out);
                    assert!(
                        out.status.success()
                            && text.lines().any(|l| l == expected)
                            && text.lines().any(|l| l == "clean-exit"),
                        "{label} failed: {}\n{text}",
                        out.status
                    );
                    assert_low_addrs(&text, &memory);
                }),
            ));
        }

        // Pre-Wine WINE_LIBDIR & spawn-leak fail-closed checks.
        {
            let app = app.clone();
            let wine = wine.clone();
            jobs.push((
                "single-set-libdir-fail",
                Box::new(move || {
                    let out = isolated(
                        &app,
                        "dual_check.dll",
                        "dual",
                        &wine,
                        &["--set-libdir", "/nonexistent", "--win64"],
                    );
                    let text = combined(&out);
                    assert!(
                        !out.status.success()
                            && text.contains("DUAL_MAIN_ENTERED")
                            && !text.contains("DUAL PASS"),
                        "single set-libdir should fail after main(): {}\n{text}",
                        out.status
                    );
                }),
            ));
        }
        {
            let app = app.clone();
            let wine = wine.clone();
            jobs.push((
                "single-spawn-leak",
                Box::new(move || {
                    let out = isolated(
                        &app,
                        "dual_check.dll",
                        "dual",
                        &wine,
                        &["--spawn-leak", "--win64"],
                    );
                    let text = combined(&out);
                    assert!(
                        !out.status.success()
                            && text.contains("DUAL_MAIN_ENTERED")
                            && !text.contains("DUAL PASS"),
                        "single spawn-leak should fail closed: {}\n{text}",
                        out.status
                    );
                }),
            ));
        }

        if memory == "mixed" {
            // Pre-Wine WINEPREFIX selection.
            {
                let app = app.clone();
                let wine = wine.clone();
                let expected = expected_pass("win64", 64, "moved-payload-64", false);
                let prefix = if cfg!(target_os = "macos") {
                    dir.join("selected-prefix-single")
                        .to_str()
                        .unwrap()
                        .to_owned()
                } else {
                    "/test/selected-prefix".to_owned()
                };
                jobs.push((
                    "single-set-prefix",
                    Box::new(move || {
                        let out = isolated(
                            &app,
                            "dual_check.dll",
                            "dual",
                            &wine,
                            &["--set-prefix", &prefix, "--win64"],
                        );
                        let text = combined(&out);
                        assert!(
                            out.status.success()
                                && text.contains(&format!("DUAL prefix={prefix} ready=true"))
                                && (cfg!(target_os = "macos")
                                    || text.contains(&format!(
                                        "created the configuration directory '{prefix}'"
                                    )))
                                && text.lines().any(|l| l == expected)
                                && text.lines().any(|l| l == "clean-exit"),
                            "single set-prefix failed: {}\n{text}",
                            out.status
                        );
                    }),
                ));
            }
            for (label, flag) in [
                ("single-cross-win64", "--win64"),
                ("single-cross-wow64", "--wow64"),
            ] {
                let app = app.clone();
                let wine = wine.clone();
                jobs.push((
                    label,
                    Box::new(move || {
                        let out = isolated(
                            &app,
                            "dual_check.dll",
                            "dual",
                            &wine,
                            &[flag, "--cross-call"],
                        );
                        let text = combined(&out);
                        assert!(
                            !out.status.success() && !text.contains("DUAL PASS"),
                            "{label} should fail closed: {}\n{text}",
                            out.status
                        );
                    }),
                ));
            }
        }
    }

    let mut iter = jobs.into_iter();
    loop {
        let batch: Vec<_> = iter.by_ref().take(2).collect();
        if batch.is_empty() {
            break;
        }
        std::thread::scope(|scope| {
            for (_, job) in batch {
                scope.spawn(job);
            }
        });
    }

    // Bare rebuild without --dll removes staged provider and keeps single file in single/app/.
    if full_matrix && memory == "mixed" {
        let bare = build_dual(&dir, true, memory, release, laa, &[]);
        assert_eq!(bare, exe);
        assert_eq!(fs::read_dir(&app).unwrap().count(), 1);
        assert!(!fs::read(&exe)
            .unwrap()
            .windows(b"__wine_load_unix_lib".len())
            .any(|w| w == b"__wine_load_unix_lib"));
    }
}

#[test]
#[ignore = "requires new WoW64, MinGW, Windows x64/i686 Rust std and the isolated runner"]
fn dual_bundle_mixed_laa() {
    run_bundle_case("dual-bundle-mixed-laa", "mixed", false, Some(true), true);
}

#[test]
#[ignore = "requires new WoW64, MinGW and the isolated runner"]
fn dual_bundle_mixed_no_laa() {
    run_bundle_case(
        "dual-bundle-mixed-nolaa",
        "mixed",
        false,
        Some(false),
        false,
    );
}

#[test]
#[cfg(not(target_os = "macos"))]
#[ignore = "requires new WoW64, MinGW, OpenSSL dev files and the isolated runner"]
fn dual_bundle_low31() {
    run_bundle_case("dual-bundle-low31", "low31", false, None, true);
}

#[test]
#[cfg(not(target_os = "macos"))]
#[ignore = "requires new WoW64, MinGW, OpenSSL dev files and the isolated runner"]
fn dual_bundle_low32() {
    run_bundle_case("dual-bundle-low32", "low32", false, None, true);
}

#[test]
#[ignore = "requires new WoW64, MinGW, Windows x64/i686 Rust std and the isolated runner"]
fn dual_single_elf_mixed_laa() {
    run_single_elf_case("dual-single-mixed-laa", "mixed", false, Some(true), true);
}

#[test]
#[ignore = "requires new WoW64, MinGW and the isolated runner"]
fn dual_single_elf_mixed_no_laa() {
    run_single_elf_case(
        "dual-single-mixed-nolaa",
        "mixed",
        false,
        Some(false),
        false,
    );
}

#[test]
#[ignore = "requires new WoW64, MinGW, OpenSSL dev files and the isolated runner"]
fn dual_single_elf_low31() {
    run_single_elf_case("dual-single-low31", "low31", false, None, true);
}

#[test]
#[ignore = "requires new WoW64, MinGW, OpenSSL dev files and the isolated runner"]
fn dual_single_elf_low32() {
    run_single_elf_case("dual-single-low32", "low32", true, None, true);
}
