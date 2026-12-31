//! Release gates for generated paired bindings, with an independent C provider.
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Builds need no Wine tools; locate a runtime Wine for the isolated runner.
fn runtime_wine() -> PathBuf {
    if let Some(root) = env::var_os("WINELIB_WINE_ROOT") {
        return PathBuf::from(root);
    }
    let loader = env::split_paths(&env::var_os("PATH").unwrap())
        .flat_map(|dir| [dir.join("wine64"), dir.join("wine")])
        .chain([
            Path::new("/opt/wine-devel/bin/wine").to_path_buf(),
            Path::new("/opt/wine-staging/bin/wine").to_path_buf(),
            Path::new("/opt/wine-stable/bin/wine").to_path_buf(),
        ])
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

#[test]
#[ignore = "requires MinGW, Wine WoW64 and the isolated runner"]
fn release_ownership_and_callback_boundaries() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("gates-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let _temp = Temp(dir.clone());
    let fixture = root.join("tests/wow64/gates");
    fs::write(
        dir.join("Cargo.toml"),
        format!(
            r#"
[workspace]
[package]
name = "gates"
version = "0.0.0"
edition = "2021"
build = {:?}
[lib]
path = {:?}
crate-type = ["cdylib"]
[dependencies]
runtime = {{ package = "winelib", path = {:?}, features = ["wow64"] }}
[build-dependencies]
winelib-bindgen = {{ path = {:?} }}
"#,
            fixture.join("build.rs"),
            fixture.join("lib.rs"),
            root.join("../winelib"),
            root.join("../winelib-bindgen")
        ),
    )
    .unwrap();
    let dll = dir.join("probe.dll");
    assert!(Command::new("i686-w64-mingw32-gcc")
        .args(["-shared", "-O2", "-Wall", "-Werror", "-Wl,--kill-at"])
        .arg(fixture.join("provider.c"))
        .arg("-o")
        .arg(&dll)
        .status()
        .unwrap()
        .success());
    let wine = runtime_wine();
    let mixed = env::var_os("WINELIB_TEST_MIXED_SOURCE");
    let mut cases = Vec::new();
    for laa in [false, true] {
        let status = Command::new(env!("CARGO_BIN_EXE_cargo-winelib"))
            .current_dir(&dir)
            .env("CARGO_TARGET_DIR", dir.join("target"))
            .env("CARGO_NET_OFFLINE", "true")
            .args([
                "build",
                "--target",
                "wow64",
                "--memory",
                "mixed",
                "--release",
                if laa {
                    "--large-address-aware"
                } else {
                    "--no-large-address-aware"
                },
                "--dll",
            ])
            .arg(&dll)
            .status()
            .unwrap();
        assert!(status.success());
        let app = dir.join("target/winelib/wow64/release/gates/app");
        for (name, expected, entered) in [
            ("ok", "owner lifecycle and PE32 writes passed", 1),
            ("linux", "no live application stack", 0),
            ("lost", "run_hook: transport failed", 1),
            ("malformed", "run_hook: transport failed", 1),
            ("bad-data", "invalid_data callback result", 0),
            ("bad-stack", "WoW64 callback failed, status 0xc0000001", 0),
            ("panic", "panic in void callback", 0),
            ("single", "abi: 0xffffffff", 0),
            ("record", "Pair.bytes", 0),
        ] {
            if (laa || mixed.is_some()) && name != "ok" {
                continue;
            }
            let staged = dir.join(format!("{name}-{laa}"));
            fs::create_dir(&staged).unwrap();
            for sub in ["i386-windows", "x86_64-unix"] {
                fs::create_dir(staged.join(sub)).unwrap();
                for file in fs::read_dir(app.join(sub)).unwrap() {
                    let file = file.unwrap();
                    fs::copy(file.path(), staged.join(sub).join(file.file_name())).unwrap();
                }
            }
            for copy in ["late.dll", "resident.dll"] {
                fs::copy(&dll, staged.join("i386-windows").join(copy)).unwrap();
            }
            if laa {
                fs::write(staged.join("laa"), b"").unwrap();
            }
            if name != "ok" {
                fs::write(staged.join("negative"), name).unwrap();
            }
            let exe = if let Some(src) = &mixed {
                let build = dir.join(format!("mixed-{laa}"));
                fs::create_dir(&build).unwrap();
                std::os::unix::fs::symlink(&staged, build.join("app")).unwrap();
                let libdir = env::var_os("WINE_LIBDIR")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| wine.join("lib/wine"));
                assert!(Command::new("bash")
                    .current_dir(root.join("tests/wow64"))
                    .arg("mixed/build.sh")
                    .arg(src)
                    .arg(build)
                    .arg(libdir)
                    .status()
                    .unwrap()
                    .success());
                if laa {
                    "i386-windows/laa.exe"
                } else {
                    "i386-windows/normal.exe"
                }
            } else {
                "i386-windows/gates.exe"
            };
            cases.push((staged, name, expected, entered, exe));
        }
    }
    cases.sort_by_key(|(_, name, _, _, _)| *name != "ok");
    for batch in cases.chunks(2) {
        std::thread::scope(|scope| {
            for (app, name, expected, entered, exe) in batch {
                let wine = &wine;
                scope.spawn(move || {
                    let output = Command::new("bash")
                        .arg(root.join("src/isolated-run.sh"))
                        .arg(app)
                        .args([*exe, "wow64"])
                        .arg(wine)
                        .output()
                        .unwrap();
                    let text = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );
                    assert!(
                        output.status.success() == (*name == "ok")
                            && text.contains(expected)
                            && text.matches("void body entered").count() == *entered
                            && text.matches("data body entered").count()
                                == usize::from(*name == "bad-data")
                            && text.matches("direction driver entered").count()
                                == usize::from(*name == "bad-stack")
                            && !text.contains("invalid callback reentered")
                            && !text.contains("invalid call continued")
                            && !text.contains("invalid result reached DLL"),
                        "{}: {}\n{text}",
                        app.display(),
                        output.status
                    );
                    if *name == "ok" {
                        assert!(
                            text.contains("64 WoW64 round trips passed with two live 2 MiB frames")
                        );
                        if *exe != "i386-windows/gates.exe" {
                            assert!(
                                text.contains("rc=0 init=1 loads=2 calls=64,64")
                                    && text.contains("0 failures), 0 skipped"),
                                "{text}"
                            );
                        }
                        println!("{text}");
                    }
                    eprintln!("{}: {expected}", app.display());
                });
            }
        });
    }
}
