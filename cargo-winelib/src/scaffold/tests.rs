use super::*;
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::Command as ProcessCommand,
    sync::atomic::{AtomicU32, Ordering},
};

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct Temp(PathBuf);
impl Temp {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "winelib-scaffold-{}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed),
            label
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn parse_args(args: &[&str]) -> Result<Command, String> {
    parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
}

fn request(template: &str, abi: Option<&str>, path: &Path) -> Request {
    Request {
        name: "demo-app".into(),
        path: Some(path.to_string_lossy().into_owned()),
        template: Some(template.into()),
        abi: abi.map(str::to_owned),
        memory: None,
        single_file: false,
    }
}

fn read(dir: &Path, file: &str) -> String {
    fs::read_to_string(dir.join(file)).unwrap()
}

fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

#[test]
fn parses_help_list_and_errors() {
    assert!(parse_args(&["a", "--target", "dual"]).is_err());
    assert!(parse_args(&["a", "--single-elf"]).is_err());
    assert_eq!(parse_args(&["--help"]).unwrap(), Command::Help);
    assert_eq!(parse_args(&["-h"]).unwrap(), Command::Help);
    assert_eq!(parse_args(&["--list"]).unwrap(), Command::List);
    assert!(parse_args(&[])
        .unwrap_err()
        .contains("missing project name"));
    assert!(parse_args(&["a", "b"])
        .unwrap_err()
        .contains("extra argument"));
    assert!(parse_args(&["--bogus", "a"])
        .unwrap_err()
        .contains("unknown option"));
    assert!(parse_args(&["--template"])
        .unwrap_err()
        .contains("missing value"));
    let Command::New(req) = parse_args(&["--template", "nope", "a"]).unwrap() else {
        panic!();
    };
    assert!(plan(req)
        .unwrap_err()
        .to_string()
        .contains("unknown template"));
    assert!(
        parse_args(&["--template", "native", "--template", "dual", "a"])
            .unwrap_err()
            .contains("duplicate --template")
    );
    let Command::New(req) = parse_args(&["--abi", "mips", "a"]).unwrap() else {
        panic!();
    };
    assert!(plan(req).unwrap_err().to_string().contains("unknown ABI"));
    let Command::New(req) = parse_args(&["--memory", "high", "a"]).unwrap() else {
        panic!();
    };
    assert!(plan(req)
        .unwrap_err()
        .to_string()
        .contains("unknown memory"));
    assert!(parse_args(&["--single-file=1", "a"])
        .unwrap_err()
        .contains("unknown option"));
    const EMPTY_PATH: &[&str] = &["--path", "", "a"];
    let Command::New(req) = parse_args(EMPTY_PATH).unwrap() else {
        panic!();
    };
    assert!(plan(req).unwrap_err().to_string().contains("path"));
    assert!(parse_args(&["--path=out", "a"]).is_ok());
    let Command::New(req) = parse_args(&["a", "--template=wow64", "--memory=low32"]).unwrap()
    else {
        panic!();
    };
    assert_eq!(req.name, "a");
    assert_eq!(req.template.as_deref(), Some("wow64"));
    assert_eq!(req.memory.as_deref(), Some("low32"));
    assert!(!req.single_file);
}

#[test]
fn abi_selects_dual_and_single_file_templates() {
    let temp = Temp::new("select");
    let Command::New(req) = parse_args(&[
        "dual-app",
        "--path",
        &temp.path().join("dual").to_string_lossy(),
        "--abi",
        "dual",
    ])
    .unwrap() else {
        panic!();
    };
    let planned = plan(req).unwrap();
    assert_eq!(planned.template, "dual");
    assert!(planned.files[0].content.contains("abi = \"dual\""));

    let Command::New(req) = parse_args(&[
        "single-app",
        "--path",
        &temp.path().join("single").to_string_lossy(),
        "--single-file",
    ])
    .unwrap() else {
        panic!();
    };
    let planned = plan(req).unwrap();
    assert_eq!(planned.template, "native");
    assert!(planned.files[0].content.contains("abi = \"win64\""));
    assert!(planned.files[0].content.contains("single-file = true"));

    let Command::New(req) = parse_args(&[
        "single-app",
        "--path",
        &temp.path().join("single2").to_string_lossy(),
        "--template",
        "single-file",
    ])
    .unwrap() else {
        panic!();
    };
    let planned = plan(req).unwrap();
    assert_eq!(planned.template, "single-file");
    assert!(planned.files[0].content.contains("single-file = true"));
}

#[test]
fn rejects_invalid_names_and_incompatible_abis() {
    let long = "a".repeat(65);
    for name in ["", "1app", long.as_str(), "bad name"] {
        let Command::New(req) = parse_args(&[name]).unwrap() else {
            panic!();
        };
        assert!(plan(req).is_err(), "{name:?} should be rejected");
    }
    let temp = Temp::new("compat");
    let path = temp.path().join("app");
    let Command::New(req) = parse_args(&["bad/name", "--path", &path.to_string_lossy()]).unwrap()
    else {
        panic!();
    };
    assert!(plan(req).is_err());
    let err = plan(request("native", Some("dual"), &path)).unwrap_err();
    assert!(err.to_string().contains("not compatible"));
    let err = plan(request("wow64", Some("win64"), &path)).unwrap_err();
    assert!(err.to_string().contains("not compatible"));
    let err = plan(request("single-file", Some("wow64"), &path)).unwrap_err();
    assert!(err.to_string().contains("--template wow64 --single-file"));
    for template in ["dll", "callback", "com"] {
        assert!(plan(request(template, None, &path)).is_ok());
        for unsupported in ["arm64", "win32", "wow64", "dual"] {
            let err = plan(request(template, Some(unsupported), &path)).unwrap_err();
            assert!(
                err.to_string().contains("supports only win64"),
                "{template}/{unsupported}: {err}"
            );
        }
    }
}

#[test]
fn renders_dll_callback_and_com_templates_without_overwriting() {
    let temp = Temp::new("extra");
    let base = temp.path();
    let version = env!("CARGO_PKG_VERSION");

    let dll = base.join("dll-app");
    create(request("dll", None, &dll)).unwrap();
    let manifest = read(&dll, "Cargo.toml");
    assert!(manifest.starts_with("[workspace]\nmembers = [\"provider\"]"));
    assert!(manifest.contains(&format!("winelib = \"{version}\"")));
    assert!(read(&dll, "build.rs").contains(".abi(include_str!(\"contract.rs\"))"));
    assert!(read(&dll, "contract.rs").contains("pub use super::Add as add_v1;"));
    assert!(read(&dll, "src/lib.rs").contains("sample::Sample::load"));
    assert!(read(&dll, "src/lib.rs").contains("api.add_v2"));
    assert!(read(&dll, "provider/Cargo.toml").contains("crate-type = [\"cdylib\"]"));
    assert!(read(&dll, "provider/src/lib.rs").contains("pub extern \"system\" fn add_v1"));
    let readme = read(&dll, "README.md");
    assert!(readme.contains("x86_64-pc-windows-gnu"));
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        assert!(!manifest.contains("dll ="));
        assert!(readme.contains("cp target/x86_64-pc-windows-gnu/"));
    } else {
        assert!(manifest
            .contains(r#"dll = ["target/x86_64-pc-windows-gnu/release/sample_provider.dll"]"#));
    }
    assert!(fs::read_dir(base.join("dll-app")).is_ok());

    let callback = base.join("callback-app");
    create(request("callback", None, &callback)).unwrap();
    let source = read(&callback, "src/lib.rs");
    assert!(source.contains("#[winelib::callback]"));
    assert!(source.contains("windows::SetTimer"));
    assert!(source.contains("windows::PeekMessageW"));
    assert!(read(&callback, "build.rs").contains("\"SetTimer\""));

    let com = base.join("com-app");
    create(request("com", None, &com)).unwrap();
    let source = read(&com, "src/lib.rs");
    assert!(source.contains("#[winelib::implement(com::IErrorInfo)]"));
    assert!(source.contains("#[winelib::main]"));
    assert!(source.contains("w::CoInitializeEx"));
    assert!(source.contains("w::CreateStreamOnHGlobal"));
    let com_build = read(&com, "build.rs");
    assert!(com_build.contains(".s_ok_owned(") && com_build.contains("\"IErrorInfo\""));

    fs::write(dll.join("keep.txt"), b"original").unwrap();
    let before = files(&dll);
    let err = create(request("dll", None, &dll)).unwrap_err().to_string();
    assert!(err.contains("already exists"));
    assert_eq!(files(&dll), before);
    assert!(
        fs::read_dir(base).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".winelib-new-")),
        "staging directory leaked"
    );
}

#[test]
fn renders_matching_versions_and_shared_application() {
    let temp = Temp::new("render");
    let mut shared = None;
    for (template, abi) in [
        ("native", "win64"),
        ("native", "win32"),
        ("native", "arm64"),
        ("single-file", "win64"),
        ("wow64", "wow64"),
        ("dual", "dual"),
    ] {
        let dir = temp.path().join(format!("{template}-{abi}"));
        create(request(template, Some(abi), &dir)).unwrap();
        let manifest = read(&dir, "Cargo.toml");
        let version = env!("CARGO_PKG_VERSION");
        assert!(manifest.contains(&format!("winelib = \"{version}\"")));
        assert!(manifest.contains(&format!("winelib-bindgen = \"{version}\"")));
        assert!(!manifest.contains("features"));
        assert!(!dir.join(".cargo/config.toml").exists());
        let single = if template == "single-file" {
            "single-file = true\n"
        } else {
            ""
        };
        assert!(manifest.contains(&format!(
            "[package.metadata.winelib]\nabi = \"{abi}\"\n{single}\n[lib]"
        )));
        let source = read(&dir, "src/lib.rs");
        let build = read(&dir, "build.rs");
        assert!(source.contains("#[winelib::main]"));
        assert!(source.contains("winelib::thread::spawn"));
        assert!(source.contains("GetSystemTime"));
        let readme = read(&dir, "README.md");
        assert!(readme.contains("cargo fetch"));
        assert!(build.contains("winelib_bindgen::app()"));
        assert!(source.contains("#[winelib::for_abi(win32, win64, aarch64)]"));
        assert!(source.contains("api::windows::mem::new"));
        assert!(readme.contains("cargo check"));
        if template == "dual" {
            assert!(readme.contains("-- --win64"));
            assert!(readme.contains("-- --wow64"));
        }
        let pair = (source, build);
        assert_eq!(shared.get_or_insert_with(|| pair.clone()), &pair);
    }
}

#[test]
fn memory_policy_and_single_file_flags_render() {
    let temp = Temp::new("flags");
    let dir = temp.path().join("app");
    let mut req = request("wow64", None, &dir);
    req.memory = Some("low32".into());
    req.single_file = true;
    create(req).unwrap();
    assert!(read(&dir, "Cargo.toml").contains(
        "[package.metadata.winelib]\nabi = \"wow64\"\nmemory = \"low32\"\nsingle-file = true\n"
    ));
    let readme = read(&dir, "README.md");
    assert!(readme.contains("cargo winelib run --release --frozen"));
    assert!(readme.contains("`low32` memory policy"));
}

#[test]
fn destination_path_can_supply_package_name() {
    let temp = Temp::new("path-name");
    let dest = temp.path().join("nested").join("path-app");
    let dest_text = dest.to_string_lossy().into_owned();
    let Command::New(req) = parse_args(&[&dest_text]).unwrap() else {
        panic!();
    };
    let plan = plan(req).unwrap();
    assert_eq!(plan.name, "path-app");
    assert_eq!(plan.destination, dest);
    create(request("native", None, &dest)).unwrap();
    assert!(dest.join("src/lib.rs").is_file());
}

#[test]
fn refuses_existing_destination_without_writing() {
    let temp = Temp::new("overwrite");
    for kind in ["dir", "empty-dir", "file", "symlink"] {
        let dest = temp.path().join(kind);
        let before = match kind {
            "dir" => {
                fs::create_dir(&dest).unwrap();
                fs::write(dest.join("keep.txt"), b"original").unwrap();
                Some(files(&dest))
            }
            "empty-dir" => {
                fs::create_dir(&dest).unwrap();
                Some(files(&dest))
            }
            "file" => {
                fs::write(&dest, b"original").unwrap();
                None
            }
            "symlink" => {
                let target = temp.path().join("target-dir");
                fs::create_dir(&target).unwrap();
                fs::write(target.join("keep.txt"), b"original").unwrap();
                std::os::unix::fs::symlink(&target, &dest).unwrap();
                None
            }
            _ => unreachable!(),
        };
        let error = create(request("native", None, &dest))
            .unwrap_err()
            .to_string();
        assert!(error.contains("already exists"), "{kind}: {error}");
        match kind {
            "dir" => assert_eq!(files(&dest), before.unwrap()),
            "empty-dir" => assert!(files(&dest).is_empty()),
            "file" => assert_eq!(fs::read(&dest).unwrap(), b"original"),
            "symlink" => {
                assert_eq!(
                    fs::read(temp.path().join("target-dir/keep.txt")).unwrap(),
                    b"original"
                );
                assert!(!fs::symlink_metadata(&dest).unwrap().file_type().is_file());
            }
            _ => unreachable!(),
        }
    }
    assert!(
        fs::read_dir(temp.path()).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".winelib-new-")),
        "staging directory leaked"
    );
}

#[test]
fn nested_destination_is_created() {
    let temp = Temp::new("nested");
    let dest = temp.path().join("a").join("b").join("deep-app");
    create(request("native", None, &dest)).unwrap();
    assert!(dest.join("Cargo.toml").is_file());
    assert!(!dest.join(".cargo/config.toml").exists());
    assert!(dest.join("build.rs").is_file());
    assert!(dest.join("src/lib.rs").is_file());
    assert!(dest.join("README.md").is_file());
}

fn localize_manifest(manifest: &str, repo: &Path) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let winelib = repo.join("winelib").display().to_string();
    let bindgen = repo.join("winelib-bindgen").display().to_string();
    let manifest = manifest.replace(
        &format!("winelib = \"{version}\""),
        &format!("winelib = {{ path = {winelib:?} }}"),
    );
    manifest.replace(
        &format!("winelib-bindgen = \"{version}\""),
        &format!("winelib-bindgen = {{ path = {bindgen:?} }}"),
    )
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn workspace_members_select_independently_and_reuse_the_runtime() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let temp = Temp::new("workspace");
    let root = temp.path();
    fs::write(root.join("Cargo.toml"), "[workspace]\nresolver='2'\nmembers=['wide','narrow','both']\n[workspace.metadata.winelib]\nabi='dual'\n").unwrap();
    for (name, settings) in [
        ("wide", "abi='win64'"),
        ("narrow", "abi='wow64'\nmemory='low31'"),
        ("both", ""),
    ] {
        let dir = root.join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("Cargo.toml"),format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nwinelib={{path={:?}}}\n[build-dependencies]\nwinelib-bindgen={{path={:?}}}\n[package.metadata.winelib]\n{settings}\n",repo.join("winelib"),repo.join("winelib-bindgen"))).unwrap();
        fs::write(dir.join("build.rs"), templates::APP_BUILD_RS).unwrap();
        fs::write(dir.join("src/lib.rs"), templates::APP_LIB_RS).unwrap();
    }
    let check = |policy: &str, incremental: bool| {
        let result = ProcessCommand::new(env!("CARGO"))
            .current_dir(root)
            .args(["check", "--workspace", "--offline", "--message-format=json"])
            .env("CARGO_TARGET_DIR", root.join("target"))
            .env_remove("WINELIB_CLI_SELECTION")
            .env_remove("WINELIB_TARGET")
            .env_remove("WINELIB_MEMORY")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stderr),
            String::from_utf8_lossy(&result.stdout)
        );
        let mut configs = BTreeMap::new();
        let mut runtimes = 0;
        for line in result
            .stdout
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
        {
            let msg: serde_json::Value = serde_json::from_slice(line).unwrap();
            if msg["reason"] == "compiler-artifact" {
                let name = msg["target"]["name"].as_str().unwrap();
                if name == "winelib" {
                    runtimes += 1;
                }
                if incremental && matches!(name, "winelib" | "wide" | "both" | "narrow") {
                    assert_eq!(msg["fresh"], name != "narrow", "{name}");
                }
            } else if msg["reason"] == "build-script-executed" {
                for pair in msg["env"].as_array().unwrap() {
                    if pair[0] == "WINELIB_APP_MARKER" {
                        configs.insert(
                            msg["package_id"].as_str().unwrap().to_owned(),
                            pair[1].as_str().unwrap().to_owned(),
                        );
                    }
                }
            }
        }
        assert_eq!(runtimes, 1);
        for (name, expected) in [
            ("wide", "x86_64_native"),
            ("narrow", policy),
            ("both", "dual_mixed"),
        ] {
            assert!(
                configs.iter().any(|(id, marker)| id.contains(name)
                    && marker == &format!("__winelib_v3_{expected}")),
                "{configs:?}"
            );
        }
    };
    check("wow64_low31", false);
    let manifest = root.join("narrow/Cargo.toml");
    fs::write(
        &manifest,
        fs::read_to_string(&manifest)
            .unwrap()
            .replace("low31", "low32"),
    )
    .unwrap();
    check("wow64_low32", true);
}

#[test]
fn generated_projects_check_with_local_dependencies() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let target_dir = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.join("target"))
        .join("scaffold-check");
    let temp = Temp::new("check");
    for (template, name, expected_abi) in [
        ("native", "native-app", "win64"),
        ("single-file", "single-file-app", "win64"),
        ("wow64", "wow64-app", "wow64"),
        ("dual", "dual-app", "dual"),
        ("dll", "dll-app", "win64"),
        ("callback", "callback-app", "win64"),
        ("com", "com-app", "win64"),
    ] {
        let dir = temp.path().join(template);
        let req = Request {
            name: name.into(),
            path: Some(dir.to_string_lossy().into_owned()),
            template: Some(template.into()),
            abi: None,
            memory: None,
            single_file: false,
        };
        create(req).unwrap();
        let manifest_path = dir.join("Cargo.toml");
        let manifest = fs::read_to_string(&manifest_path).unwrap();
        let localized = localize_manifest(&manifest, repo);
        assert_ne!(localized, manifest);
        assert!(localized.contains("path ="));
        assert!(!localized.contains(&format!(
            "winelib-bindgen = \"{}\"",
            env!("CARGO_PKG_VERSION")
        )));
        fs::write(&manifest_path, localized).unwrap();
        // A shared application also compiles with the wrong ABI. Check the
        // actual build-script selection, not just compilation success.
        let expected_cfg = if expected_abi == "win64" {
            "x86_64"
        } else {
            expected_abi
        };
        let source = read(&dir, "src/lib.rs");
        fs::write(dir.join("src/lib.rs"), format!(
            "{source}\n#[cfg(not(winelib_target = {expected_cfg:?}))]\ncompile_error!(\"wrong ABI\");\n"
        )).unwrap();
        let output = ProcessCommand::new(env!("CARGO"))
            .current_dir(&dir)
            .args(["check", "--workspace", "--offline"])
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("WINELIB_CLI_SELECTION")
            .env_remove("WINELIB_TARGET")
            .env_remove("WINELIB_MEMORY")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{template} check failed for target {expected_abi}:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!dir.join(".cargo/config.toml").exists());
    }
}
