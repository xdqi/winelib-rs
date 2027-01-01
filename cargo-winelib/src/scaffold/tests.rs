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

fn request(template: &str, target: Option<&str>, path: &Path) -> Request {
    Request {
        name: "demo-app".into(),
        path: Some(path.to_string_lossy().into_owned()),
        template: Some(template.into()),
        target: target.map(str::to_owned),
        memory: None,
        single_elf: false,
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
    let Command::New(req) = parse_args(&["--target", "mips", "a"]).unwrap() else {
        panic!();
    };
    assert!(plan(req)
        .unwrap_err()
        .to_string()
        .contains("unknown target"));
    let Command::New(req) = parse_args(&["--memory", "high", "a"]).unwrap() else {
        panic!();
    };
    assert!(plan(req)
        .unwrap_err()
        .to_string()
        .contains("unknown memory"));
    assert!(parse_args(&["--single-elf=1", "a"])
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
    assert!(!req.single_elf);
}

#[test]
fn target_selects_dual_and_single_elf_templates() {
    let temp = Temp::new("select");
    let Command::New(req) = parse_args(&[
        "dual-app",
        "--path",
        &temp.path().join("dual").to_string_lossy(),
        "--target",
        "dual",
    ])
    .unwrap() else {
        panic!();
    };
    let planned = plan(req).unwrap();
    assert_eq!(planned.template, "dual");
    assert_eq!(planned.target, "dual");

    let Command::New(req) = parse_args(&[
        "single-app",
        "--path",
        &temp.path().join("single").to_string_lossy(),
        "--single-elf",
    ])
    .unwrap() else {
        panic!();
    };
    let planned = plan(req).unwrap();
    assert_eq!(planned.template, "native");
    assert_eq!(planned.target, "x86_64");
    assert!(planned.single_elf);

    let Command::New(req) = parse_args(&[
        "single-app",
        "--path",
        &temp.path().join("single2").to_string_lossy(),
        "--template",
        "single-elf",
    ])
    .unwrap() else {
        panic!();
    };
    let planned = plan(req).unwrap();
    assert_eq!(planned.template, "single-elf");
    assert!(planned.single_elf);
}

#[test]
fn rejects_invalid_names_and_incompatible_targets() {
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
    let err = plan(request("wow64", Some("x86_64"), &path)).unwrap_err();
    assert!(err.to_string().contains("not compatible"));
    let err = plan(request("single-elf", Some("wow64"), &path)).unwrap_err();
    assert!(err.to_string().contains("--template wow64 --single-elf"));
    for template in ["dll", "callback", "com"] {
        assert_eq!(
            plan(request(template, None, &path)).unwrap().target,
            "x86_64"
        );
        for unsupported in ["aarch64", "i386", "wow64", "dual"] {
            let err = plan(request(template, Some(unsupported), &path)).unwrap_err();
            assert!(
                err.to_string().contains("supports only native x86_64"),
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
    assert!(readme.contains("--target x86_64"));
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
    assert!(com_build.contains(".com_typed(") && com_build.contains("\"IErrorInfo\""));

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
fn renders_published_versions_and_real_api_patterns() {
    let temp = Temp::new("render");
    let base = temp.path();
    let cases = [
        ("native", None, "x86_64"),
        ("single-elf", None, "x86_64"),
        ("wow64", None, "wow64"),
        ("dual", None, "dual"),
    ];
    let version = env!("CARGO_PKG_VERSION");
    for (template, target, expected_target) in cases {
        let dir = base.join(template);
        create(request(template, target, &dir)).unwrap();
        let manifest = read(&dir, "Cargo.toml");
        assert!(manifest.starts_with("[workspace]\n"));
        assert!(manifest.contains("winelib-bindgen = \""));
        assert!(manifest.contains(version), "{template}: missing version");
        assert!(
            !manifest.contains("path ="),
            "{template}: must use registry deps"
        );
        assert_eq!(
            read(&dir, ".cargo/config.toml"),
            format!("[env]\nWINELIB_TARGET = \"{expected_target}\"\n")
        );
        let source = read(&dir, "src/lib.rs");
        let build = read(&dir, "build.rs");
        assert!(source.contains("#[winelib::main]"));
        assert!(source.contains("winelib::thread::spawn"));
        assert!(source.contains("GetSystemTime"));
        let readme = read(&dir, "README.md");
        assert!(readme.contains("cargo fetch"));
        match template {
            "native" => {
                assert!(manifest.contains("crate-type = [\"staticlib\"]"));
                assert!(manifest.contains(&format!("winelib = \"{version}\"")));
                assert!(build.contains("winelib_bindgen::builder()"));
                assert!(source.contains("include!(concat!(env!(\"OUT_DIR\"), \"/bindings.rs\"))"));
                assert!(readme.contains("--target x86_64"));
                assert!(!readme.contains("--single-elf"));
            }
            "single-elf" => {
                assert!(manifest.contains("crate-type = [\"staticlib\"]"));
                assert!(readme.contains("--single-elf"));
                assert!(readme.contains("--target x86_64"));
            }
            "wow64" => {
                assert!(manifest.contains("crate-type = [\"cdylib\"]"));
                assert!(manifest.contains("features = [\"wow64\"]"));
                assert!(build.contains("winelib_bindgen::wow64_app()"));
                assert!(source.contains("windows::mem::new"));
                assert!(!source.contains("/bindings.rs"));
                assert!(readme.contains("--target wow64"));
            }
            "dual" => {
                assert!(manifest.contains("crate-type = [\"lib\", \"staticlib\"]"));
                assert!(manifest.contains("features = [\"wow64\"]"));
                assert!(build.contains("winelib_bindgen::app()"));
                assert!(source.contains("#[winelib::for_abi(win32, win64, aarch64)]"));
                assert!(source.contains("api::windows::mem::new"));
                assert!(source.contains("winelib::Launch::win64"));
                assert!(source.contains("winelib::Launch::wow64"));
                assert!(readme.contains("--target dual"));
                assert!(readme.contains("-- --win64"));
                assert!(readme.contains("-- --wow64"));
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn memory_policy_and_single_elf_flags_render() {
    let temp = Temp::new("flags");
    let dir = temp.path().join("app");
    let mut req = request("wow64", None, &dir);
    req.memory = Some("low32".into());
    req.single_elf = true;
    create(req).unwrap();
    assert_eq!(
        read(&dir, ".cargo/config.toml"),
        "[env]\nWINELIB_TARGET = \"wow64\"\nWINELIB_MEMORY = \"low32\"\n"
    );
    let readme = read(&dir, "README.md");
    assert!(readme.contains("cargo winelib run --single-elf --target wow64"));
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
    assert!(dest.join(".cargo/config.toml").is_file());
    assert!(dest.join("build.rs").is_file());
    assert!(dest.join("src/lib.rs").is_file());
    assert!(dest.join("README.md").is_file());
}

fn localize_manifest(manifest: &str, repo: &Path) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let winelib = repo.join("winelib").display().to_string();
    let bindgen = repo.join("winelib-bindgen").display().to_string();
    let manifest = manifest.replace(
        &format!("winelib = {{ version = \"{version}\", features = [\"wow64\"] }}"),
        &format!("winelib = {{ path = {winelib:?}, features = [\"wow64\"] }}"),
    );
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
fn generated_projects_check_with_local_dependencies() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let target_dir = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.join("target"))
        .join("scaffold-check");
    let temp = Temp::new("check");
    for (template, name, expected_target) in [
        ("native", "native-app", "x86_64"),
        ("single-elf", "single-elf-app", "x86_64"),
        ("wow64", "wow64-app", "wow64"),
        ("dual", "dual-app", "dual"),
        ("dll", "dll-app", "x86_64"),
        ("callback", "callback-app", "x86_64"),
        ("com", "com-app", "x86_64"),
    ] {
        let dir = temp.path().join(template);
        let req = Request {
            name: name.into(),
            path: Some(dir.to_string_lossy().into_owned()),
            template: Some(template.into()),
            target: None,
            memory: None,
            single_elf: false,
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
        let selection = crate::selection::Selection::new_for_host(
            crate::selection::normalize_host_target(None).unwrap(),
            Some(expected_target),
            None,
            None,
        )
        .unwrap();
        let output = ProcessCommand::new(env!("CARGO"))
            .current_dir(&dir)
            .args([
                "check",
                "--workspace",
                "--offline",
                "--target",
                selection.rust_triple(),
            ])
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("WINELIB_TARGET")
            .env_remove("WINELIB_MEMORY")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{template} check failed for target {expected_target}:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(dir.join(".cargo/config.toml").is_file());
    }
}
