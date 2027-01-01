//! Link a Rust library into a Linux or macOS application started by Wine.
//!
//! Install with `cargo install cargo-winelib --locked`. Start with the
//! [application guide](https://docs.rs/winelib/0.4.0/winelib/) for `Cargo.toml`,
//! `build.rs` and `src/lib.rs`. Run from the application directory:
//!
//! ```sh
//! cargo fetch
//! cargo winelib build --target x86_64 --release --frozen
//! cargo winelib run --target x86_64 --release --frozen
//! ```
//!
//! `build` prints the launcher path. Keep its output directory together.
//! `run` uses a disposable, headless Wine prefix with a timeout. On Linux it
//! requires bubblewrap and unprivileged namespaces; the **build** runs outside
//! it. Build only trusted projects and DLLs.
//!
//! The CLI is MIT-licensed. Wine startup and bridge code compiled into the
//! application has its own [license and linking exception](https://github.com/xdqi/winelib-rs/blob/v0.4.0/LICENSE).
//!
//! # Selection
//!
//! - `--manifest-path` must name an application package, not a virtual workspace.
//!   Builds resolve offline. Use `cargo fetch` to cache the full dependency
//!   graph, or `cargo fetch --locked` if the lockfile is already up to date.
//! - `--target i386` and Linux x86-64 `--target x86_64` link native Unix Wine
//!   applications. `--target wow64` pairs a 64-bit host application with a PE32
//!   bridge; macOS x86-64 `--target x86_64` and Linux ARM64 `--target x86_64` /
//!   `--target aarch64` use paired PE64 bridges; `--target dual` compiles
//!   multiple backends into one executable (ELF64 on Linux, Mach-O on macOS)
//!   for runtime selection. Use `--dll PATH` repeatedly to stage trusted PE
//!   dependencies explicitly.
//! - `--memory` selects `native` (Linux native targets and macOS `x86_64`),
//!   `mixed` (WoW64, Linux AArch64 targets, and `dual`; rejected on macOS
//!   `x86_64`), or `low31` / `low32` (64-bit hosts; on macOS, `low31` and
//!   `low32` require `--single-elf`). `--single-elf` packages the application
//!   and its PE/EXE bootstrap into one executable (ELF on Linux, Mach-O on
//!   macOS); it does not embed Wine, while `--dll` still stages separate
//!   business DLLs alongside or inside the payload as required by the target.
//! - Building needs only the host toolchain (and matching MinGW compiler for
//!   paired PE targets); no Wine installation is used. `run` discovers a
//!   runtime Wine and honors `WINELIB_WINE_ROOT` (the Wine installation prefix,
//!   not the Wine user prefix). See the
//!   [setup and linking guide](https://github.com/xdqi/winelib-rs/blob/v0.4.0/docs/guide.md#quick-start).
mod doctor;
mod dual;
mod image;
mod inspect;
mod link;
mod manifest;
mod scaffold;
mod selection;
mod size;
mod test_runner;
mod wine;
mod wow64;

use selection::Selection;
use serde_json::Value;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use winelib_bindgen::Target;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const HELP: &str = "cargo winelib doctor [--target TARGET] [--build-only|--runtime-only] [--json]\ncargo winelib inspect [diff|check-abi|skeleton] DLL [PATH] [--json]\ncargo winelib new NAME [--target TARGET] [--single-elf]\ncargo winelib size FILE_OR_DIR...\ncargo winelib test [--test PACKAGE] [FILTER] [--list] [--ignored|--include-ignored] [--skip NAME] [--exact] [--isolate] [--test-threads N] [--timeout SECONDS] [--all-backends|--backend NAME] [build options]\ncargo winelib <build|run> [--target x86_64|aarch64|i386|wow64|dual] [--host-target TRIPLE] [--memory native|mixed|low31|low32] [--single-elf] [--release [--optimize-size]] [--manifest-path PATH] [--frozen] [-- <args>...]\nPaired targets: [--dll PATH]... (WoW64/dual/macOS x86_64/Linux ARM64) [--large-address-aware|--no-large-address-aware] (WoW64/dual only; macOS dual low31/low32 require --single-elf)";
fn check(c: &mut Command) -> Result<()> {
    let status = c.status()?;
    if !status.success() {
        return Err(format!("{}: {status}", c.get_program().to_string_lossy()).into());
    }
    Ok(())
}
fn output(c: &mut Command) -> Result<Vec<u8>> {
    let o = c.stderr(Stdio::inherit()).output()?;
    if !o.status.success() {
        return Err(format!("{}: {}", c.get_program().to_string_lossy(), o.status).into());
    }
    Ok(o.stdout)
}
fn run() -> Result<()> {
    selection::probe()?;
    let mut args = env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("winelib") {
        args.next();
    }
    let command = args.next();
    let testing = command.as_deref() == Some("test");
    let mut tests = test_runner::Options::default();
    let mut suite = None;
    let mut backend = None;
    let launch = match command.as_deref() {
        Some("doctor") => return doctor::run(args.collect()),
        Some("inspect") => return inspect::run(args.collect()),
        Some("new") => return scaffold::run(args.collect()),
        Some("size") => return size::run(args.collect()),
        Some("build") => false,
        Some("run" | "test") => true,
        Some("--help" | "-h") => {
            println!("{HELP}");
            return Ok(());
        }
        _ => return Err(HELP.into()),
    };
    let mut manifest = PathBuf::from("Cargo.toml");
    let mut host_target = None;
    let mut target = None;
    let mut memory = None;
    let mut laa = None;
    let mut options = wow64::Options::default();
    let mut single = false;
    let mut release = false;
    let mut optimize_size = false;
    let mut lock = "--offline";
    let mut app_args = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--test" if testing && suite.is_none() => suite = Some(args.next().ok_or(HELP)?),
            "--list" if testing => tests.list = true,
            "--exact" if testing => tests.exact = true,
            "--isolate" if testing => tests.isolate = true,
            "--skip" if testing => {
                let skip = args.next().ok_or(HELP)?;
                if skip.is_empty() || skip.contains(['\r', '\n']) {
                    return Err("invalid --skip pattern".into());
                }
                tests.skip.push(skip);
            }
            "--ignored" | "--include-ignored" if testing && tests.mode.is_none() => {
                tests.mode = Some(arg[2..].to_owned())
            }
            "--timeout" if testing && tests.timeout.is_none() => {
                tests.timeout = Some(test_runner::number(&arg, &args.next().ok_or(HELP)?, 3600)?)
            }
            "--test-threads" if testing && tests.jobs.is_none() => {
                tests.jobs = Some(test_runner::number(&arg, &args.next().ok_or(HELP)?, 16)?)
            }
            _ if testing && arg.starts_with("--test-threads=") && tests.jobs.is_none() => {
                tests.jobs = Some(test_runner::number("--test-threads", &arg[15..], 16)?)
            }
            "--all-backends" if testing && backend.is_none() => backend = Some("all".to_string()),
            "--backend" if testing && backend.is_none() => backend = Some(args.next().ok_or(HELP)?),
            "--nocapture" | "--" if testing => (),
            _ if testing && !arg.starts_with('-') && tests.filter.is_none() => {
                tests.filter = Some(arg)
            }
            "--" if launch && !testing => {
                app_args.extend(args);
                break;
            }
            "--manifest-path" => manifest = PathBuf::from(args.next().ok_or(HELP)?),
            "--host-target" | "--target" | "--memory" => {
                let input = match arg.as_str() {
                    "--host-target" => &mut host_target,
                    "--target" => &mut target,
                    _ => &mut memory,
                };
                if input.replace(args.next().ok_or(HELP)?).is_some() {
                    return Err(format!("duplicate {arg}").into());
                }
            }
            "--dll" => options
                .dlls
                .push(std::path::absolute(args.next().ok_or(HELP)?)?),
            "--large-address-aware" | "--no-large-address-aware" => {
                let enabled = arg == "--large-address-aware";
                if laa.replace(enabled).is_some_and(|old| old != enabled) {
                    return Err("conflicting large-address-aware switches".into());
                }
            }
            "--single-elf" if !single => single = true,
            "--release" => release = true,
            "--optimize-size" => optimize_size = true,
            "--frozen" => lock = "--frozen",
            _ => return Err(HELP.into()),
        }
    }
    if optimize_size && !release {
        return Err("--optimize-size requires --release".into());
    }
    let mut manifest = manifest.canonicalize()?;
    if let Some(name) = suite {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err("--test expects a package name under tests/".into());
        }
        let package = manifest
            .with_file_name("tests")
            .join(name)
            .join("Cargo.toml");
        manifest = package
            .canonicalize()
            .map_err(|e| format!("cannot open Wine test package {}: {e}", package.display()))?;
    }
    let (selection, info) = Selection::discover(
        &manifest,
        lock,
        host_target.as_deref(),
        target.as_deref(),
        memory.as_deref(),
        laa,
    )?;
    if cfg!(target_os = "macos") != selection.is_macos() {
        return Err(format!(
            "cannot cross-build for host target {} on this OS",
            selection.rust_triple()
        )
        .into());
    }
    if launch && selection.is_cross() {
        return Err(format!(
            "cannot run cross-built {} artifacts on this host; use `cargo winelib build` and run on the target host",
            selection.rust_triple()
        )
        .into());
    }
    let arch = selection.arch();
    let wow64 = selection.target == "wow64";
    let pe64 = selection.is_pe64();
    let paired = wow64 || pe64;
    let dual = selection.is_dual();
    let arm64_dual = selection.is_arm64_dual();
    let macos_dual = selection.is_macos_dual();
    let has_wow64 = selection.has_wow64();
    let backends = match (dual, backend.as_deref()) {
        (false, None) => vec![selection.target],
        (true, Some("all")) if arm64_dual => vec!["win64", "wow64", "aarch64"],
        (true, Some("all")) => vec!["win64", "wow64"],
        (true, None | Some("win64")) => vec!["win64"],
        (true, Some("wow64")) => vec!["wow64"],
        (true, Some("aarch64")) if arm64_dual => vec!["aarch64"],
        _ => return Err("invalid test backend for selected target (requires dual)".into()),
    };
    if arm64_dual {
        options.validate_for_dual_arm64()?;
    } else if macos_dual {
        options.validate_for_dual_macos()?;
    } else if has_wow64 {
        options.validate_for(wow64::PeArch::I386)?;
    } else if pe64 {
        options.validate_for(wow64::PeArch::for_single_target(selection))?;
    } else if !options.dlls.is_empty() {
        return Err(
            "--dll requires --target wow64, --target dual, macOS --target x86_64, or Linux ARM64"
                .into(),
        );
    }
    eprintln!(
        "Winelib selection: {}/{}",
        selection.target, selection.memory
    );
    let pkg = info["packages"]
        .as_array()
        .ok_or("missing packages")?
        .iter()
        .find(|p| p["manifest_path"].as_str() == manifest.to_str())
        .ok_or("use the package manifest, not the virtual workspace")?;
    let target = pkg["targets"]
        .as_array()
        .ok_or("missing targets")?
        .iter()
        .find(|t| {
            t["crate_types"].as_array().is_some_and(|a| {
                a.iter()
                    .any(|s| matches!(s.as_str(), Some("staticlib" | "cdylib" | "lib" | "rlib")))
            })
        })
        .ok_or("expected a [lib] application target")?;
    let name = target["name"].as_str().ok_or("target name")?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err("unsupported crate name".into());
    }
    // Building needs no Wine installation; only `run` discovers a runtime.
    let wine = launch
        .then(|| wine::Wine::discover_runtime(selection.target))
        .transpose()?;
    if let Some(wine) = &wine {
        eprintln!("Wine: {}", wine.root.display());
    }
    let mut root = Path::new(
        info["target_directory"]
            .as_str()
            .ok_or("target directory")?,
    )
    .join("winelib");
    if selection.is_linux_arm64() {
        root = root.join("aarch64").join(selection.target);
    } else if dual {
        root = root.join("dual");
    } else if wow64 {
        root = root.join("wow64");
    } else if arch == Target::I386 {
        root = root.join("i386");
    }
    if testing {
        root = root.join("tests");
    }
    let root = root
        .join(if release { "release" } else { "debug" })
        .join(name);
    let mut cmd = selection::cargo(&manifest)?;
    selection.configure(&mut cmd);
    cmd.args([
        "rustc",
        "--lib",
        lock,
        "--message-format=json-render-diagnostics",
        "--target",
        selection.rust_triple(),
        "--manifest-path",
    ])
    .arg(&manifest);
    if release {
        cmd.arg("--release");
    }
    if optimize_size {
        cmd.args([
            "--config",
            "profile.release.opt-level=\"z\"",
            "--config",
            "profile.release.lto=\"fat\"",
            "--config",
            "profile.release.codegen-units=1",
        ]);
    }
    enum BackendTools {
        Native,
        Wow64(wow64::Tools),
        Dual(dual::Tools),
    }
    let tools = if dual {
        BackendTools::Dual(dual::Tools::configure(
            &mut cmd, release, selection, single,
        )?)
    } else if paired {
        BackendTools::Wow64(wow64::Tools::configure(
            &mut cmd, release, selection, single,
        )?)
    } else {
        cmd.args(["--crate-type", "staticlib"]);
        BackendTools::Native
    };
    if testing {
        if !cmd.get_args().any(|arg| arg == "--") {
            cmd.arg("--");
        }
        // Keep all application test constructors in the archive member extracted with main.
        cmd.args([
            "--cfg",
            "test",
            "--cfg",
            "winelib_test",
            "-Ccodegen-units=1",
        ]);
    }
    let mut configured = std::collections::BTreeSet::new();
    let mut runtimes = std::collections::BTreeSet::new();
    let mut artifact = None;
    let mut out_dir = None;
    let use_cdylib = !single && (paired || arm64_dual || macos_dual);
    let suffix = if use_cdylib {
        if cfg!(target_os = "macos") {
            ".dylib"
        } else {
            ".so"
        }
    } else {
        ".a"
    };
    for line in String::from_utf8(output(&mut cmd)?)?.lines() {
        let msg: Value = serde_json::from_str(line)?;
        if msg["reason"] == "build-script-executed" {
            if selection.check_cfgs(&msg)? {
                configured.insert(msg["package_id"].to_string());
            }
            if msg["package_id"] == pkg["id"] {
                out_dir = msg["out_dir"].as_str().map(PathBuf::from);
            }
        } else if msg["reason"] == "compiler-artifact" {
            if msg["target"]["name"] == "winelib" && msg["package_id"] != pkg["id"] {
                runtimes.insert(msg["package_id"].to_string());
            }
            if msg["package_id"] != pkg["id"] || msg["target"]["name"] != name {
                continue;
            }
            artifact = msg["filenames"]
                .as_array()
                .and_then(|files| {
                    files
                        .iter()
                        .filter_map(Value::as_str)
                        .find(|s| s.ends_with(suffix))
                })
                .map(PathBuf::from);
        }
    }
    if !runtimes.is_subset(&configured)
        || ((has_wow64 || pe64) && !configured.contains(&pkg["id"].to_string()))
    {
        return Err("missing Winelib selection in runtime or WoW64/dual build.rs; rebuild with a matching generator".into());
    }
    let artifact =
        artifact.ok_or_else(|| format!("Cargo returned no {suffix} artifact for {name}"))?;
    if testing {
        let mut nm = Command::new(selection.host_nm());
        if use_cdylib && !selection.is_macos() {
            nm.arg("-D");
        }
        let symbols = output(nm.args(["-g", "-j", "--defined-only"]).arg(&artifact))?;
        let marker = if selection.is_macos() {
            "___winelib_test_entry"
        } else {
            "__winelib_test_entry"
        };
        if !symbols
            .split(|&b| b == b'\n')
            .any(|line| line == marker.as_bytes())
        {
            return Err(
                "missing Wine test entry; use #[winelib::main] and a test-capable winelib version"
                    .into(),
            );
        }
        eprintln!("Collecting #[winelib::test] cases in the library only; use cargo test for ordinary Rust tests");
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let staging = root.join(format!("link-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&root)?;
    fs::create_dir(&staging)?;
    let app = if single {
        root.join("single/app")
    } else {
        root.join("app")
    };
    let exe = format!("{name}.exe");
    let built = (|| -> Result<()> {
        if single {
            fs::create_dir(staging.join("app"))?;
        }
        match tools {
            BackendTools::Dual(tools) => {
                tools.package(&staging, name, &artifact, out_dir.as_deref(), &options)?;
                if !single {
                    return if arm64_dual {
                        wow64::publish_dual_arm64(&staging, &app)
                    } else if macos_dual {
                        wow64::publish_dual_macos(&staging, &app)
                    } else {
                        wow64::publish_dual(&staging, &app, name)
                    };
                }
            }
            BackendTools::Wow64(tools) => {
                tools.package(&staging, name, &artifact, out_dir.as_deref(), &options)?;
                if !single {
                    return wow64::publish(&staging, &app);
                }
            }
            BackendTools::Native => {
                if single {
                    link::single(&staging, name, &artifact, selection)?;
                } else {
                    return link::package(&staging, &exe, &artifact, &app, selection);
                }
            }
        }
        wow64::publish_single(&staging, &root.join("single"), name)
    })();
    if let Err(error) = built {
        // If rollback itself failed, leave the previous bundle intact.
        let previous = staging.join("previous");
        if previous.try_exists()? {
            eprintln!("previous bundle retained at {}", previous.display());
        } else if let Err(e) = fs::remove_dir_all(&staging) {
            eprintln!("staging cleanup: {e}");
        }
        return Err(error);
    }
    fs::remove_dir_all(staging)?;
    let wine_arch = match selection.target {
        "dual" => "dual",
        "wow64" => "wow64",
        "aarch64" => "aarch64",
        "i386" => "win32",
        _ => "win64",
    };
    let launcher = if single {
        format!("{name}.dll")
    } else if dual {
        "launch".to_owned()
    } else if paired {
        if selection.base().is_some() {
            "launch".to_owned()
        } else {
            format!(
                "{}/{exe}",
                wow64::PeArch::for_single_target(selection).subdir()
            )
        }
    } else {
        exe
    };
    println!("Winelib: {}", app.join(&launcher).display());
    if let Some(wine) = &wine {
        // Never run under a user's desktop or prefix. Only mount the built app directory.
        #[cfg(target_os = "macos")]
        let script = include_str!("isolated-run-macos.sh");
        #[cfg(not(target_os = "macos"))]
        let script = include_str!("isolated-run.sh");
        let mut runner = Command::new("bash");
        runner
            .args(["-c", script, "cargo-winelib-run"])
            .arg(app)
            .arg(launcher)
            .arg(wine_arch)
            .arg(&wine.root)
            .env("WINELIB_RUNNER_LOADER", &wine.loader)
            .env("WINELIB_RUNNER_SERVER", &wine.server)
            .env("WINELIB_RUNNER_LIBDIR", &wine.unix_libdir)
            .args(&app_args);
        runner.env_remove("WINELIB_TEST_TIMEOUT");
        if testing {
            return tests.run(runner, &backends);
        }
        // Preserve the application's exit code on both execution backends.
        use std::os::unix::process::CommandExt;
        return Err(runner.exec().into());
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("cargo-winelib: {e}");
        std::process::exit(1)
    }
}
