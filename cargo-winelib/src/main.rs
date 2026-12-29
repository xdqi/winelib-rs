//! Cargo subcommand for native Winelib and paired WoW64 applications.
mod link;
mod wine;
mod wow64;

use serde_json::Value;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use winelib_bindgen::Target;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const HELP: &str = "cargo winelib <build|run> [--target x86_64|i386|wow64] [--release] [--manifest-path PATH] [--frozen]\nWoW64 only: [--dll PATH]... [--large-address-aware]";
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
    if let Some(dir) = env::var_os(link::LINK_DIR) {
        return link::winebuild(Path::new(&dir));
    }
    let mut args = env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("winelib") {
        args.next();
    }
    let launch = match args.next().as_deref() {
        Some("build") => false,
        Some("run") => true,
        Some("--help" | "-h") => {
            println!("{HELP}");
            return Ok(());
        }
        _ => return Err(HELP.into()),
    };
    let mut manifest = PathBuf::from("Cargo.toml");
    let mut target = String::from("x86_64");
    let mut options = wow64::Options::default();
    let mut release = false;
    let mut lock = "--offline";
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--manifest-path" => manifest = PathBuf::from(args.next().ok_or(HELP)?),
            "--target" => target = args.next().ok_or(HELP)?,
            "--dll" => options.dlls.push(args.next().ok_or(HELP)?.into()),
            "--large-address-aware" => options.laa = true,
            "--release" => release = true,
            "--frozen" => lock = "--frozen",
            _ => return Err(HELP.into()),
        }
    }
    let wow64 = target == "wow64";
    let arch = if wow64 {
        options.validate()?;
        Target::X86_64
    } else {
        if options.laa || !options.dlls.is_empty() {
            return Err("--dll and --large-address-aware require --target wow64".into());
        }
        target.parse()?
    };
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let manifest = manifest.canonicalize()?;
    let info: Value = serde_json::from_slice(&output(
        Command::new(&cargo)
            .args([
                "metadata",
                "--format-version=1",
                "--no-deps",
                lock,
                "--manifest-path",
            ])
            .arg(&manifest),
    )?)?;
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
                a.iter().any(|s| {
                    s == "staticlib" || (wow64 && (s == "cdylib" || s == "lib" || s == "rlib"))
                })
            })
        })
        .ok_or(if wow64 {
            "expected a WoW64 [lib] target"
        } else {
            "expected [lib] crate-type = [\"staticlib\"]"
        })?;
    let name = target["name"].as_str().ok_or("target name")?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err("unsupported crate name".into());
    }
    let wine = wine::Wine::discover(launch, wow64)?;
    eprintln!("Wine: {}", wine.root.display());
    let root = Path::new(
        info["target_directory"]
            .as_str()
            .ok_or("target directory")?,
    )
    .join("winelib")
    .join(if wow64 {
        "wow64"
    } else if arch == Target::I386 {
        "i386"
    } else {
        ""
    })
    .join(if release { "release" } else { "debug" })
    .join(name);
    let mut cmd = Command::new(&cargo);
    cmd.args([
        if wow64 { "rustc" } else { "build" },
        "--lib",
        lock,
        "--message-format=json-render-diagnostics",
        "--target",
        arch.triple(),
        "--manifest-path",
    ])
    .arg(&manifest);
    if release {
        cmd.arg("--release");
    }
    let tools = if wow64 {
        Some(wow64::Tools::configure(&wine, &mut cmd, release)?)
    } else {
        None
    };
    let mut artifact = None;
    let mut out_dir = None;
    let suffix = if wow64 { ".so" } else { ".a" };
    for line in String::from_utf8(output(&mut cmd)?)?.lines() {
        let msg: Value = serde_json::from_str(line)?;
        if msg["package_id"] != pkg["id"] {
            continue;
        }
        if msg["reason"] == "build-script-executed" {
            out_dir = msg["out_dir"].as_str().map(PathBuf::from);
        } else if msg["reason"] == "compiler-artifact" && msg["target"]["name"] == name {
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
    let artifact =
        artifact.ok_or_else(|| format!("Cargo returned no {suffix} artifact for {name}"))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let staging = root.join(format!("link-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&root)?;
    fs::create_dir(&staging)?;
    let app = root.join("app");
    let exe = format!("{name}.exe");
    let (launcher, wine_arch) = if let Some(tools) = tools {
        let built = tools.package(
            &staging,
            &exe,
            &artifact,
            out_dir.as_deref(),
            &options,
            &wine,
        );
        if let Err(error) = built.and_then(|_| wow64::publish(&staging, &app)) {
            // If rollback itself failed, leave the previous bundle intact.
            let previous = staging.join("previous");
            if previous.try_exists()? {
                eprintln!("previous bundle retained at {}", previous.display());
            } else if let Err(e) = fs::remove_dir_all(&staging) {
                eprintln!("staging cleanup: {e}");
            }
            return Err(error);
        }
        (format!("i386-windows/{exe}"), "wow64")
    } else {
        let object = staging.join("entry.o");
        check(
            link::relocatable(arch)
                .args(["-u", "main", "-o"])
                .arg(&object)
                .arg(artifact),
        )?;
        let so = format!("{exe}.so");
        link::link(&staging, &exe, arch, &wine)?;
        if !staging.join(&exe).is_file() || fs::metadata(staging.join(&so))?.len() == 0 {
            return Err("missing outputs from winegcc".into());
        }
        fs::create_dir_all(&app)?;
        for f in [&so, &exe] {
            fs::rename(staging.join(f), app.join(f))?;
        }
        (exe, arch.wine_arch())
    };
    fs::remove_dir_all(staging)?;
    println!("Winelib: {}", app.join(&launcher).display());
    if launch {
        // Never run under a user's desktop or prefix. Only mount the built app directory.
        let mut runner = Command::new("bash");
        runner
            .args(["-c", include_str!("isolated-run.sh"), "cargo-winelib-run"])
            .arg(app)
            .arg(launcher)
            .arg(wine_arch)
            .arg(&wine.root);
        if wow64 {
            // Preserve the application's exit code instead of reporting every
            // nonzero result as a cargo-winelib build failure.
            use std::os::unix::process::CommandExt;
            return Err(runner.exec().into());
        }
        check(&mut runner)?;
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("cargo-winelib: {e}");
        std::process::exit(1)
    }
}
