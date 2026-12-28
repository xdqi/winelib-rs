//! Cargo subcommand for one Linux x64 staticlib and Wine's Unix import libraries.
use serde_json::Value;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const TARGET: &str = "x86_64-unknown-linux-gnu";
const HELP: &str = "cargo winelib <build|run> [--release] [--manifest-path PATH] [--frozen]";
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
    let mut release = false;
    let mut lock = "--offline";
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--manifest-path" => manifest = PathBuf::from(args.next().ok_or(HELP)?),
            "--release" => release = true,
            "--frozen" => lock = "--frozen",
            _ => return Err(HELP.into()),
        }
    }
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
            t["crate_types"]
                .as_array()
                .is_some_and(|a| a.iter().any(|s| s == "staticlib"))
        })
        .ok_or("expected [lib] crate-type = [\"staticlib\"]")?;
    let name = target["name"].as_str().ok_or("target name")?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err("unsupported crate name".into());
    }
    let apis = manifest.parent().unwrap().join(
        pkg["metadata"]["winelib"]["apis"]
            .as_str()
            .ok_or("missing package.metadata.winelib.apis")?,
    );
    let root = Path::new(
        info["target_directory"]
            .as_str()
            .ok_or("target directory")?,
    )
    .join("winelib")
    .join(if release { "release" } else { "debug" })
    .join(name);
    let generated = root.join("bindings");
    winelib_bindgen::generate(&apis, &generated)?;
    let mut cmd = Command::new(&cargo);
    cmd.args([
        "build",
        "--lib",
        lock,
        "--message-format=json-render-diagnostics",
        "--target",
        TARGET,
        "--manifest-path",
    ])
    .arg(&manifest)
    .env("WINELIB_BINDINGS", generated.join("winelib.rs"));
    if release {
        cmd.arg("--release");
    }
    let mut archive = None;
    for line in String::from_utf8(output(&mut cmd)?)?.lines() {
        let msg: Value = serde_json::from_str(line)?;
        if msg["reason"] == "compiler-artifact"
            && msg["package_id"] == pkg["id"]
            && msg["target"]["name"] == name
        {
            archive = msg["filenames"]
                .as_array()
                .and_then(|v| {
                    v.iter()
                        .filter_map(|v| v.as_str())
                        .find(|s| s.ends_with(".a"))
                })
                .map(PathBuf::from);
        }
    }
    let archive = archive.ok_or("Cargo returned no static archive")?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let staging = root.join(format!("link-{}-{nonce}", std::process::id()));
    fs::create_dir(&staging)?;
    let object = staging.join("entry.o");
    check(
        Command::new("ld")
            .args(["-r", "-u", "main", "-o"])
            .arg(&object)
            .arg(archive),
    )?;
    let libs = fs::read_to_string(generated.join("imports.txt"))?;
    for l in libs.lines() {
        if !l.strip_prefix("-l").is_some_and(|s| {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }) {
            return Err("invalid library flag".into());
        }
    }
    let exe = format!("{name}.exe");
    let so = format!("{exe}.so");
    check(
        Command::new("winegcc")
            .args(["-m64", "-o"])
            .arg(staging.join(&exe))
            .arg(&object)
            .args(libs.lines())
            .args(["-ldl", "-lpthread", "-lm", "-lrt", "-lutil"]),
    )?;
    if !staging.join(&exe).is_file() || fs::metadata(staging.join(&so))?.len() == 0 {
        return Err("missing outputs from winegcc".into());
    }
    let app = root.join("app");
    fs::create_dir_all(&app)?;
    for f in [&so, &exe] {
        fs::rename(staging.join(f), app.join(f))?;
    }
    fs::remove_file(object)?;
    fs::remove_dir(staging)?;
    println!("Winelib: {}", app.join(&exe).display());
    if launch {
        // Never run under a user's desktop or prefix. Only mount the built app directory.
        check(
            Command::new("bash")
                .args(["-c", include_str!("isolated-run.sh"), "cargo-winelib-run"])
                .arg(app)
                .arg(exe),
        )?;
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("cargo-winelib: {e}");
        std::process::exit(1)
    }
}
