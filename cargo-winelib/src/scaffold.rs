//! Scaffold standalone Winelib Cargo projects.
//!
//! `cargo winelib new <name>` writes a small project that depends on the
//! `winelib` and `winelib-bindgen` crates. Generation is local and
//! offline: it never fetches packages, runs Cargo or overwrites an existing
//! destination.

mod templates;
#[cfg(test)]
mod tests;

use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// `args` are the arguments after `new`.
pub fn run(args: Vec<String>) -> crate::Result<()> {
    match parse(&args)? {
        Command::Help => {
            println!("{HELP}");
            Ok(())
        }
        Command::List => {
            println!("{}", templates::list());
            Ok(())
        }
        Command::New(request) => create(request),
    }
}

const HELP: &str = "\
Create a standalone Winelib Cargo project.

Usage:
  cargo winelib new [OPTIONS] <name>

Arguments:
  <name>    Package name, or a destination path whose final component is the package name

Options:
  --template <name>   native (default), single-file, wow64, dual, dll, callback, or com
  --abi <abi>         win64, arm64, win32, wow64, or dual (dll, callback and com require win64)
  --memory <policy>   native, mixed, low31, or low32 (written to Cargo.toml)
  --single-file       Package the generated project as one executable
  --path <dir>        Destination directory (default: ./<name>)
  --list              List available templates
  -h, --help          Print this help

The generated project uses the winelib and winelib-bindgen versions
matching this CLI. It is never written into an existing destination.";

#[derive(Debug, PartialEq, Eq)]
struct Request {
    name: String,
    path: Option<String>,
    template: Option<String>,
    abi: Option<String>,
    memory: Option<String>,
    single_file: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    List,
    New(Request),
}

fn parse(args: &[String]) -> Result<Command, String> {
    use clap::{
        error::{ContextKind, ErrorKind},
        Arg,
    };
    let mut matches = clap::Command::new("new")
        .no_binary_name(true)
        .disable_help_flag(true)
        .arg(Arg::new("name"))
        .args(["template", "abi", "memory", "path"].map(|id| Arg::new(id).long(id)))
        .args(["help", "list", "single-file"].map(crate::cli::flag))
        .mut_arg("help", |arg| arg.short('h').overrides_with("list"))
        .try_get_matches_from(args)
        .map_err(|err| {
            let arg = err
                .get(ContextKind::InvalidArg)
                .map(|value| value.to_string())
                .unwrap_or_default();
            let reason = match err.kind() {
                ErrorKind::ArgumentConflict => format!("duplicate {arg}"),
                ErrorKind::InvalidValue => format!("missing value for {arg}"),
                ErrorKind::UnknownArgument if !arg.starts_with('-') => {
                    format!("unexpected extra argument {arg:?}")
                }
                _ => format!("unknown option {arg:?}"),
            };
            format!("{reason}\n\n{HELP}")
        })?;
    if matches.get_flag("help") {
        return Ok(Command::Help);
    }
    if matches.get_flag("list") {
        return Ok(Command::List);
    }
    Ok(Command::New(Request {
        name: matches
            .remove_one("name")
            .ok_or_else(|| format!("missing project name\n\n{HELP}"))?,
        path: matches.remove_one("path"),
        template: matches.remove_one("template"),
        abi: matches.remove_one("abi"),
        memory: matches.remove_one("memory"),
        single_file: matches.get_flag("single-file"),
    }))
}

fn help_error(message: impl Into<String>) -> Box<dyn std::error::Error> {
    format!("{}\n\n{HELP}", message.into()).into()
}

#[derive(Debug)]
struct Plan {
    name: String,
    destination: PathBuf,
    template: &'static str,
    abi: &'static str,
    files: Vec<templates::GeneratedFile>,
}

fn validate_package_name(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid package name {name:?}: start with an ASCII letter and use only ASCII letters, digits, '-' or '_'"
        ))
    }
}

fn plan(request: Request) -> Result<Plan, Box<dyn std::error::Error>> {
    let (name, destination) = match request.path.as_deref() {
        Some(path) => {
            validate_package_name(&request.name).map_err(help_error)?;
            if path.is_empty() {
                return Err(help_error("destination path must not be empty"));
            }
            (request.name.clone(), PathBuf::from(path))
        }
        None if request.name.contains(['/', '\\']) => {
            let name = Path::new(&request.name)
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| {
                    help_error(format!("invalid destination path {:?}", request.name))
                })?;
            validate_package_name(name).map_err(help_error)?;
            (name.to_owned(), PathBuf::from(&request.name))
        }
        None => {
            validate_package_name(&request.name).map_err(help_error)?;
            (request.name.clone(), PathBuf::from(&request.name))
        }
    };
    let destination = std::path::absolute(&destination)?;

    let (template, template_single) = match request.template.as_deref() {
        Some(input) => templates::normalize(input).ok_or_else(|| {
            help_error(format!(
                "unknown template {input:?}; available templates: {}",
                templates::NAMES.join(", ")
            ))
        })?,
        None => match request.abi.as_deref() {
            Some("dual") => ("dual", false),
            Some("wow64") => ("wow64", false),
            _ => ("native", false),
        },
    };
    let single_file = template_single || request.single_file;
    if template == "dll" && single_file && cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(help_error(
            "the native DLL template requires a sidecar directory; omit --single-file",
        ));
    }

    let abi: &'static str = match request.abi.as_deref() {
        Some(input) => {
            let abi = match input {
                "win64" => "win64",
                "arm64" => "arm64",
                "win32" => "win32",
                "wow64" => "wow64",
                "dual" => "dual",
                _ => {
                    return Err(help_error(format!(
                        "unknown ABI {input:?}; expected win64, arm64, win32, wow64 or dual"
                    )))
                }
            };
            let compatible = match template {
                "wow64" => abi == "wow64",
                "dual" => abi == "dual",
                "dll" | "callback" | "com" => abi == "win64",
                _ => matches!(abi, "win64" | "arm64" | "win32"),
            };
            if !compatible {
                let hint = if template == "single-file" && matches!(abi, "wow64" | "dual") {
                    format!(" (use --template {abi} --single-file)")
                } else if matches!(template, "dll" | "callback" | "com") {
                    format!(" (template {template:?} supports only win64)")
                } else {
                    String::new()
                };
                return Err(help_error(format!(
                    "template {template:?} is not compatible with ABI {abi:?}{hint}"
                )));
            }
            abi
        }
        None => templates::default_abi(template),
    };
    if let Some(memory) = request.memory.as_deref() {
        if !matches!(memory, "native" | "mixed" | "low31" | "low32") {
            return Err(help_error(format!(
                "unknown memory policy {memory:?}; expected native, mixed, low31 or low32"
            )));
        }
    }
    let files = templates::render(
        template,
        &name,
        env!("CARGO_PKG_VERSION"),
        abi,
        request.memory.as_deref(),
        single_file,
    )?;
    Ok(Plan {
        name,
        destination,
        template,
        abi,
        files,
    })
}

fn create(request: Request) -> crate::Result<()> {
    let plan = plan(request)?;
    let destination = &plan.destination;
    match fs::symlink_metadata(destination) {
        Ok(_) => {
            return Err(format!(
                "destination already exists: {}; choose another name or --path",
                destination.display()
            )
            .into())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!("cannot inspect {}: {error}", destination.display()).into())
        }
    }
    let parent = destination
        .parent()
        .ok_or_else(|| format!("destination has no parent: {}", destination.display()))?;
    fs::create_dir_all(parent)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_nanos())
        .unwrap_or(0);
    let mut staging = None;
    for attempt in 0..100u32 {
        let candidate = parent.join(format!(
            ".{}.winelib-new-{}-{}-{attempt}",
            destination
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("project"),
            std::process::id(),
            nonce
        ));
        match fs::create_dir(&candidate) {
            Ok(()) => {
                staging = Some(candidate);
                break;
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    let staging = staging.ok_or("could not create a staging directory")?;
    let result = (|| -> crate::Result<()> {
        for file in &plan.files {
            let path = staging.join(file.path);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, &file.content)?;
        }
        if fs::symlink_metadata(destination).is_ok() {
            return Err(format!(
                "destination already exists: {}; choose another name or --path",
                destination.display()
            )
            .into());
        }
        fs::rename(&staging, destination)?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }

    println!(
        "Created {} project `{}` at {}",
        plan.template,
        plan.name,
        destination.display()
    );
    for file in &plan.files {
        println!("  {}", file.path);
    }
    println!("Next:");
    println!("  cd {}", shell_path(destination));
    println!(
        "  # For unreleased builds, set matching local dependency paths first (see README.md)."
    );
    println!("  cargo fetch");
    for command in templates::run_commands(plan.template, &plan.name, plan.abi) {
        println!("  {command}");
    }
    Ok(())
}

fn shell_path(path: &Path) -> String {
    let text = path.display().to_string();
    if text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b))
    {
        text
    } else {
        format!("{text:?}")
    }
}
