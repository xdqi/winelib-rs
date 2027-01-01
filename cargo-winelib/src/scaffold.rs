//! Scaffold standalone Winelib Cargo projects.
//!
//! `cargo winelib new <name>` writes a small project that depends on the
//! published `winelib` and `winelib-bindgen` crates. Generation is local and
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
  --template <name>   native (default), single-elf, wow64, dual, dll, callback, or com
  --target <abi>      x86_64, aarch64, i386, wow64, or dual (dll, callback and com require x86_64)
  --memory <policy>   native, mixed, low31, or low32 (written to .cargo/config.toml)
  --single-elf        Package the generated project as one executable
  --path <dir>        Destination directory (default: ./<name>)
  --list              List available templates
  -h, --help          Print this help

The generated project uses the published winelib and winelib-bindgen versions
matching this CLI. It is never written into an existing destination.";

#[derive(Debug, PartialEq, Eq)]
struct Request {
    name: String,
    path: Option<String>,
    template: Option<String>,
    target: Option<String>,
    memory: Option<String>,
    single_elf: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    List,
    New(Request),
}

fn option_value(
    args: &[String],
    index: &mut usize,
    inline: Option<&str>,
    flag: &str,
) -> Result<String, String> {
    if let Some(value) = inline {
        return if value.is_empty() {
            Err(format!("missing value for {flag}"))
        } else {
            Ok(value.to_owned())
        };
    }
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn set_once(slot: &mut Option<String>, value: String, flag: &str) -> Result<(), String> {
    if slot.replace(value).is_some() {
        Err(format!("duplicate {flag}"))
    } else {
        Ok(())
    }
}

fn parse(args: &[String]) -> Result<Command, String> {
    let mut request = Request {
        name: String::new(),
        path: None,
        template: None,
        target: None,
        memory: None,
        single_elf: false,
    };
    let mut name = None;
    let mut command = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value)),
            _ => (arg.as_str(), None),
        };
        let mut take = |flag: &str| option_value(args, &mut index, inline, flag);
        match flag {
            "-h" | "--help" => command = Some(Command::Help),
            "--list" => command = Some(Command::List),
            "--single-elf" if inline.is_none() => request.single_elf = true,
            "--template" => {
                let value = take(flag)?;
                set_once(&mut request.template, value, flag)?;
            }
            "--target" => {
                let value = take(flag)?;
                set_once(&mut request.target, value, flag)?;
            }
            "--memory" => {
                let value = take(flag)?;
                set_once(&mut request.memory, value, flag)?;
            }
            "--path" => {
                let value = take(flag)?;
                set_once(&mut request.path, value, flag)?;
            }
            _ if inline.is_some() || flag.starts_with('-') => {
                return Err(format!("unknown option {arg:?}\n\n{HELP}"));
            }
            _ => {
                if let Some(previous) = name.replace(arg.clone()) {
                    return Err(format!(
                        "unexpected extra argument {arg:?} after {previous:?}\n\n{HELP}"
                    ));
                }
            }
        }
        index += 1;
    }
    if let Some(command) = command {
        return Ok(command);
    }
    request.name = name.ok_or_else(|| format!("missing project name\n\n{HELP}"))?;
    Ok(Command::New(request))
}

fn help_error(message: impl Into<String>) -> Box<dyn std::error::Error> {
    format!("{}\n\n{HELP}", message.into()).into()
}

#[derive(Debug)]
struct Plan {
    name: String,
    destination: PathBuf,
    template: &'static str,
    target: &'static str,
    single_elf: bool,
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
        None => match request.target.as_deref() {
            Some("dual") => ("dual", false),
            Some("wow64") => ("wow64", false),
            _ => ("native", false),
        },
    };
    let single_elf = template_single || request.single_elf;
    if template == "dll" && single_elf && cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(help_error(
            "the native DLL template requires a sidecar directory; omit --single-elf",
        ));
    }

    let target: &'static str = match request.target.as_deref() {
        Some(input) => {
            let target = match input {
                "x86_64" => "x86_64",
                "aarch64" => "aarch64",
                "i386" => "i386",
                "wow64" => "wow64",
                "dual" => "dual",
                _ => {
                    return Err(help_error(format!(
                        "unknown target {input:?}; expected x86_64, aarch64, i386, wow64 or dual"
                    )))
                }
            };
            let compatible = match template {
                "wow64" => target == "wow64",
                "dual" => target == "dual",
                "dll" | "callback" | "com" => target == "x86_64",
                _ => matches!(target, "x86_64" | "aarch64" | "i386"),
            };
            if !compatible {
                let hint = if template == "single-elf" && matches!(target, "wow64" | "dual") {
                    format!(" (use --template {target} --single-elf)")
                } else if matches!(template, "dll" | "callback" | "com") {
                    format!(" (template {template:?} supports only native x86_64)")
                } else {
                    String::new()
                };
                return Err(help_error(format!(
                    "template {template:?} is not compatible with target {target:?}{hint}"
                )));
            }
            target
        }
        None => templates::default_target(template),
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
        target,
        request.memory.as_deref(),
        single_elf,
    )?;
    Ok(Plan {
        name,
        destination,
        template,
        target,
        single_elf,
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
    println!("  cargo fetch");
    for command in templates::run_commands(plan.template, plan.target, &plan.name, plan.single_elf)
    {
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
