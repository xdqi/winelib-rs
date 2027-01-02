use crate::{test_runner, Result};
use clap::{Arg, ArgAction, ArgMatches, Args, Command, FromArgMatches};
use std::path::PathBuf;

/// CLI values override per-target and project settings, never Cargo's target architecture by accident.
#[derive(Args)]
pub struct Overrides {
    #[arg(long)]
    pub manifest_path: Option<PathBuf>,
    /// Rust host triple, not the Windows ABI.
    #[arg(long)]
    target: Option<String>,
    #[arg(long, value_parser=["win32","win64","wow64","dual","arm64"])]
    abi: Option<String>,
    #[arg(long, value_parser=["mixed","native","low31","low32"])]
    memory: Option<String>,
    #[arg(long, conflicts_with = "no_single_file")]
    single_file: bool,
    #[arg(long)]
    no_single_file: bool,
    #[arg(long, value_parser=["on","off"])]
    laa: Option<String>,
    /// Replace the manifest's DLL list. Repeat for each file.
    #[arg(long, conflicts_with = "no_dll")]
    dll: Vec<PathBuf>,
    #[arg(long)]
    no_dll: bool,
}

pub struct SelectionArgs {
    pub manifest_path: PathBuf,
    pub host_target: Option<String>,
    pub target: Option<String>,
    pub memory: Option<String>,
    pub dlls: Vec<PathBuf>,
    pub large_address_aware: Option<bool>,
    pub single_elf: bool,
}

impl Overrides {
    pub fn from_matches(m: &ArgMatches) -> Result<Self> {
        Ok(Self::from_arg_matches(m)?)
    }
    pub fn resolve(self) -> Result<SelectionArgs> {
        use winelib_bindgen::project;
        let manifest =
            std::path::absolute(self.manifest_path.unwrap_or_else(|| "Cargo.toml".into()))?;
        let host = crate::selection::normalize_host_target(self.target.as_deref())?;
        let explicit = self.abi.as_deref().map(project::abi_name).transpose()?;
        let load = |triple| -> Result<project::Config> {
            if manifest.is_file() {
                project::load(&manifest, triple)
            } else {
                Ok(project::Config::default())
            }
        };
        let mut config = load(host.unwrap_or("x86_64-unknown-linux-gnu"))?;
        // The Linux x86-64 CLI can infer a native i686 build from win32.
        // Reload all per-triple settings, not just the pointer width.
        let abi = explicit.or(config.abi.as_deref()).map(str::to_owned);
        if host.is_none() && abi.as_deref() == Some("i386") {
            config = load("i686-unknown-linux-gnu")?;
            if explicit.is_none() && config.abi.as_deref().is_some_and(|t| t != "i386") {
                return Err(
                    "conflicting inferred target settings; pass --target explicitly".into(),
                );
            }
        }
        let target = abi;
        let dlls = if self.no_dll {
            Vec::new()
        } else if self.dll.is_empty() {
            config.dll.unwrap_or_default()
        } else {
            self.dll
                .into_iter()
                .map(std::path::absolute)
                .collect::<std::io::Result<_>>()?
        };
        Ok(SelectionArgs {
            manifest_path: manifest,
            host_target: self.target,
            target,
            memory: self.memory.or(config.memory),
            large_address_aware: self.laa.map(|v| v == "on").or(config.large_address_aware),
            single_elf: self.single_file
                || (!self.no_single_file && config.single_file.unwrap_or_default()),
            dlls,
        })
    }
}

pub fn flag(id: &'static str) -> Arg {
    once(id).overrides_with(id)
}

fn once(id: &'static str) -> Arg {
    Arg::new(id).long(id).action(ArgAction::SetTrue)
}

fn value(id: &'static str) -> Arg {
    Arg::new(id).long(id).allow_hyphen_values(true)
}

pub fn selection_command(cmd: Command) -> Command {
    Overrides::augment_args(cmd)
}

pub fn parse(command: &str, mut args: Vec<String>) -> Result<ArgMatches> {
    let mut cmd = selection_command(Command::new("cargo winelib"))
        .bin_name(format!("cargo winelib {command}"))
        .no_binary_name(true)
        .args(["release", "frozen", "optimize-size"].map(flag));
    if command == "run" {
        cmd = cmd.arg(Arg::new("args").last(true).num_args(0..));
    } else if command == "test" {
        cmd = cmd
            .args(["list", "exact", "isolate", "nocapture"].map(flag))
            .args(["test", "timeout", "test-threads", "backend"].map(value))
            .arg(value("skip").action(ArgAction::Append))
            .arg(Arg::new("filter"))
            .arg(once("ignored").conflicts_with("include-ignored"))
            .arg(once("include-ignored"));
        // Cargo-style test flags after `--` are still runner options. Preserve literal option values.
        let mut takes_value = false;
        args.retain(|arg| {
            if std::mem::take(&mut takes_value) {
                return true;
            }
            if arg == "--" {
                return false;
            }
            if let Some(name) = arg.strip_prefix("--") {
                takes_value = cmd
                    .get_arguments()
                    .any(|a| a.get_long() == Some(name) && a.get_action().takes_values());
            }
            true
        });
    }
    Ok(cmd.try_get_matches_from(args)?)
}

pub fn test_options(m: &ArgMatches) -> Result<test_runner::Options> {
    let skip: Vec<_> = m
        .get_many::<String>("skip")
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    if skip
        .iter()
        .any(|s| s.is_empty() || s.contains(['\r', '\n']))
    {
        return Err("invalid --skip pattern".into());
    }
    Ok(test_runner::Options {
        filter: m.get_one::<String>("filter").cloned(),
        mode: ["ignored", "include-ignored"]
            .into_iter()
            .find(|id| m.get_flag(id))
            .map(String::from),
        exact: m.get_flag("exact"),
        list: m.get_flag("list"),
        isolate: m.get_flag("isolate"),
        skip,
        timeout: m
            .get_one::<String>("timeout")
            .map(|v| test_runner::number("--timeout", v, 3600))
            .transpose()?,
        jobs: m
            .get_one::<String>("test-threads")
            .map(|v| test_runner::number("--test-threads", v, 16))
            .transpose()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separators_are_command_specific() {
        let args = ["--", "--skip", "--", "--test-threads=2", "--exact"].map(String::from);
        let run = parse("run", args.to_vec()).unwrap();
        assert!(run.get_many::<String>("args").unwrap().eq(&args[1..]));
        let test = test_options(&parse("test", args.to_vec()).unwrap()).unwrap();
        assert_eq!(test.skip, ["--"]);
        assert_eq!(test.jobs, Some(2));
        assert!(test.exact);
        assert!(parse("build", args.to_vec()).is_err());
    }
}
