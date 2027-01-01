//! Read-only environment and project diagnostics for `cargo winelib doctor`.
//!
//! Doctor resolves the same selection as `build`/`run`, reuses Wine and MinGW
//! discovery, and never builds the project, runs build scripts, creates a Wine
//! prefix, or installs tools. Cargo metadata is queried with `--frozen` so an
//! outdated or missing lockfile is reported instead of rewritten.
use crate::{
    selection::{normalize_host_target, Selection},
    wine::Wine,
    wow64::{Options as Wow64Options, PeArch},
    Result,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsStr,
    fmt::Write as _,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const HELP: &str = "cargo winelib doctor [--target x86_64|aarch64|i386|wow64|dual] [--host-target TRIPLE] [--memory native|mixed|low31|low32] [--single-elf] [--manifest-path PATH] [--dll PATH]... [--large-address-aware|--no-large-address-aware] [--build-only|--runtime-only] [--json]\nRuns read-only diagnostics. The default checks project, build and runtime requirements; --build-only or --runtime-only limits the phase. Metadata is resolved with --frozen.";

const MIN_RUST: (u64, u64) = (1, 93);

#[derive(Clone, Debug)]
struct Options {
    manifest: PathBuf,
    host_target: Option<String>,
    target: Option<String>,
    memory: Option<String>,
    laa: Option<bool>,
    dlls: Vec<PathBuf>,
    single_elf: bool,
    build_only: bool,
    runtime_only: bool,
    json: bool,
    help: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            manifest: PathBuf::from("Cargo.toml"),
            host_target: None,
            target: None,
            memory: None,
            laa: None,
            dlls: Vec::new(),
            single_elf: false,
            build_only: false,
            runtime_only: false,
            json: false,
            help: false,
        }
    }
}

fn parse_args(args: Vec<String>) -> Result<Options> {
    let mut args = args.into_iter();
    let mut options = Options::default();
    let mut first = true;
    while let Some(arg) = args.next() {
        if first && arg == "doctor" {
            first = false;
            continue;
        }
        first = false;
        match arg.as_str() {
            "--help" | "-h" => options.help = true,
            "--manifest-path" => {
                options.manifest = PathBuf::from(args.next().ok_or(HELP)?);
            }
            "--host-target" | "--target" | "--memory" => {
                let value = args.next().ok_or(HELP)?;
                let slot = match arg.as_str() {
                    "--host-target" => &mut options.host_target,
                    "--target" => &mut options.target,
                    _ => &mut options.memory,
                };
                if slot.replace(value).is_some() {
                    return Err(format!("duplicate {arg}").into());
                }
            }
            "--dll" => options
                .dlls
                .push(std::path::absolute(args.next().ok_or(HELP)?)?),
            "--large-address-aware" | "--no-large-address-aware" => {
                let enabled = arg == "--large-address-aware";
                if options
                    .laa
                    .replace(enabled)
                    .is_some_and(|old| old != enabled)
                {
                    return Err("conflicting large-address-aware switches".into());
                }
            }
            "--single-elf" => options.single_elf = true,
            "--build-only" => {
                if options.runtime_only {
                    return Err("--build-only conflicts with --runtime-only".into());
                }
                options.build_only = true;
            }
            "--runtime-only" => {
                if options.build_only {
                    return Err("--build-only conflicts with --runtime-only".into());
                }
                options.runtime_only = true;
            }
            "--json" => options.json = true,
            // Doctor is always offline and lockfile-preserving.
            "--frozen" | "--offline" => {}
            _ => return Err(format!("doctor: unknown argument {arg}\n{HELP}").into()),
        }
    }
    Ok(options)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    Selection,
    Project,
    Build,
    Runtime,
}

impl Scope {
    fn as_str(self) -> &'static str {
        match self {
            Self::Selection => "selection",
            Self::Project => "project",
            Self::Build => "build",
            Self::Runtime => "runtime",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Ok,
    Warn,
    Fail,
    Skip,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skip => "skip",
        }
    }
}

#[derive(Clone, Debug)]
struct Check {
    id: String,
    scope: Scope,
    status: Status,
    message: String,
    remediation: Option<String>,
    details: Option<Value>,
}

impl Check {
    fn new(
        scope: Scope,
        id: impl Into<String>,
        status: Status,
        message: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            scope,
            status,
            message: message.into(),
            remediation: None,
            details: None,
        }
    }

    fn ok(scope: Scope, id: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(scope, id, Status::Ok, message)
    }

    fn warn(
        scope: Scope,
        id: impl Into<String>,
        message: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self::new(scope, id, Status::Warn, message).with_remediation(remediation)
    }

    fn fail(
        scope: Scope,
        id: impl Into<String>,
        message: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self::new(scope, id, Status::Fail, message).with_remediation(remediation)
    }

    fn skip(scope: Scope, id: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(scope, id, Status::Skip, message)
    }

    fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = Some(remediation.into());
        self
    }

    fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    fn json(&self) -> Value {
        let mut object = serde_json::Map::new();
        object.insert("id".into(), self.id.clone().into());
        object.insert("scope".into(), self.scope.as_str().into());
        object.insert("status".into(), self.status.as_str().into());
        object.insert("message".into(), self.message.clone().into());
        if let Some(remediation) = &self.remediation {
            object.insert("remediation".into(), remediation.clone().into());
        }
        if let Some(details) = &self.details {
            object.insert("details".into(), details.clone());
        }
        Value::Object(object)
    }
}

struct Report {
    options: Options,
    selection: Option<Selection>,
    checks: Vec<Check>,
}

impl Report {
    fn new(options: &Options, selection: Option<Selection>) -> Self {
        Self {
            options: options.clone(),
            selection,
            checks: Vec::new(),
        }
    }

    fn failures(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == Status::Fail)
            .count()
    }

    fn ok(&self) -> bool {
        self.failures() == 0
    }

    fn json(&self) -> Value {
        let mut counts = BTreeMap::from([
            ("ok", 0usize),
            ("warn", 0usize),
            ("fail", 0usize),
            ("skip", 0usize),
        ]);
        for check in &self.checks {
            *counts.entry(check.status.as_str()).or_default() += 1;
        }
        json!({
            "schema_version": 1,
            "ok": self.ok(),
            "scope": scope_label(&self.options),
            "options": {
                "build": !self.options.runtime_only,
                "runtime": !self.options.build_only,
                "single_elf": self.options.single_elf,
                "dlls": self.options.dlls.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            },
            "selection": self.selection.as_ref().map(|s| selection_json(*s, &self.options)).unwrap_or(Value::Null),
            "summary": {
                "ok": counts["ok"],
                "warn": counts["warn"],
                "fail": counts["fail"],
                "skip": counts["skip"],
            },
            "checks": self.checks.iter().map(Check::json).collect::<Vec<_>>(),
        })
    }

    fn human(&self) -> String {
        let mut out = String::new();
        match self.selection {
            Some(selection) => {
                let _ = writeln!(
                    out,
                    "Winelib doctor: {}/{} ({}, scope {})",
                    selection.target,
                    selection.memory,
                    selection.rust_triple(),
                    scope_label(&self.options)
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "Winelib doctor: selection unresolved (scope {})",
                    scope_label(&self.options)
                );
            }
        }
        for check in &self.checks {
            let _ = writeln!(
                out,
                "[{:<4}] {}: {}",
                check.status.as_str(),
                check.id,
                check.message
            );
            if let Some(remediation) = &check.remediation {
                let _ = writeln!(out, "       fix: {remediation}");
            }
        }
        let failures = self.failures();
        let warnings = self
            .checks
            .iter()
            .filter(|c| c.status == Status::Warn)
            .count();
        let passed = self
            .checks
            .iter()
            .filter(|c| c.status == Status::Ok)
            .count();
        let _ = writeln!(
            out,
            "Summary: {passed} ok, {warnings} warning(s), {failures} failure(s)"
        );
        out
    }
}

fn scope_label(options: &Options) -> &'static str {
    if options.build_only {
        "build"
    } else if options.runtime_only {
        "runtime"
    } else {
        "all"
    }
}

fn selection_json(selection: Selection, options: &Options) -> Value {
    json!({
        "target": selection.target,
        "memory": selection.memory,
        "large_address_aware": selection.laa,
        "host_target": selection.host_target,
        "rust_triple": selection.rust_triple(),
        "arch": match selection.arch() {
            winelib_bindgen::Target::I386 => "i386",
            winelib_bindgen::Target::X86_64 => "x86_64",
            winelib_bindgen::Target::Aarch64 => "aarch64",
        },
        "platform": if selection.is_macos() { "macos" } else { "linux" },
        "cross": selection.is_cross(),
        "single_elf": options.single_elf,
        "dlls": options.dlls.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
    })
}

fn selection_check(selection: Selection, options: &Options, source: &str) -> Check {
    Check::ok(
        Scope::Selection,
        "selection.config",
        format!(
            "resolved {}/{} for {} ({})",
            selection.target,
            selection.memory,
            selection.rust_triple(),
            source
        ),
    )
    .with_details(selection_json(selection, options))
}

fn selection_remediation(error: &str) -> String {
    let lower = error.to_ascii_lowercase();
    if lower.contains("lock file")
        || lower.contains("--locked")
        || lower.contains("--frozen")
        || lower.starts_with("cargo:")
    {
        "generate or update Cargo.lock (for example `cargo generate-lockfile`, then `cargo fetch --locked`); doctor runs Cargo metadata with --frozen to avoid changing files. If the lockfile is current, run `cargo metadata --format-version=1 --frozen --offline` for the full Cargo error".into()
    } else if lower.contains("conflicting cargo override") {
        "use ordinary non-forced [env] defaults for WINELIB_TARGET / WINELIB_MEMORY in .cargo/config.toml".into()
    } else if lower.contains("virtual workspace") || lower.contains("manifest") {
        "pass --manifest-path pointing at the application package Cargo.toml, not a virtual workspace root".into()
    } else if lower.contains("offline") || lower.contains("network") || lower.contains("registry") {
        "run `cargo fetch` while online first; doctor resolves dependencies offline".into()
    } else if lower.contains("unsupported") && (lower.contains("winelib_") || lower.contains("--"))
    {
        "choose a supported --target/--memory combination for this host; see `cargo winelib doctor --help`".into()
    } else {
        "check Cargo.toml and .cargo/config.toml, then run `cargo metadata --format-version=1 --frozen --offline` for details".into()
    }
}

fn has_lock_upward(manifest: &Path) -> bool {
    manifest
        .parent()
        .map(|mut dir| loop {
            if dir.join("Cargo.lock").is_file() {
                return true;
            }
            match dir.parent() {
                Some(parent) => dir = parent,
                None => return false,
            }
        })
        .unwrap_or(false)
}

fn diagnose(options: &Options) -> Report {
    let build_enabled = !options.runtime_only;
    let runtime_enabled = !options.build_only;
    let mut report = Report::new(options, None);

    if build_enabled {
        let manifest = match options.manifest.canonicalize() {
            Ok(path) => path,
            Err(error) => {
                report.checks.push(Check::fail(
                    Scope::Selection,
                    "selection.config",
                    format!(
                        "cannot read manifest {}: {error}",
                        options.manifest.display()
                    ),
                    "run from the application directory or pass --manifest-path PATH to the package Cargo.toml",
                ));
                return report;
            }
        };
        match Selection::discover(
            &manifest,
            "--frozen",
            options.host_target.as_deref(),
            options.target.as_deref(),
            options.memory.as_deref(),
            options.laa,
        ) {
            Ok((selection, info)) => {
                report.selection = Some(selection);
                report
                    .checks
                    .push(selection_check(selection, options, "Cargo configuration"));
                project_checks(&info, &manifest, selection, options, &mut report.checks);
                build_checks(selection, options, &mut report.checks);
                if runtime_enabled {
                    runtime_checks(selection, options, &mut report.checks);
                }
            }
            Err(error) => {
                let mut message = error.to_string();
                if message.starts_with("cargo:") && !has_lock_upward(&manifest) {
                    message.push_str(&format!(
                        "; no Cargo.lock found in {} or its ancestors",
                        manifest.parent().unwrap_or(Path::new(".")).display()
                    ));
                }
                let remediation = selection_remediation(&message);
                report.checks.push(Check::fail(
                    Scope::Selection,
                    "selection.config",
                    message,
                    remediation,
                ));
            }
        }
        return report;
    }

    // Runtime-only diagnostics do not need Cargo metadata when the target is
    // explicit or there is no project manifest. Environment defaults are still
    // honored the same way as in a full selection.
    let (target, memory) = direct_inputs(options);
    if options.target.is_some() || !options.manifest.exists() {
        let selection = match normalize_host_target(options.host_target.as_deref()) {
            Ok(host) => {
                Selection::new_for_host(host, target.as_deref(), memory.as_deref(), options.laa)
                    .map_err(|error| error.to_string())
            }
            Err(error) => Err(error.to_string()),
        };
        match selection {
            Ok(selection) => {
                report.selection = Some(selection);
                report.checks.push(selection_check(
                    selection,
                    options,
                    "host default / explicit options",
                ));
                if runtime_enabled {
                    runtime_checks(selection, options, &mut report.checks);
                }
            }
            Err(message) => {
                let remediation = selection_remediation(&message);
                report.checks.push(Check::fail(
                    Scope::Selection,
                    "selection.config",
                    message,
                    remediation,
                ));
            }
        }
        return report;
    }

    // No explicit target: honor project configuration when it is readable,
    // but never let a broken/unlocked project prevent a runtime-only check.
    let manifest = options.manifest.canonicalize().ok();
    let discovered = manifest.as_ref().and_then(|manifest| {
        Selection::discover(
            manifest,
            "--frozen",
            options.host_target.as_deref(),
            None,
            memory.as_deref(),
            options.laa,
        )
        .ok()
    });
    let selection = if let Some((selection, _)) = discovered {
        report
            .checks
            .push(selection_check(selection, options, "Cargo configuration"));
        Some(selection)
    } else {
        let selection = match normalize_host_target(options.host_target.as_deref()) {
            Ok(host) => {
                Selection::new_for_host(host, target.as_deref(), memory.as_deref(), options.laa)
                    .map_err(|error| error.to_string())
            }
            Err(error) => Err(error.to_string()),
        };
        match selection {
            Ok(selection) => {
                report.checks.push(Check::warn(
                    Scope::Selection,
                    "selection.config",
                    format!(
                        "project configuration unreadable; resolved {}/{} from environment/host defaults",
                        selection.target, selection.memory
                    ),
                    "pass --target explicitly, or run from a package with an up-to-date Cargo.lock to use project WINELIB_TARGET/WINELIB_MEMORY",
                ));
                Some(selection)
            }
            Err(message) => {
                let remediation = selection_remediation(&message);
                report.checks.push(Check::fail(
                    Scope::Selection,
                    "selection.config",
                    message,
                    remediation,
                ));
                None
            }
        }
    };
    if let Some(selection) = selection {
        report.selection = Some(selection);
        if runtime_enabled {
            runtime_checks(selection, options, &mut report.checks);
        }
    }
    report
}

fn direct_inputs(options: &Options) -> (Option<String>, Option<String>) {
    let target = options
        .target
        .clone()
        .or_else(|| env::var("WINELIB_TARGET").ok());
    let memory = if options.target.is_some() {
        options.memory.clone()
    } else {
        options
            .memory
            .clone()
            .or_else(|| env::var("WINELIB_MEMORY").ok())
    };
    (target, memory)
}

fn project_checks(
    info: &Value,
    manifest: &Path,
    selection: Selection,
    options: &Options,
    checks: &mut Vec<Check>,
) {
    let Some(packages) = info["packages"].as_array() else {
        checks.push(Check::fail(
            Scope::Project,
            "project.package",
            "Cargo metadata contains no packages",
            "check Cargo.toml and workspace membership",
        ));
        return;
    };
    let manifest_text = manifest.to_str();
    let package = packages.iter().find(|package| {
        manifest_text.is_some_and(|text| package["manifest_path"].as_str() == Some(text))
    });
    let Some(package) = package else {
        checks.push(Check::fail(
            Scope::Project,
            "project.package",
            format!("no package found for manifest {}", manifest.display()),
            "pass --manifest-path pointing at the application package Cargo.toml; cargo winelib does not build virtual workspaces",
        ));
        return;
    };
    let package_name = package["name"].as_str().unwrap_or("<unknown>");
    checks.push(
        Check::ok(
            Scope::Project,
            "project.package",
            format!("found application package `{package_name}`"),
        )
        .with_details(json!({
            "name": package_name,
            "manifest_path": package["manifest_path"],
        })),
    );

    let targets = package["targets"].as_array();
    let lib_target = targets.and_then(|targets| {
        targets.iter().find(|target| {
            target["crate_types"].as_array().is_some_and(|types| {
                types.iter().any(|kind| {
                    matches!(kind.as_str(), Some("staticlib" | "cdylib" | "lib" | "rlib"))
                })
            })
        })
    });
    match lib_target {
        Some(target) => {
            let name = target["name"].as_str().unwrap_or("");
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                checks.push(Check::fail(
                    Scope::Project,
                    "project.lib-target",
                    format!("unsupported application library target name {name:?}"),
                    "rename the [lib] target to ASCII letters, digits, or underscores only",
                ));
            } else {
                let crate_types = target["crate_types"]
                    .as_array()
                    .map(|types| {
                        types
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                checks.push(
                    Check::ok(
                        Scope::Project,
                        "project.lib-target",
                        format!("library target `{name}` ({})", crate_types.join(", ")),
                    )
                    .with_details(json!({
                        "name": name,
                        "crate_types": crate_types,
                    })),
                );
            }
        }
        None => checks.push(Check::fail(
            Scope::Project,
            "project.lib-target",
            "no [lib] application target found (cargo winelib builds a staticlib/cdylib/rlib, not a binary)",
            "add a src/lib.rs and a [lib] target with crate-type = [\"cdylib\"] (or [\"staticlib\"]) and #[winelib::main]",
        )),
    }

    let dependencies = package["dependencies"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let winelib_dependency = dependencies
        .iter()
        .find(|dep| dep["name"] == "winelib" && dep["kind"].is_null());
    let requested_features = winelib_dependency
        .and_then(|dep| dep["features"].as_array())
        .map(|features| {
            features
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    match winelib_dependency {
        Some(_) => checks.push(
            Check::ok(
                Scope::Project,
                "project.winelib-dependency",
                "the application depends on `winelib`".to_owned(),
            )
            .with_details(json!({
                "requested_features": requested_features,
            })),
        ),
        None => checks.push(Check::fail(
            Scope::Project,
            "project.winelib-dependency",
            "the application package has no normal `winelib` dependency",
            concat!("add `winelib = { version = \"", env!("CARGO_PKG_VERSION"), "\", features = [\"wow64\"] }` (omit features if not using wow64/dual) under [dependencies]"),
        )),
    }

    if selection.has_wow64() {
        let enabled =
            requested_features.contains(&"wow64") || resolve_winelib_has_wow64(info, package);
        if enabled {
            checks.push(Check::ok(
                Scope::Project,
                "project.wow64-feature",
                format!(
                    "the winelib `wow64` feature is enabled for {}/{}",
                    selection.target, selection.memory
                ),
            ));
        } else {
            checks.push(Check::fail(
                Scope::Project,
                "project.wow64-feature",
                format!(
                    "target {} requires the winelib `wow64` feature, but it is not enabled",
                    selection.target
                ),
                "add `features = [\"wow64\"]` to the winelib dependency; WINELIB_TARGET=wow64 and dual reject builds without it",
            ));
        }
    }

    let needs_generated_bridge =
        selection.has_wow64() || selection.is_pe64() || selection.is_dual();
    if needs_generated_bridge {
        let has_build_script = targets.is_some_and(|targets| {
            targets.iter().any(|target| {
                target["kind"].as_array().is_some_and(|kinds| {
                    kinds
                        .iter()
                        .any(|kind| kind.as_str() == Some("custom-build"))
                })
            })
        });
        if has_build_script {
            checks.push(Check::ok(
                Scope::Project,
                "project.build-script",
                "package has a build script for bridge generation",
            ));
        } else {
            let call = if selection.is_dual() {
                "call winelib_bindgen::app().write()"
            } else if selection.has_wow64() {
                "call winelib_bindgen::wow64_app().write()"
            } else {
                "call winelib_bindgen::builder().write() or winelib_bindgen::app().write()"
            };
            checks.push(Check::fail(
                Scope::Project,
                "project.build-script",
                format!(
                    "target {} needs a build.rs to generate the paired bridge",
                    selection.target
                ),
                format!("add a build.rs that {call} for the selected target"),
            ));
        }

        let has_bindgen = dependencies
            .iter()
            .any(|dep| dep["name"] == "winelib-bindgen" && dep["kind"] == "build");
        if has_bindgen {
            checks.push(Check::ok(
                Scope::Project,
                "project.bindgen-dependency",
                "package has a build-dependency on `winelib-bindgen`",
            ));
        } else {
            checks.push(Check::fail(
                Scope::Project,
                "project.bindgen-dependency",
                "paired/dual targets require a `winelib-bindgen` build-dependency",
                concat!(
                    "add `[build-dependencies] winelib-bindgen = \"",
                    env!("CARGO_PKG_VERSION"),
                    "\"` and call its generator from build.rs"
                ),
            ));
        }
    }

    if !options.dlls.is_empty() {
        let staged = Wow64Options {
            dlls: options.dlls.clone(),
        };
        let result: Result<()> = if selection.is_arm64_dual() {
            staged.validate_for_dual_arm64().map(|_| ())
        } else if selection.is_macos_dual() {
            staged.validate_for_dual_macos().map(|_| ())
        } else if selection.has_wow64() {
            staged.validate_for(PeArch::I386)
        } else if selection.is_pe64() {
            staged.validate_for(PeArch::for_single_target(selection))
        } else {
            return_unsupported_dlls()
        };
        match result {
            Ok(()) => checks.push(
                Check::ok(
                    Scope::Project,
                    "project.dlls",
                    format!("{} staged DLL(s) match the selected target", options.dlls.len()),
                )
                .with_details(json!({
                    "dlls": options.dlls.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                })),
            ),
            Err(error) => checks.push(Check::fail(
                Scope::Project,
                "project.dlls",
                error.to_string(),
                "--dll takes matching PE DLL files with unique ASCII *.dll names; omit --dll for native targets",
            )),
        }
    }
}

fn return_unsupported_dlls() -> Result<()> {
    Err(
        "--dll requires --target wow64, --target dual, macOS --target x86_64, or Linux ARM64"
            .into(),
    )
}

fn resolve_winelib_has_wow64(info: &Value, package: &Value) -> bool {
    let Some(package_id) = package["id"].as_str() else {
        return false;
    };
    let Some(nodes) = info["resolve"]["nodes"].as_array() else {
        return false;
    };
    let Some(app_node) = nodes.iter().find(|node| node["id"] == package_id) else {
        return false;
    };
    let mut winelib_ids = Vec::new();
    if let Some(edges) = app_node["deps"].as_array() {
        for edge in edges {
            if edge["name"] != "winelib" {
                continue;
            }
            let normal = edge["dep_kinds"].as_array().is_none_or(|kinds| {
                kinds.is_empty() || kinds.iter().any(|kind| kind["kind"].is_null())
            });
            if normal {
                if let Some(id) = edge["pkg"].as_str() {
                    winelib_ids.push(id);
                }
            }
        }
    }
    nodes.iter().any(|node| {
        winelib_ids.contains(&node["id"].as_str().unwrap_or(""))
            && node["features"]
                .as_array()
                .is_some_and(|features| features.iter().any(|f| f == "wow64"))
    })
}

#[derive(Clone, Debug)]
struct ToolReq {
    id: &'static str,
    label: &'static str,
    name: String,
    remediation: String,
}

impl ToolReq {
    fn new(
        id: &'static str,
        label: &'static str,
        name: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            id,
            label,
            name: name.into(),
            remediation: remediation.into(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct MingwReq {
    id: &'static str,
    label: &'static str,
    arch: PeArch,
    expected: &'static [&'static str],
    remediation: &'static str,
}

fn is_native_linux(selection: Selection) -> bool {
    !selection.is_macos() && !selection.is_dual() && !selection.has_wow64() && !selection.is_pe64()
}

fn is_legacy_linux_dual(selection: Selection) -> bool {
    !selection.is_macos()
        && selection.is_dual()
        && !selection.is_arm64_dual()
        && !selection.is_macos_dual()
}

fn host_tools(selection: Selection, single_elf: bool) -> Vec<ToolReq> {
    let mac = selection.is_macos();
    let native = is_native_linux(selection);
    let legacy_dual = is_legacy_linux_dual(selection);
    let cross_arm64 = selection.is_linux_arm64() && selection.is_cross();
    let cc = selection.host_cc();
    let nm = selection.host_nm();
    let cc_remediation = if mac {
        "install Xcode Command Line Tools (`xcode-select --install`) for Clang/cc".to_owned()
    } else if cross_arm64 {
        "install an aarch64 cross compiler (e.g. gcc-aarch64-linux-gnu) or set CC_aarch64_unknown_linux_gnu or WINELIB_AARCH64_CC".to_owned()
    } else {
        "install a C compiler and linker (e.g. build-essential on Debian/Ubuntu, gcc or clang)"
            .to_owned()
    };
    let nm_remediation = if mac {
        "install Xcode Command Line Tools (`xcode-select --install`) for nm".to_owned()
    } else if cross_arm64 {
        "install binutils-aarch64-linux-gnu or set WINELIB_AARCH64_NM".to_owned()
    } else {
        "install GNU binutils (nm)".to_owned()
    };
    let mut requirements = Vec::new();
    if mac {
        requirements.push(ToolReq::new(
            "build.tool.cc",
            "C compiler",
            cc,
            cc_remediation,
        ));
        requirements.push(ToolReq::new(
            "build.tool.nm",
            "symbol tool",
            nm,
            nm_remediation,
        ));
    } else {
        requirements.push(ToolReq::new(
            "build.tool.host-cc",
            "host C compiler",
            cc,
            cc_remediation,
        ));
        requirements.push(ToolReq::new(
            "build.tool.host-nm",
            "host symbol tool",
            nm,
            nm_remediation,
        ));
        if native || legacy_dual {
            requirements.push(ToolReq::new(
                "build.tool.gcc",
                "GNU C compiler",
                "gcc",
                "install gcc (e.g. build-essential on Debian/Ubuntu) for Wine spec linking",
            ));
            requirements.push(ToolReq::new(
                "build.tool.ld",
                "GNU linker",
                "ld",
                "install GNU binutils (ld)",
            ));
            requirements.push(ToolReq::new(
                "build.tool.as",
                "GNU assembler",
                "as",
                "install GNU binutils (as)",
            ));
        }
        if (native && single_elf) || legacy_dual {
            requirements.push(ToolReq::new(
                "build.tool.objcopy",
                "objcopy",
                "objcopy",
                "install GNU binutils (objcopy)",
            ));
        }
        if selection.base().is_some() {
            requirements.push(ToolReq::new(
                "build.tool.sha256sum",
                "SHA-256 digest tool",
                "sha256sum",
                "install GNU coreutils (sha256sum) required by constrained low31/low32 launchers",
            ));
        }
    }
    if mac && selection.base().is_some() {
        requirements.push(ToolReq::new(
            "build.tool.shasum",
            "SHA-256 digest tool",
            "shasum",
            "ensure `shasum` (Perl) is on PATH; constrained low31/low32 Mach-O launchers hash staged files",
        ));
    }
    requirements
}

fn needs_multilib(selection: Selection) -> bool {
    is_native_linux(selection) && selection.target == "i386"
}

fn needs_openssl(selection: Selection) -> bool {
    selection.base().is_some() && !selection.is_macos() && !selection.is_linux_arm64()
}

fn mingw_arches(selection: Selection) -> Vec<PeArch> {
    if selection.is_arm64_dual() {
        vec![PeArch::Arm64Ec, PeArch::I386, PeArch::Aarch64]
    } else if selection.is_macos_dual() {
        vec![PeArch::X86_64, PeArch::I386]
    } else if selection.has_wow64() {
        vec![PeArch::I386]
    } else if selection.is_pe64() {
        vec![PeArch::for_single_target(selection)]
    } else {
        Vec::new()
    }
}

fn mingw_requirements(selection: Selection) -> Vec<MingwReq> {
    let mac = selection.is_macos();
    mingw_arches(selection)
        .into_iter()
        .map(|arch| match arch {
            PeArch::I386 => MingwReq {
                id: "build.tool.mingw-i686",
                label: "i386 PE32 bridge compiler",
                arch,
                expected: &["i686-w64-mingw32-gcc"],
                remediation: if mac {
                    "install MinGW-w64 for i686 (e.g. brew install mingw-w64), or provide i686-w64-mingw32-gcc under MSYS2_CROSS_PREFIX/bin or LLVM_MINGW_PREFIX/bin"
                } else {
                    "install i686 MinGW-w64 GCC (e.g. gcc-mingw-w64-i686 on Debian/Ubuntu, mingw32-gcc on Fedora) or put i686-w64-mingw32-gcc on PATH / under LLVM_MINGW_PREFIX/bin"
                },
            },
            PeArch::X86_64 => MingwReq {
                id: "build.tool.mingw-x86_64",
                label: "x86_64 PE64 bridge compiler",
                arch,
                expected: &["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32ucrt-gcc"],
                remediation: if mac {
                    "install MinGW-w64 for x86_64 (e.g. brew install mingw-w64) or set MSYS2_CROSS_PREFIX / LLVM_MINGW_PREFIX to a toolchain bin directory"
                } else {
                    "install x86_64 MinGW-w64 GCC (e.g. gcc-mingw-w64-x86-64 on Debian/Ubuntu, mingw64-gcc on Fedora) or set LLVM_MINGW_PREFIX"
                },
            },
            PeArch::Arm64Ec => MingwReq {
                id: "build.tool.mingw-arm64ec",
                label: "ARM64EC PE64 bridge compiler",
                arch,
                expected: &["arm64ec-w64-mingw32-gcc", "arm64ec-w64-mingw32-clang"],
                remediation: "install an ARM64EC-capable LLVM-MinGW toolchain providing arm64ec-w64-mingw32-gcc or arm64ec-w64-mingw32-clang and set LLVM_MINGW_PREFIX=/opt/llvm-mingw or put it on PATH",
            },
            PeArch::Aarch64 => MingwReq {
                id: "build.tool.mingw-aarch64",
                label: "aarch64 PE64 bridge compiler",
                arch,
                expected: &["aarch64-w64-mingw32-gcc", "aarch64-w64-mingw32-clang"],
                remediation: "install an aarch64-w64-mingw32 GCC or clang (for example LLVM-MinGW aarch64-w64-mingw32-gcc/clang) and set LLVM_MINGW_PREFIX or add it to PATH",
            },
        })
        .collect()
}

fn is_executable(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

fn find_executable(name: &Path, path_env: Option<&OsStr>) -> Option<PathBuf> {
    if name.components().count() > 1 {
        return is_executable(name).then(|| name.to_path_buf());
    }
    let path_env = path_env?;
    env::split_paths(path_env)
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

fn first_line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_owned()
}

fn parse_rustc_version(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().find(|line| line.starts_with("rustc "))?;
    let version = line.split_whitespace().nth(1)?;
    let mut parts = version.split('.');
    let major = parts
        .next()?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()?;
    let minor = parts
        .next()?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()?;
    Some((major, minor))
}

fn probe_include(tool: &Path, flags: &[&str], source: &str) -> std::result::Result<(), String> {
    use std::io::Write;
    let mut child = Command::new(tool)
        .args(flags)
        .args(["-E", "-x", "c", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| error.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(source.as_bytes())
            .map_err(|error| error.to_string())?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| error.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let summary = stderr
            .lines()
            .filter(|line| !line.trim().is_empty())
            .take(3)
            .collect::<Vec<_>>()
            .join("; ");
        Err(if summary.is_empty() {
            format!("preprocessor exited with {}", output.status)
        } else {
            summary
        })
    }
}

fn current_os_label() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

fn build_checks(selection: Selection, options: &Options, checks: &mut Vec<Check>) {
    let target_macos = selection.is_macos();
    if cfg!(target_os = "macos") != target_macos {
        checks.push(Check::fail(
            Scope::Build,
            "build.platform",
            format!(
                "cannot cross-build {}/{} for host target {} on this {} host",
                selection.target,
                selection.memory,
                selection.rust_triple(),
                current_os_label()
            ),
            "select a target supported by this host or run `cargo winelib doctor` on the target host",
        ));
        checks.push(Check::skip(
            Scope::Build,
            "build.tools",
            "target build tool checks skipped because the target host OS differs",
        ));
        return;
    }
    checks.push(Check::ok(
        Scope::Build,
        "build.platform",
        format!(
            "building on {} for host target {}",
            current_os_label(),
            selection.rust_triple()
        ),
    ));

    if target_macos && selection.base().is_some() {
        if !options.single_elf
            && (selection.has_wow64() || selection.is_pe64() || selection.is_dual())
        {
            checks.push(Check::fail(
                Scope::Build,
                "build.macos-single-elf",
                format!(
                    "macOS --memory {} with --target {} requires --single-elf",
                    selection.memory, selection.target
                ),
                "add --single-elf or choose --memory native for x86_64 / mixed for wow64 or dual",
            ));
        } else {
            checks.push(Check::ok(
                Scope::Build,
                "build.macos-single-elf",
                format!(
                    "macOS --memory {} is compatible with the selected packaging",
                    selection.memory
                ),
            ));
        }
    }

    let path_env = env::var_os("PATH");
    let cargo_name = env::var_os("CARGO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cargo"));
    match find_executable(&cargo_name, path_env.as_deref()) {
        Some(path) => checks.push(
            Check::ok(
                Scope::Build,
                "build.cargo",
                format!("found cargo: {}", path.display()),
            )
            .with_details(json!({"path": path.display().to_string()})),
        ),
        None => checks.push(Check::fail(
            Scope::Build,
            "build.cargo",
            format!("cargo not found ({})", cargo_name.display()),
            "install the Rust toolchain (e.g. via https://rustup.rs) and ensure cargo is on PATH or set CARGO",
        )),
    }

    let rustc_name = env::var_os("RUSTC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("rustc"));
    let rustc_path = find_executable(&rustc_name, path_env.as_deref());
    match &rustc_path {
        Some(path) => match Command::new(path)
            .arg("--version")
            .stdin(Stdio::null())
            .output()
        {
            Ok(output) if output.status.success() => {
                let version_line = first_line(&output.stdout);
                match parse_rustc_version(&version_line) {
                    Some(version) if version >= MIN_RUST => checks.push(
                        Check::ok(
                            Scope::Build,
                            "build.rustc",
                            format!("found {version_line}"),
                        )
                        .with_details(json!({
                            "path": path.display().to_string(),
                            "version": version_line,
                        })),
                    ),
                    Some(version) => checks.push(Check::fail(
                        Scope::Build,
                        "build.rustc",
                        format!(
                            "rustc {} is older than the required {}.{} ({version_line})",
                            version.0, MIN_RUST.0, MIN_RUST.1
                        ),
                        "update Rust to 1.93 or newer (for example `rustup update stable`)",
                    )),
                    None => checks.push(Check::warn(
                        Scope::Build,
                        "build.rustc",
                        format!("could not parse rustc version from {version_line:?}"),
                        "ensure rustc is Rust 1.93 or newer",
                    )),
                }
            }
            Ok(output) => checks.push(Check::fail(
                Scope::Build,
                "build.rustc",
                format!(
                    "rustc --version failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
                "repair or reinstall the Rust toolchain",
            )),
            Err(error) => checks.push(Check::fail(
                Scope::Build,
                "build.rustc",
                format!("could not run rustc --version: {error}"),
                "repair or reinstall the Rust toolchain",
            )),
        },
        None => checks.push(Check::fail(
            Scope::Build,
            "build.rustc",
            format!("rustc not found ({})", rustc_name.display()),
            "install the Rust toolchain (e.g. via https://rustup.rs) and ensure rustc is on PATH or set RUSTC",
        )),
    }

    let triple = selection.rust_triple();
    if let Some(rustc) = &rustc_path {
        match Command::new(rustc)
            .args(["--print", "target-libdir", "--target", triple])
            .stdin(Stdio::null())
            .output()
        {
            Ok(output) if output.status.success() => {
                let libdir = first_line(&output.stdout);
                let path = Path::new(&libdir);
                let installed = path.is_dir()
                    && fs::read_dir(path)
                        .map(|mut entries| entries.next().is_some())
                        .unwrap_or(false);
                if installed && !libdir.is_empty() {
                    checks.push(
                        Check::ok(
                            Scope::Build,
                            "build.rust-target",
                            format!("Rust standard library for {triple} available at {libdir}"),
                        )
                        .with_details(json!({"triple": triple, "libdir": libdir})),
                    );
                } else {
                    checks.push(Check::fail(
                        Scope::Build,
                        "build.rust-target",
                        format!("Rust standard library for {triple} is not installed (expected {libdir})"),
                        format!("rustup target add {triple}"),
                    ));
                }
            }
            Ok(output) => checks.push(Check::fail(
                Scope::Build,
                "build.rust-target",
                format!(
                    "could not locate Rust standard library for {triple}: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
                format!("install the {triple} target (for example `rustup target add {triple}`)"),
            )),
            Err(error) => checks.push(Check::fail(
                Scope::Build,
                "build.rust-target",
                format!("could not run rustc for target {triple}: {error}"),
                format!("install the {triple} Rust target std library"),
            )),
        }
    } else {
        checks.push(Check::skip(
            Scope::Build,
            "build.rust-target",
            "skipped because rustc is unavailable",
        ));
    }

    let mut resolved: BTreeMap<&'static str, PathBuf> = BTreeMap::new();
    for requirement in host_tools(selection, options.single_elf) {
        let wanted = Path::new(&requirement.name);
        match find_executable(wanted, path_env.as_deref()) {
            Some(path) => {
                resolved.insert(requirement.id, path.clone());
                checks.push(
                    Check::ok(
                        Scope::Build,
                        requirement.id,
                        format!("found {}: {}", requirement.label, path.display()),
                    )
                    .with_details(
                        json!({"name": requirement.name, "path": path.display().to_string()}),
                    ),
                );
            }
            None => checks.push(Check::fail(
                Scope::Build,
                requirement.id,
                format!("missing {}: `{}`", requirement.label, requirement.name),
                requirement.remediation,
            )),
        }
    }

    for requirement in mingw_requirements(selection) {
        let detected = requirement.arch.cc();
        match find_executable(&detected, path_env.as_deref()) {
            Some(path) => checks.push(
                Check::ok(
                    Scope::Build,
                    requirement.id,
                    format!("found {}: {}", requirement.label, path.display()),
                )
                .with_details(json!({
                    "expected": requirement.expected,
                    "path": path.display().to_string(),
                })),
            ),
            None => checks.push(Check::fail(
                Scope::Build,
                requirement.id,
                format!(
                    "missing {} (expected {}; searched PATH, LLVM_MINGW_PREFIX and platform prefixes)",
                    requirement.label,
                    requirement.expected.join(" or ")
                ),
                requirement.remediation,
            )),
        }
    }

    if needs_multilib(selection) {
        match resolved.get("build.tool.gcc") {
            Some(gcc) => match probe_include(gcc, &["-m32"], "#include <stdint.h>\n") {
                Ok(()) => checks.push(
                    Check::ok(
                        Scope::Build,
                        "build.tool.multilib",
                        format!("32-bit compilation works with {}", gcc.display()),
                    )
                    .with_details(json!({"compiler": gcc.display().to_string()})),
                ),
                Err(error) => checks.push(Check::fail(
                    Scope::Build,
                    "build.tool.multilib",
                    format!("{} cannot compile 32-bit C code: {error}", gcc.display()),
                    "install 32-bit multilib support (e.g. gcc-multilib and libc6-dev-i386 on Debian/Ubuntu, glibc-devel.i686 on Fedora) and the i686 Rust target",
                )),
            },
            None => checks.push(Check::skip(
                Scope::Build,
                "build.tool.multilib",
                "skipped because gcc is unavailable",
            )),
        }
    }

    if needs_openssl(selection) {
        match resolved.get("build.tool.host-cc") {
            Some(compiler) => match probe_include(compiler, &[], "#include <openssl/sha.h>\n") {
                Ok(()) => checks.push(
                    Check::ok(
                        Scope::Build,
                        "build.openssl",
                        format!(
                            "OpenSSL development headers found by {}",
                            compiler.display()
                        ),
                    )
                    .with_details(json!({"compiler": compiler.display().to_string()})),
                ),
                Err(error) => checks.push(Check::fail(
                    Scope::Build,
                    "build.openssl",
                    format!(
                        "{} cannot include <openssl/sha.h>: {error}",
                        compiler.display()
                    ),
                    "install OpenSSL development headers and libcrypto (e.g. libssl-dev on Debian/Ubuntu, openssl-devel on Fedora) required by low31/low32 constrained launchers",
                )),
            },
            None => checks.push(Check::skip(
                Scope::Build,
                "build.openssl",
                "skipped because the host C compiler is unavailable",
            )),
        }
    }
}

fn runtime_remediation(selection: Selection) -> String {
    if selection.is_linux_arm64() {
        match selection.target {
            "aarch64" => "install an ARM64 Wine runtime with aarch64-unix/ntdll.so, aarch64-windows PE modules, loader and wineserver, or set WINELIB_WINE_ROOT / WINE_LIBDIR / WINELOADER".into(),
            "wow64" | "dual" => "install a Wine 10, 11, or 12 ARM64 runtime with aarch64-unix, aarch64-windows and i386-windows modules, FEX libraries, loader and wineserver; set WINELIB_WINE_ROOT / WINE_LIBDIR / WINELOADER".into(),
            _ => "install an ARM64 Wine runtime with aarch64-unix, aarch64-windows PE64 modules and FEX, loader and wineserver; set WINELIB_WINE_ROOT / WINE_LIBDIR / WINELOADER".into(),
        }
    } else if selection.is_macos() {
        match selection.target {
            "wow64" | "dual" => "install Wine for macOS x86_64 (Devel/Staging/Stable/Crossover) with x86_64-unix and i386-windows modules, or set WINELIB_WINE_ROOT / WINE_LIBDIR / WINELOADER".into(),
            _ => "install Wine for macOS x86_64 with x86_64-unix modules, loader and wineserver, or set WINELIB_WINE_ROOT / WINE_LIBDIR / WINELOADER".into(),
        }
    } else {
        match selection.target {
            "i386" => "install a Wine runtime with a 32-bit Unix i386-unix/ntdll.so (new WoW64 alone is not enough), or set WINELIB_WINE_ROOT / WINE_LIBDIR / WINELOADER to one".into(),
            "wow64" | "dual" => "install a Wine 10, 11, or 12 runtime with x86_64-unix and i386-windows PE32 modules, loader and wineserver, or set WINELIB_WINE_ROOT / WINE_LIBDIR / WINELOADER".into(),
            _ => "install a Wine runtime with x86_64-unix/ntdll.so, loader and wineserver, or set WINELIB_WINE_ROOT / WINE_LIBDIR / WINELOADER".into(),
        }
    }
}

fn needs_wine_protocol_gate(selection: Selection) -> bool {
    selection.has_wow64() || selection.is_linux_arm64()
}

fn wine_version_check(version: &str, needs_protocol: bool) -> (Status, String, Option<String>) {
    let supported = ["wine-10.", "wine-11.", "wine-12."]
        .iter()
        .any(|prefix| version.starts_with(prefix));
    if supported {
        (Status::Ok, format!("Wine version {version}"), None)
    } else if needs_protocol {
        (
            Status::Fail,
            format!(
                "unsupported Wine version {version} for this target; the bridge callback protocol accepts Wine 10, 11, or 12"
            ),
            Some("install Wine 10, 11, or 12 (the paired/WoW64 bridge callback protocol is version-gated)".into()),
        )
    } else {
        (
            Status::Warn,
            format!("Wine version {version} is outside the tested Wine 10-12 range"),
            Some("prefer Wine 10, 11, or 12".into()),
        )
    }
}

fn fex_requirements(selection: Selection) -> Vec<&'static str> {
    if !selection.is_linux_arm64() {
        return Vec::new();
    }
    match selection.target {
        "x86_64" => vec!["libarm64ecfex.dll"],
        "wow64" => vec!["libwow64fex.dll"],
        "dual" => vec!["libarm64ecfex.dll", "libwow64fex.dll"],
        _ => Vec::new(),
    }
}

fn wine_module_dirs(wine: &Wine) -> Vec<PathBuf> {
    let mut dirs = vec![
        wine.unix_libdir.clone(),
        wine.root.join("lib/wine"),
        wine.root.join("lib64/wine"),
        wine.root.join("lib32/wine"),
        wine.root.join("lib/aarch64-linux-gnu/wine"),
        wine.root.join("lib/x86_64-linux-gnu/wine"),
        wine.root.join("lib/i386-linux-gnu/wine"),
    ];
    dirs.sort();
    dirs.dedup();
    dirs.retain(|dir| dir.is_dir());
    dirs
}

fn find_wine_module(wine: &Wine, subdir: &str, file: &str) -> Option<PathBuf> {
    wine_module_dirs(wine)
        .into_iter()
        .map(|dir| dir.join(subdir).join(file))
        .find(|path| path.is_file())
}

fn runtime_checks(selection: Selection, _options: &Options, checks: &mut Vec<Check>) {
    if cfg!(target_os = "macos") != selection.is_macos() {
        checks.push(Check::fail(
            Scope::Runtime,
            "runtime.platform",
            format!(
                "cannot run {}/{} for host target {} on this {} host",
                selection.target,
                selection.memory,
                selection.rust_triple(),
                current_os_label()
            ),
            "run runtime diagnostics on the target host or choose a target supported by this host",
        ));
        checks.push(Check::skip(
            Scope::Runtime,
            "runtime.wine",
            "skipped because the target host OS differs",
        ));
        return;
    }
    if selection.is_cross() {
        checks.push(Check::fail(
            Scope::Runtime,
            "runtime.host-target",
            format!(
                "cannot run cross-built {} artifacts on this host; use `cargo winelib build` and run on the target host",
                selection.rust_triple()
            ),
            "run `cargo winelib doctor --build-only` here and run runtime diagnostics on the target host",
        ));
        checks.push(Check::skip(
            Scope::Runtime,
            "runtime.wine",
            "skipped because the target host target is cross-compiled from this host",
        ));
        return;
    }

    let wine = match Wine::discover_runtime(selection.target) {
        Ok(wine) => wine,
        Err(error) => {
            checks.push(Check::fail(
                Scope::Runtime,
                "runtime.wine",
                format!("no usable Wine {} runtime: {error}", selection.target),
                runtime_remediation(selection),
            ));
            runner_checks(checks);
            return;
        }
    };
    checks.push(
        Check::ok(
            Scope::Runtime,
            "runtime.wine",
            format!(
                "found Wine runtime at {} (loader {}, server {}, libdir {})",
                wine.root.display(),
                wine.loader.display(),
                wine.server.display(),
                wine.unix_libdir.display()
            ),
        )
        .with_details(json!({
            "root": wine.root.display().to_string(),
            "loader": wine.loader.display().to_string(),
            "server": wine.server.display().to_string(),
            "unix_libdir": wine.unix_libdir.display().to_string(),
        })),
    );

    if selection.is_linux_arm64() {
        match find_wine_module(&wine, "aarch64-windows", "ntdll.dll") {
            Some(path) => checks.push(
                Check::ok(
                    Scope::Runtime,
                    "runtime.pe64-modules",
                    format!("found aarch64-windows PE64 modules: {}", path.display()),
                )
                .with_details(json!({"path": path.display().to_string()})),
            ),
            None => checks.push(Check::fail(
                Scope::Runtime,
                "runtime.pe64-modules",
                "Wine installation lacks aarch64-windows/ntdll.dll",
                "install a complete ARM64 Wine runtime (Wine 10, 11, or 12) with aarch64-windows PE modules, or set WINELIB_WINE_ROOT to one",
            )),
        }
    }

    let needs_protocol = needs_wine_protocol_gate(selection);
    match Command::new(&wine.loader)
        .arg("--version")
        .env("WINEDEBUG", "-all")
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) if output.status.success() => {
            let version = first_line(&output.stdout);
            if version.is_empty() {
                let remediation = if needs_protocol {
                    "ensure the discovered Wine loader is executable and prints a version; the bridge protocol requires Wine 10, 11, or 12"
                } else {
                    "ensure the discovered Wine loader is executable and can run `--version`"
                };
                checks.push(Check::fail(
                    Scope::Runtime,
                    "runtime.wine-version",
                    format!("{} --version printed no version", wine.loader.display()),
                    remediation,
                ));
            } else {
                let (status, message, remediation) = wine_version_check(&version, needs_protocol);
                let check = match status {
                    Status::Ok => Check::ok(Scope::Runtime, "runtime.wine-version", message),
                    Status::Warn => Check::warn(
                        Scope::Runtime,
                        "runtime.wine-version",
                        message,
                        remediation.unwrap_or_default(),
                    ),
                    _ => Check::fail(
                        Scope::Runtime,
                        "runtime.wine-version",
                        message,
                        remediation.unwrap_or_default(),
                    ),
                }
                .with_details(json!({
                    "loader": wine.loader.display().to_string(),
                    "version": version,
                    "protocol_gated": needs_protocol,
                }));
                checks.push(check);
            }
        }
        Ok(output) => {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let remediation = if needs_protocol {
                "ensure the discovered Wine loader is executable and works; the bridge protocol requires Wine 10, 11, or 12"
            } else {
                "ensure the discovered Wine loader is executable and can run `--version`"
            };
            checks.push(Check::fail(
                Scope::Runtime,
                "runtime.wine-version",
                format!(
                    "{} --version failed ({}): {detail}",
                    wine.loader.display(),
                    output.status
                ),
                remediation,
            ));
        }
        Err(error) => checks.push(Check::fail(
            Scope::Runtime,
            "runtime.wine-version",
            format!("could not run {} --version: {error}", wine.loader.display()),
            "ensure the discovered Wine loader is executable",
        )),
    }

    let fex = fex_requirements(selection);
    if !fex.is_empty() {
        let mut found = Vec::new();
        let mut missing = Vec::new();
        for file in &fex {
            match find_wine_module(&wine, "aarch64-windows", file) {
                Some(path) => found.push(json!({
                    "file": *file,
                    "path": path.display().to_string(),
                })),
                None => missing.push(*file),
            }
        }
        if missing.is_empty() {
            checks.push(
                Check::ok(
                    Scope::Runtime,
                    "runtime.fex",
                    format!("found FEX emulator libraries: {}", fex.join(", ")),
                )
                .with_details(json!({"found": found})),
            );
        } else {
            checks.push(
                Check::fail(
                    Scope::Runtime,
                    "runtime.fex",
                    format!(
                        "missing FEX emulator libraries under Wine aarch64-windows modules: {}",
                        missing.join(", ")
                    ),
                    format!(
                        "install FEX libraries ({}) under the Wine aarch64-windows directory or use a Wine build that bundles FEX for x86/x86-64 PE execution on Linux AArch64",
                        missing.join(", ")
                    ),
                )
                .with_details(json!({"missing": missing, "found": found})),
            );
        }
    }

    runner_checks(checks);
}

#[cfg(not(target_os = "macos"))]
const LINUX_RUNNER_TOOLS: &[&str] = &[
    "bash", "bwrap", "ip", "timeout", "realpath", "mktemp", "uname", "locale",
];

#[cfg(not(target_os = "macos"))]
fn probe_bwrap(bwrap: &Path) -> std::result::Result<(), String> {
    let true_path = [Path::new("/bin/true"), Path::new("/usr/bin/true")]
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| "could not find a `true` executable for the sandbox probe".to_owned())?;
    let output = Command::new(bwrap)
        .args(["--unshare-user", "--ro-bind", "/", "/"])
        .arg(true_path)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| error.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim().lines().take(3).collect::<Vec<_>>().join("; ");
        Err(if detail.is_empty() {
            format!("bwrap exited with {}", output.status)
        } else {
            detail
        })
    }
}

#[cfg(not(target_os = "macos"))]
fn check_utf8_locale(locale: &Path) -> std::result::Result<(), String> {
    let output = Command::new(locale)
        .arg("charmap")
        .env("LANG", "C.UTF-8")
        .env_remove("LC_ALL")
        .env_remove("LC_CTYPE")
        .env_remove("LC_MESSAGES")
        .stdin(Stdio::null())
        .output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "locale charmap failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let charmap = first_line(&output.stdout);
    if charmap.eq_ignore_ascii_case("UTF-8") || charmap.eq_ignore_ascii_case("utf8") {
        Ok(())
    } else {
        Err(format!(
            "locale charmap reported {charmap:?} for LANG=C.UTF-8"
        ))
    }
}

#[cfg(not(target_os = "macos"))]
fn runner_checks(checks: &mut Vec<Check>) {
    let path_env = env::var_os("PATH");
    let mut resolved: BTreeMap<&'static str, PathBuf> = BTreeMap::new();
    let mut missing = Vec::new();
    for name in LINUX_RUNNER_TOOLS {
        match find_executable(Path::new(name), path_env.as_deref()) {
            Some(path) => {
                resolved.insert(name, path);
            }
            None => missing.push(*name),
        }
    }
    if missing.is_empty() {
        checks.push(
            Check::ok(
                Scope::Runtime,
                "runtime.runner.tools",
                format!(
                    "found isolated-runner prerequisites: {}",
                    LINUX_RUNNER_TOOLS.join(", ")
                ),
            )
            .with_details(json!({
                "tools": resolved.iter().map(|(name, path)| json!({
                    "name": name,
                    "path": path.display().to_string(),
                })).collect::<Vec<_>>(),
            })),
        );
    } else {
        checks.push(
            Check::fail(
                Scope::Runtime,
                "runtime.runner.tools",
                format!("missing isolated-runner prerequisites: {}", missing.join(", ")),
                "install the missing runner prerequisites (bash, bubblewrap, iproute2, GNU coreutils, glibc locale tooling); on Debian/Ubuntu: `sudo apt install bash bubblewrap iproute2 coreutils locales`. The built launcher can also be run directly without the sandbox",
            )
            .with_details(json!({"missing": missing})),
        );
    }
    match resolved.get("bwrap") {
        Some(bwrap) => match probe_bwrap(bwrap) {
            Ok(()) => checks.push(Check::ok(
                Scope::Runtime,
                "runtime.runner.user-namespaces",
                format!("bwrap can create an unprivileged user namespace ({})", bwrap.display()),
            )),
            Err(error) => checks.push(Check::fail(
                Scope::Runtime,
                "runtime.runner.user-namespaces",
                format!("bwrap cannot create an unprivileged user namespace: {error}"),
                "enable unprivileged user namespaces (e.g. check kernel.unprivileged_userns_clone and AppArmor userns restrictions) or launch the built executable directly",
            )),
        },
        None => checks.push(Check::skip(
            Scope::Runtime,
            "runtime.runner.user-namespaces",
            "skipped because bwrap is unavailable",
        )),
    }
    match resolved.get("locale") {
        Some(locale) => match check_utf8_locale(locale) {
            Ok(()) => checks.push(Check::ok(
                Scope::Runtime,
                "runtime.runner.locale-utf8",
                "locale charmap reports UTF-8 for LANG=C.UTF-8",
            )),
            Err(error) => checks.push(Check::fail(
                Scope::Runtime,
                "runtime.runner.locale-utf8",
                error,
                "enable a UTF-8 locale such as C.UTF-8 (e.g. install locales/libc-bin and generate C.UTF-8, or set LANG=C.UTF-8)",
            )),
        },
        None => checks.push(Check::skip(
            Scope::Runtime,
            "runtime.runner.locale-utf8",
            "skipped because `locale` is unavailable",
        )),
    }
}

#[cfg(target_os = "macos")]
fn runner_checks(checks: &mut Vec<Check>) {
    let path_env = env::var_os("PATH");
    let tools: &[(&str, &str, Option<&str>)] = &[
        (
            "sandbox-exec",
            "sandbox-exec is missing; run on a supported macOS with Xcode Command Line Tools or launch the built executable directly",
            Some("/usr/bin/sandbox-exec"),
        ),
        (
            "bash",
            "install bash; the isolated runner is a bash script",
            None,
        ),
        (
            "mktemp",
            "ensure BSD mktemp is available (part of macOS base system)",
            None,
        ),
        (
            "sh",
            "ensure /bin/sh is available (part of macOS base system)",
            Some("/bin/sh"),
        ),
    ];
    let mut missing = Vec::new();
    let mut found = Vec::new();
    for (name, _, absolute) in tools {
        let wanted = absolute
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(name));
        match find_executable(&wanted, path_env.as_deref()) {
            Some(path) => found.push(json!({
                "name": name,
                "path": path.display().to_string(),
            })),
            None => missing.push(*name),
        }
    }
    let remediation = tools
        .iter()
        .filter(|(name, _, _)| missing.contains(name))
        .map(|(_, remediation, _)| *remediation)
        .collect::<Vec<_>>()
        .join("; ");
    if missing.is_empty() {
        checks.push(
            Check::ok(
                Scope::Runtime,
                "runtime.runner.tools",
                "found isolated-runner prerequisites: sandbox-exec, bash, mktemp, sh",
            )
            .with_details(json!({"tools": found})),
        );
    } else {
        checks.push(
            Check::fail(
                Scope::Runtime,
                "runtime.runner.tools",
                format!(
                    "missing isolated-runner prerequisites: {}",
                    missing.join(", ")
                ),
                remediation,
            )
            .with_details(json!({"missing": missing})),
        );
    }
}

/// Run the doctor: render a human or JSON report and return an error when any
/// check failed. Diagnostics never modify the project or Wine prefixes.
pub fn run(args: Vec<String>) -> Result<()> {
    let options = parse_args(args)?;
    if options.help {
        println!("{HELP}");
        return Ok(());
    }
    let report = diagnose(&options);
    if options.json {
        println!("{}", serde_json::to_string_pretty(&report.json())?);
    } else {
        print!("{}", report.human());
    }
    if report.ok() {
        Ok(())
    } else {
        let failures = report.failures();
        Err(format!(
            "doctor found {failures} failure{}",
            if failures == 1 { "" } else { "s" }
        )
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = env::temp_dir().join(format!(
                "winelib-doctor-{tag}-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn selection(
        host: Option<&str>,
        target: &str,
        memory: Option<&str>,
        single: bool,
        laa: Option<bool>,
    ) -> (Selection, Options) {
        // An unspecified fixture host models Linux x86-64 even when this
        // test binary runs on macOS or Linux ARM64.
        let host = host.map(|name| normalize_host_target(Some(name)).unwrap().unwrap());
        let selection = Selection::new_for_host(host, Some(target), memory, laa).unwrap();
        let options = Options {
            single_elf: single,
            ..Options::default()
        };
        (selection, options)
    }

    fn scope(action: impl FnOnce(&mut Vec<Check>)) -> Vec<Check> {
        let mut checks = Vec::new();
        action(&mut checks);
        checks
    }

    #[test]
    fn parse_accepts_selection_scope_and_json_flags() {
        let parsed = parse_args(vec![
            "doctor".into(),
            "--target".into(),
            "wow64".into(),
            "--memory".into(),
            "low32".into(),
            "--host-target".into(),
            "x86_64-unknown-linux-gnu".into(),
            "--single-elf".into(),
            "--dll".into(),
            "sample.dll".into(),
            "--build-only".into(),
            "--json".into(),
            "--frozen".into(),
        ])
        .unwrap();
        assert_eq!(parsed.target.as_deref(), Some("wow64"));
        assert_eq!(parsed.memory.as_deref(), Some("low32"));
        assert_eq!(
            parsed.host_target.as_deref(),
            Some("x86_64-unknown-linux-gnu")
        );
        assert!(parsed.single_elf);
        assert!(parsed.build_only);
        assert!(!parsed.runtime_only);
        assert!(parsed.json);
        assert_eq!(parsed.dlls.len(), 1);

        let help = parse_args(vec!["--help".into()]).unwrap();
        assert!(help.help);
        assert!(parse_args(vec!["--build-only".into(), "--runtime-only".into()]).is_err());
        assert!(parse_args(vec!["--runtime-only".into(), "--build-only".into()]).is_err());
        assert!(parse_args(vec![
            "--target".into(),
            "x86_64".into(),
            "--target".into(),
            "dual".into()
        ])
        .is_err());
        assert!(parse_args(vec![
            "--large-address-aware".into(),
            "--no-large-address-aware".into()
        ])
        .is_err());
        assert!(parse_args(vec!["--unknown".into()]).is_err());
    }

    #[test]
    fn json_report_has_stable_shape_and_summary() {
        let options = Options {
            json: true,
            ..Options::default()
        };
        let (sel, _) = selection(None, "x86_64", Some("native"), false, None);
        let mut report = Report::new(&options, Some(sel));
        report
            .checks
            .push(Check::ok(Scope::Selection, "selection.config", "ok"));
        report.checks.push(Check::fail(
            Scope::Build,
            "build.cargo",
            "missing cargo",
            "install rust",
        ));
        report
            .checks
            .push(Check::skip(Scope::Runtime, "runtime.wine", "skipped"));
        let json = report.json();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["ok"], false);
        assert_eq!(json["scope"], "all");
        assert_eq!(json["selection"]["target"], "x86_64");
        assert_eq!(json["selection"]["memory"], "native");
        assert_eq!(json["summary"]["ok"], 1);
        assert_eq!(json["summary"]["fail"], 1);
        assert_eq!(json["summary"]["skip"], 1);
        let checks = json["checks"].as_array().unwrap();
        assert_eq!(checks[1]["id"], "build.cargo");
        assert_eq!(checks[1]["status"], "fail");
        assert_eq!(checks[1]["remediation"], "install rust");
        assert!(checks[0].get("remediation").is_none());
        assert!(!report.ok());
        assert_eq!(report.failures(), 1);
        let _ = serde_json::to_string_pretty(&json).unwrap();
    }

    #[test]
    fn human_report_lists_status_and_remediation() {
        let options = Options::default();
        let (sel, _) = selection(None, "wow64", Some("mixed"), false, None);
        let mut report = Report::new(&options, Some(sel));
        report.checks.push(Check::fail(
            Scope::Build,
            "build.tool.gcc",
            "missing gcc",
            "install gcc",
        ));
        let text = report.human();
        assert!(text.contains("Winelib doctor: wow64/mixed"));
        assert!(text.contains("[fail] build.tool.gcc: missing gcc"));
        assert!(text.contains("fix: install gcc"));
        assert!(text.contains("1 failure(s)"));
    }

    #[test]
    fn executable_lookup_uses_direct_paths_and_each_path_directory() {
        let dir = TempDir::new("tools");
        let bin = dir.0.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let tool = bin.join("demo-tool");
        fs::write(&tool, "").unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        let path = env::join_paths([dir.0.join("empty"), bin.clone()]).unwrap();
        assert_eq!(
            find_executable(Path::new("demo-tool"), Some(&path)),
            Some(tool.clone())
        );
        assert_eq!(find_executable(&tool, None), Some(tool.clone()));
        assert!(find_executable(Path::new("missing-tool"), Some(&path)).is_none());
        assert!(find_executable(&dir.0.join("missing"), Some(&path)).is_none());
        let not_exec = dir.0.join("not-exec");
        fs::write(&not_exec, "").unwrap();
        fs::set_permissions(&not_exec, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(find_executable(&not_exec, None).is_none());
    }

    fn tool_names(selection: Selection, single: bool) -> Vec<String> {
        host_tools(selection, single)
            .into_iter()
            .map(|req| req.name)
            .collect()
    }

    #[test]
    fn host_tool_requirements_are_target_aware() {
        let (native, _) = selection(None, "x86_64", Some("native"), false, None);
        let names = tool_names(native, false);
        for wanted in ["gcc", "cc", "ld", "as", "nm"] {
            assert!(
                names.iter().any(|name| name == wanted),
                "{wanted}: {names:?}"
            );
        }
        assert!(!names.iter().any(|name| name == "objcopy"));
        assert!(!names.iter().any(|name| name.contains("mingw")));

        let names = tool_names(native, true);
        assert!(names.iter().any(|name| name == "objcopy"));
        let (constrained, _) = selection(None, "x86_64", Some("low31"), false, None);
        let names = tool_names(constrained, false);
        assert!(names.iter().any(|name| name == "sha256sum"));
        assert!(needs_openssl(constrained));

        let (i386, _) = selection(None, "i386", Some("native"), false, None);
        assert!(needs_multilib(i386));
        let names = tool_names(i386, false);
        assert!(names.iter().any(|name| name == "gcc"));
        assert!(!needs_multilib(native));

        let (mac_pe64, _) = selection(
            Some("x86_64-apple-darwin"),
            "x86_64",
            Some("native"),
            false,
            None,
        );
        let names = tool_names(mac_pe64, false);
        assert_eq!(names, vec!["cc", "nm"]);
        assert!(!needs_openssl(mac_pe64));

        let (mac_low, _) = selection(
            Some("x86_64-apple-darwin"),
            "x86_64",
            Some("low31"),
            true,
            None,
        );
        let names = tool_names(mac_low, true);
        assert!(names.iter().any(|name| name == "shasum"));
        assert!(!names.iter().any(|name| name == "sha256sum"));

        let (wow, _) = selection(None, "wow64", Some("mixed"), false, None);
        let names = tool_names(wow, false);
        assert!(!names.iter().any(|name| name == "gcc"));
        assert!(names.iter().any(|name| name == "cc"));
        assert!(names.iter().any(|name| name == "nm"));

        let (dual, _) = selection(None, "dual", Some("mixed"), false, None);
        let names = tool_names(dual, false);
        for wanted in ["gcc", "cc", "ld", "as", "nm", "objcopy"] {
            assert!(
                names.iter().any(|name| name == wanted),
                "{wanted}: {names:?}"
            );
        }

        let (arm, _) = selection(
            Some("aarch64-unknown-linux-gnu"),
            "x86_64",
            Some("mixed"),
            false,
            None,
        );
        let names = tool_names(arm, false);
        assert!(!names.iter().any(|name| name == "gcc"));
        assert!(names.iter().any(|name| name == "aarch64-linux-gnu-gcc"));
        assert!(names.iter().any(|name| name == "aarch64-linux-gnu-nm"));
    }

    #[test]
    fn mingw_requirements_follow_paired_targets() {
        let (native, _) = selection(None, "x86_64", Some("native"), false, None);
        assert!(mingw_arches(native).is_empty());

        let (wow, _) = selection(None, "wow64", Some("mixed"), false, None);
        assert_eq!(mingw_arches(wow), vec![PeArch::I386]);

        let (mac_pe64, _) = selection(
            Some("x86_64-apple-darwin"),
            "x86_64",
            Some("native"),
            false,
            None,
        );
        assert_eq!(mingw_arches(mac_pe64), vec![PeArch::X86_64]);

        let (mac_wow, _) = selection(
            Some("x86_64-apple-darwin"),
            "wow64",
            Some("mixed"),
            false,
            None,
        );
        assert_eq!(mingw_arches(mac_wow), vec![PeArch::I386]);

        let (mac_dual, _) = selection(
            Some("x86_64-apple-darwin"),
            "dual",
            Some("mixed"),
            false,
            None,
        );
        assert_eq!(mingw_arches(mac_dual), vec![PeArch::X86_64, PeArch::I386]);

        let (arm_x64, _) = selection(
            Some("aarch64-unknown-linux-gnu"),
            "x86_64",
            Some("mixed"),
            false,
            None,
        );
        assert_eq!(mingw_arches(arm_x64), vec![PeArch::Arm64Ec]);

        let (arm_a64, _) = selection(
            Some("aarch64-unknown-linux-gnu"),
            "aarch64",
            Some("mixed"),
            false,
            None,
        );
        assert_eq!(mingw_arches(arm_a64), vec![PeArch::Aarch64]);

        let (arm_dual, _) = selection(
            Some("aarch64-unknown-linux-gnu"),
            "dual",
            Some("mixed"),
            false,
            None,
        );
        assert_eq!(
            mingw_arches(arm_dual),
            vec![PeArch::Arm64Ec, PeArch::I386, PeArch::Aarch64]
        );
        let ids: Vec<_> = mingw_requirements(arm_dual)
            .into_iter()
            .map(|req| req.id)
            .collect();
        assert_eq!(
            ids,
            vec![
                "build.tool.mingw-arm64ec",
                "build.tool.mingw-i686",
                "build.tool.mingw-aarch64"
            ]
        );
    }

    fn metadata_fixture() -> Value {
        json!({
            "packages": [
                {
                    "id": "path+file:///work/app#0.1.0",
                    "name": "app",
                    "manifest_path": "/work/app/Cargo.toml",
                    "targets": [
                        {
                            "name": "app",
                            "kind": ["cdylib"],
                            "crate_types": ["cdylib"],
                        },
                        {
                            "name": "build-script-build",
                            "kind": ["custom-build"],
                            "crate_types": ["bin"],
                        }
                    ],
                    "dependencies": [
                        {"name": "winelib", "kind": null, "features": ["wow64"]},
                        {"name": "winelib-bindgen", "kind": "build", "features": []}
                    ],
                },
                {
                    "id": "path+file:///work/winelib#0.4.0",
                    "name": "winelib",
                    "manifest_path": "/work/winelib/Cargo.toml",
                    "targets": [{"name": "winelib", "kind": ["lib"], "crate_types": ["lib"]}],
                    "dependencies": [],
                }
            ],
            "resolve": {
                "nodes": [
                    {
                        "id": "path+file:///work/app#0.1.0",
                        "deps": [
                            {
                                "name": "winelib",
                                "pkg": "path+file:///work/winelib#0.4.0",
                                "dep_kinds": [{"kind": null, "target": null}]
                            }
                        ],
                        "features": []
                    },
                    {
                        "id": "path+file:///work/winelib#0.4.0",
                        "deps": [],
                        "features": ["wow64"]
                    }
                ]
            }
        })
    }

    #[test]
    fn project_checks_accept_complete_wow64_project() {
        let info = metadata_fixture();
        let (sel, opts) = selection(None, "wow64", Some("mixed"), false, None);
        let manifest = Path::new("/work/app/Cargo.toml");
        let checks = scope(|checks| project_checks(&info, manifest, sel, &opts, checks));
        assert!(
            checks.iter().all(|check| check.status == Status::Ok),
            "{:?}",
            checks
                .iter()
                .map(|c| (&c.id, c.status, &c.message))
                .collect::<Vec<_>>()
        );
        assert!(checks
            .iter()
            .any(|check| check.id == "project.wow64-feature"));
    }

    #[test]
    fn project_checks_report_missing_dependency_feature_script_and_bindgen() {
        let mut info = metadata_fixture();
        let package = &mut info["packages"][0];
        package["dependencies"] = json!([]);
        package["targets"] = json!([{"name": "app", "kind": ["bin"], "crate_types": ["bin"]}]);
        info["resolve"]["nodes"][0]["deps"] = json!([]);
        info["resolve"]["nodes"][1]["features"] = json!([]);
        let (sel, opts) = selection(None, "wow64", Some("mixed"), false, None);
        let manifest = Path::new("/work/app/Cargo.toml");
        let checks = scope(|checks| project_checks(&info, manifest, sel, &opts, checks));
        let failed: Vec<&str> = checks
            .iter()
            .filter(|check| check.status == Status::Fail)
            .map(|check| check.id.as_str())
            .collect();
        for wanted in [
            "project.lib-target",
            "project.winelib-dependency",
            "project.wow64-feature",
            "project.build-script",
            "project.bindgen-dependency",
        ] {
            assert!(failed.contains(&wanted), "{wanted}: {failed:?}");
        }
        for check in checks.iter().filter(|check| check.status == Status::Fail) {
            assert!(
                check.remediation.is_some(),
                "{} lacks remediation",
                check.id
            );
        }

        let (native, _) = selection(None, "x86_64", Some("native"), false, None);
        let checks = scope(|checks| project_checks(&info, manifest, native, &opts, checks));
        assert!(!checks
            .iter()
            .any(|check| check.id == "project.wow64-feature"));
        assert!(!checks
            .iter()
            .any(|check| check.id == "project.build-script"));
    }

    #[test]
    fn project_checks_reject_virtual_workspace_and_bad_dll() {
        let info = metadata_fixture();
        let (sel, _) = selection(None, "wow64", Some("mixed"), false, None);
        let checks = scope(|checks| {
            project_checks(
                &info,
                Path::new("/work/Cargo.toml"),
                sel,
                &Options::default(),
                checks,
            )
        });
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].id, "project.package");
        assert_eq!(checks[0].status, Status::Fail);

        let dir = TempDir::new("dll");
        let bad = dir.0.join("not-a-dll.txt");
        fs::write(&bad, b"hello").unwrap();
        let mut options = Options::default();
        options.dlls.push(bad);
        let checks = scope(|checks| {
            project_checks(
                &info,
                Path::new("/work/app/Cargo.toml"),
                sel,
                &options,
                checks,
            )
        });
        let dll = checks
            .iter()
            .find(|check| check.id == "project.dlls")
            .unwrap();
        assert_eq!(dll.status, Status::Fail);
        assert!(dll.remediation.is_some());

        let options = Options {
            dlls: vec![dir.0.join("sample.dll")],
            ..Options::default()
        };
        let (native, _) = selection(None, "x86_64", Some("native"), false, None);
        let checks = scope(|checks| {
            project_checks(
                &info,
                Path::new("/work/app/Cargo.toml"),
                native,
                &options,
                checks,
            )
        });
        let dll = checks
            .iter()
            .find(|check| check.id == "project.dlls")
            .unwrap();
        assert_eq!(dll.status, Status::Fail);
        assert!(dll.message.contains("--dll requires"));
    }

    #[test]
    fn macos_low_memory_requires_single_elf() {
        let (sel, opts) = selection(
            Some("x86_64-apple-darwin"),
            "wow64",
            Some("low31"),
            false,
            None,
        );
        assert!(sel.is_macos());
        let checks = scope(|checks| build_checks(sel, &opts, checks));
        if cfg!(target_os = "macos") {
            assert!(checks
                .iter()
                .any(|check| check.id == "build.macos-single-elf" && check.status == Status::Fail));
        } else {
            assert!(checks
                .iter()
                .any(|check| check.id == "build.platform" && check.status == Status::Fail));
            assert!(checks
                .iter()
                .any(|check| check.id == "build.tools" && check.status == Status::Skip));
        }
    }

    #[test]
    fn wine_version_gate_and_fex_requirements_are_target_aware() {
        assert_eq!(wine_version_check("wine-10.0", true).0, Status::Ok);
        assert_eq!(wine_version_check("wine-11.17", true).0, Status::Ok);
        assert_eq!(wine_version_check("wine-12.0", true).0, Status::Ok);
        assert_eq!(wine_version_check("wine-9.0", true).0, Status::Fail);
        assert_eq!(wine_version_check("wine-9.0", false).0, Status::Warn);
        assert!(wine_version_check("wine-9.0", true).2.is_some());

        let (arm_x64, _) = selection(
            Some("aarch64-unknown-linux-gnu"),
            "x86_64",
            Some("mixed"),
            false,
            None,
        );
        assert!(needs_wine_protocol_gate(arm_x64));
        let files: Vec<_> = fex_requirements(arm_x64).into_iter().collect();
        assert_eq!(files, vec!["libarm64ecfex.dll"]);

        let (arm_a64, _) = selection(
            Some("aarch64-unknown-linux-gnu"),
            "aarch64",
            Some("mixed"),
            false,
            None,
        );
        assert!(fex_requirements(arm_a64).is_empty());

        let (arm_dual, _) = selection(
            Some("aarch64-unknown-linux-gnu"),
            "dual",
            Some("mixed"),
            false,
            None,
        );
        let files: Vec<_> = fex_requirements(arm_dual).into_iter().collect();
        assert_eq!(files, vec!["libarm64ecfex.dll", "libwow64fex.dll"]);

        let (wow, _) = selection(None, "wow64", Some("mixed"), false, None);
        assert!(needs_wine_protocol_gate(wow));
        let (native, _) = selection(None, "x86_64", Some("native"), false, None);
        assert!(!needs_wine_protocol_gate(native));
        assert!(fex_requirements(native).is_empty());
    }

    #[test]
    fn rustc_version_parser_rejects_garbage_and_nightly_suffix() {
        assert_eq!(
            parse_rustc_version("rustc 1.93.0 (254b59607 2026-01-01)"),
            Some((1, 93))
        );
        assert_eq!(
            parse_rustc_version("rustc 1.92.0-nightly (abc 2025-12-01)"),
            Some((1, 92))
        );
        assert_eq!(parse_rustc_version("rustc 2.0.0"), Some((2, 0)));
        assert_eq!(parse_rustc_version("not rustc"), None);
        assert_eq!(parse_rustc_version("rustc"), None);
    }

    #[test]
    fn find_wine_module_searches_known_libdirs() {
        let dir = TempDir::new("wine-modules");
        let root = dir.0.join("wine");
        let libdir = root.join("lib/wine");
        fs::create_dir_all(libdir.join("aarch64-windows")).unwrap();
        fs::write(libdir.join("aarch64-windows/ntdll.dll"), b"").unwrap();
        let wine = Wine {
            root: root.clone(),
            loader: root.join("bin/wine"),
            server: root.join("bin/wineserver"),
            unix_libdir: libdir.clone(),
        };
        assert_eq!(
            find_wine_module(&wine, "aarch64-windows", "ntdll.dll"),
            Some(libdir.join("aarch64-windows/ntdll.dll"))
        );
        assert!(find_wine_module(&wine, "aarch64-windows", "libarm64ecfex.dll").is_none());
        fs::write(libdir.join("aarch64-windows/libarm64ecfex.dll"), b"").unwrap();
        assert_eq!(
            find_wine_module(&wine, "aarch64-windows", "libarm64ecfex.dll"),
            Some(libdir.join("aarch64-windows/libarm64ecfex.dll"))
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn linux_runner_tool_list_covers_required_components() {
        for required in [
            "bash", "bwrap", "ip", "timeout", "locale", "realpath", "mktemp",
        ] {
            assert!(
                LINUX_RUNNER_TOOLS.contains(&required),
                "{required}: {LINUX_RUNNER_TOOLS:?}"
            );
        }
    }
}
