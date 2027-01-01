//! Static `cargo winelib inspect` implementation.
//!
//! The command reads PE images without loading them. It reports architecture,
//! imports and exports (including ordinal-only exports and forwarders),
//! compares two images, checks a Rust ABI contract's export names against a
//! DLL, and emits an ABI contract skeleton without guessing signatures.
mod abi;
mod diff;
mod pe;

use crate::Result;
use abi::{AbiReport, AbiStatus};
use diff::Diff;
use pe::{Forwarder, ImportedSymbol, PeInfo};
use serde_json::Value;
use std::{fmt::Write as _, fs, io::Read, path::Path};

const MAX_PE_FILE: u64 = 256 * 1024 * 1024;
const MAX_ABI_SOURCE: u64 = 16 * 1024 * 1024;
const MAX_TEXT_EXTRA: usize = 20;

const HELP: &str = "\
Usage:
  cargo winelib inspect <DLL> [--json]
  cargo winelib inspect diff <OLD.dll> <NEW.dll> [--json]
  cargo winelib inspect check-abi <DLL> <CONTRACT.rs> [--optional NAME]... [--json]
  cargo winelib inspect skeleton <DLL>

Static PE analysis; images are never loaded or executed.
  <DLL>          Print architecture, exports, imports, delay-load imports,
                 version resource versions and LAA. Annotates stdcall names.
                 --imports / --exports restrict text/JSON report sections.
  diff           Compare architecture, export names/ordinals/forwarders and imports.
                 RVAs and import hints are ignored.
  check-abi      Check every export declared by a Rust ABI contract
                 (`pub mod exports { pub use super::Type as name; }`) against
                 the DLL's named exports. Forwarded names are reported but count
                 as present; missing names exit non-zero.
  skeleton       Print a Rust ABI contract skeleton listing named exports.
                 PE files have no signatures, so none are guessed: replace the
                 intentionally unresolved placeholder type before building.
  --imports      Report only imports and delay-load imports (with <DLL>).
  --exports      Report only exports (with <DLL>).
  --json         Print machine-readable JSON (not valid for `skeleton`).
  --             Treat all following arguments as paths.
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sections {
    pub imports: bool,
    pub exports: bool,
}

impl Default for Sections {
    fn default() -> Self {
        Self {
            imports: true,
            exports: true,
        }
    }
}

pub fn run(args: Vec<String>) -> Result<()> {
    let mut json = false;
    let mut only_imports = false;
    let mut only_exports = false;
    let mut positional = Vec::new();
    let mut options = true;
    let mut optional = std::collections::BTreeSet::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if options && arg == "--optional" {
            optional.insert(args.next().ok_or("--optional requires an export name")?);
            continue;
        }
        if options && arg == "--" {
            options = false;
            continue;
        }
        if options && arg == "--json" {
            json = true;
            continue;
        }
        if options && arg == "--imports" {
            only_imports = true;
            continue;
        }
        if options && arg == "--exports" {
            only_exports = true;
            continue;
        }
        if options && matches!(arg.as_str(), "-h" | "--help") {
            emit(&format!("{HELP}\n"))?;
            return Ok(());
        }
        if options && arg.starts_with('-') && arg != "-" {
            return Err(format!("inspect: unknown option {arg}\n{HELP}").into());
        }
        positional.push(arg);
    }
    if !optional.is_empty() && positional.first().map(String::as_str) != Some("check-abi") {
        return Err("--optional requires check-abi".into());
    }
    if (only_imports || only_exports)
        && (positional.len() != 1
            || matches!(
                positional.first().map(String::as_str),
                Some("diff" | "check-abi" | "skeleton" | "help")
            ))
    {
        return Err("--imports/--exports require a single DLL path".into());
    }
    match positional.first().map(String::as_str) {
        None => Err(HELP.into()),
        Some("help") if positional.len() == 1 => {
            emit(&format!("{HELP}\n"))?;
            Ok(())
        }
        Some("diff") => {
            let (old_path, new_path) = two_paths(&positional, "diff")?;
            let old = load_pe(old_path)?;
            let new = load_pe(new_path)?;
            let changes = diff::compare(&old, &new);
            if json {
                print_json(&changes.to_json(old_path, new_path, &old, &new))?;
            } else {
                emit(&render_diff(&changes, old_path, new_path, &old, &new))?;
            }
            Ok(())
        }
        Some("check-abi") => {
            let (dll_path, abi_path) = two_paths(&positional, "check-abi")?;
            let info = load_pe(dll_path)?;
            let source = read_bounded(abi_path, MAX_ABI_SOURCE, "ABI contract source")?;
            let source = std::str::from_utf8(&source)
                .map_err(|_| format!("{}: ABI contract is not valid UTF-8", abi_path.display()))?;
            let contract =
                abi::parse_contract(source).map_err(|e| format!("{}: {e}", abi_path.display()))?;
            let mut report = abi::check(&info, &contract);
            for export in &mut report.exports {
                if optional.remove(&export.name) && export.status == AbiStatus::Missing {
                    export.status = AbiStatus::OptionalMissing;
                }
            }
            if let Some(unknown) = optional.first() {
                return Err(format!("unknown optional export {unknown}").into());
            }
            report.missing = report
                .exports
                .iter()
                .filter(|e| e.status == AbiStatus::Missing)
                .map(|e| e.name.clone())
                .collect();
            if json {
                print_json(&abi::to_json(dll_path, abi_path, &info, &report))?;
            } else {
                emit(&render_abi_check(&report, dll_path, abi_path, &info))?;
            }
            if !report.missing.is_empty() {
                let shown = report
                    .missing
                    .iter()
                    .take(10)
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                let more = report.missing.len().saturating_sub(10);
                let suffix = if more > 0 {
                    format!(", ... and {more} more")
                } else {
                    String::new()
                };
                return Err(format!(
                    "ABI check failed for {}: {} missing export(s): {shown}{suffix}",
                    dll_path.display(),
                    report.missing.len()
                )
                .into());
            }
            Ok(())
        }
        Some("skeleton") => {
            if positional.len() != 2 {
                return Err(
                    format!("inspect skeleton expects exactly one DLL path\n{HELP}").into(),
                );
            }
            if json {
                return Err("inspect skeleton emits Rust source, not JSON".into());
            }
            let path = Path::new(&positional[1]);
            let info = load_pe(path)?;
            emit(&abi::skeleton(&info, path)?)?;
            Ok(())
        }
        Some(_) if positional.len() == 1 => {
            let path = Path::new(&positional[0]);
            let info = load_pe(path)?;
            let sections = Sections {
                imports: only_imports || !only_exports,
                exports: only_exports || !only_imports,
            };
            if json {
                print_json(&report_json(&info, path, sections))?;
            } else {
                let text = if sections == Sections::default() {
                    render_report(&info, path)
                } else {
                    render_report_sections(&info, path, sections)
                };
                emit(&text)?;
            }
            Ok(())
        }
        Some(_) => Err(format!("inspect: unexpected arguments\n{HELP}").into()),
    }
}

fn two_paths<'a>(positional: &'a [String], command: &str) -> Result<(&'a Path, &'a Path)> {
    if positional.len() != 3 {
        return Err(format!("inspect {command} expects exactly two paths\n{HELP}").into());
    }
    Ok((Path::new(&positional[1]), Path::new(&positional[2])))
}

/// Read at most `limit` bytes from a regular file.
pub(super) fn read_bounded(path: &Path, limit: u64, what: &str) -> Result<Vec<u8>> {
    let file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: {what} is not a regular file", path.display()).into());
    }
    if meta.len() > limit {
        return Err(format!(
            "{}: {what} is too large ({} bytes; limit {limit} bytes)",
            path.display(),
            meta.len()
        )
        .into());
    }
    let mut data = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if data.len() as u64 > limit {
        return Err(format!("{}: {what} exceeds the {limit}-byte limit", path.display()).into());
    }
    Ok(data)
}

fn load_pe(path: &Path) -> Result<PeInfo> {
    let data = read_bounded(path, MAX_PE_FILE, "PE image")?;
    pe::parse(&data).map_err(|e| format!("{}: {e}", path.display()).into())
}

fn emit(text: &str) -> Result<()> {
    write_stdout(std::io::stdout(), text.as_bytes())
        .map_err(|e| format!("inspect: failed to write output: {e}").into())
}

fn write_stdout<W: std::io::Write>(mut writer: W, bytes: &[u8]) -> std::io::Result<()> {
    match writer.write_all(bytes).and_then(|()| writer.flush()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e),
    }
}

fn print_json(value: &Value) -> Result<()> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    emit(&text)
}

fn report_json(info: &PeInfo, path: &Path, sections: Sections) -> Value {
    let mut value = info.to_json(path);
    if let Some(object) = value.as_object_mut() {
        if !sections.exports {
            object.remove("exports");
        }
        if !sections.imports {
            object.remove("imports");
            object.remove("delay_imports");
        }
    }
    value
}

fn format_label(format: &str) -> &str {
    match format {
        "pe32" => "PE32",
        "pe32+" => "PE32+",
        other => other,
    }
}

fn render_forwarder(forwarder: &Forwarder) -> String {
    format!("forwarder {forwarder}")
}

fn render_report(info: &PeInfo, path: &Path) -> String {
    render_report_sections(info, path, Sections::default())
}

fn stdcall_suffix(name: &str) -> String {
    match pe::stdcall_decoration(name) {
        Some(d) => format!(" [stdcall {} ({} bytes)]", d.undecorated, d.bytes),
        None => String::new(),
    }
}

fn render_report_sections(info: &PeInfo, path: &Path, sections: Sections) -> String {
    let mut out = String::new();
    let kind = if info.is_dll { "DLL" } else { "PE image" };
    writeln!(
        out,
        "{}: {} ({}, {}-bit), {}, {} bytes",
        path.display(),
        info.machine,
        format_label(info.format),
        info.bits,
        kind,
        info.size
    )
    .expect("write to string");
    writeln!(
        out,
        "  image base: {:#x}, timestamp: {:#x}",
        info.image_base, info.timestamp
    )
    .expect("write to string");
    if let Some(name) = &info.dll_name {
        writeln!(out, "  export DLL name: {name}").expect("write to string");
    }
    writeln!(
        out,
        "  large address aware: {}",
        if info.large_address_aware {
            "yes"
        } else {
            "no"
        }
    )
    .expect("write to string");
    if let Some(version) = &info.file_version {
        writeln!(out, "  file version: {version}").expect("write to string");
    }
    if let Some(version) = &info.product_version {
        writeln!(out, "  product version: {version}").expect("write to string");
    }
    if sections.exports {
        if info.exports.is_empty() {
            writeln!(out, "  exports: none").expect("write to string");
        } else {
            writeln!(out, "  exports ({}):", info.exports.len()).expect("write to string");
            for export in &info.exports {
                let names = if export.names.is_empty() {
                    "(unnamed)".to_owned()
                } else {
                    export
                        .names
                        .iter()
                        .map(|name| format!("{name}{}", stdcall_suffix(name)))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let forwarder = export
                    .forwarder
                    .as_ref()
                    .map(|f| format!(" -> {}", render_forwarder(f)))
                    .unwrap_or_default();
                writeln!(
                    out,
                    "    {:<5} {names}  rva={:#x}{forwarder}",
                    export.ordinal, export.rva
                )
                .expect("write to string");
            }
        }
    }
    if sections.imports {
        render_imports(&mut out, "imports", &info.imports);
        render_imports(&mut out, "delay-load imports", &info.delay_imports);
    }
    out
}

fn render_imports(out: &mut String, label: &str, imports: &[pe::ImportDll]) {
    let symbols: usize = imports.iter().map(|dll| dll.symbols.len()).sum();
    if imports.is_empty() {
        writeln!(out, "  {label}: none").expect("write to string");
    } else {
        writeln!(
            out,
            "  {label} ({} DLLs, {symbols} symbols):",
            imports.len()
        )
        .expect("write to string");
        for dll in imports {
            writeln!(out, "    {}", dll.dll).expect("write to string");
            for symbol in &dll.symbols {
                match symbol {
                    ImportedSymbol::Named { name, hint } => {
                        writeln!(out, "      {name}{} (hint {hint})", stdcall_suffix(name))
                            .expect("write to string")
                    }
                    ImportedSymbol::Ordinal(ordinal) => {
                        writeln!(out, "      ordinal {ordinal}").expect("write to string")
                    }
                }
            }
        }
    }
}

fn render_diff(
    differences: &Diff,
    old_path: &Path,
    new_path: &Path,
    old: &PeInfo,
    new: &PeInfo,
) -> String {
    let mut out = String::new();
    writeln!(out, "old: {}", old_path.display()).expect("write to string");
    writeln!(out, "new: {}", new_path.display()).expect("write to string");
    let old_arch = format!(
        "{} ({}, {}-bit)",
        old.machine,
        format_label(old.format),
        old.bits
    );
    let new_arch = format!(
        "{} ({}, {}-bit)",
        new.machine,
        format_label(new.format),
        new.bits
    );
    if differences.architecture_changed {
        writeln!(out, "architecture: {old_arch} -> {new_arch}").expect("write to string");
    } else {
        writeln!(out, "architecture: {old_arch}").expect("write to string");
    }
    if differences.dll_name_changed {
        let old_name = old.dll_name.as_deref().unwrap_or("(none)");
        let new_name = new.dll_name.as_deref().unwrap_or("(none)");
        writeln!(out, "dll name: {old_name} -> {new_name}").expect("write to string");
    }
    if differences.exports.added.is_empty()
        && differences.exports.removed.is_empty()
        && differences.exports.changed.is_empty()
    {
        writeln!(out, "exports: unchanged").expect("write to string");
    } else {
        writeln!(out, "exports:").expect("write to string");
        for export in &differences.exports.added {
            writeln!(out, "  + {}", export_ref_text(export)).expect("write to string");
        }
        for export in &differences.exports.removed {
            writeln!(out, "  - {}", export_ref_text(export)).expect("write to string");
        }
        for change in &differences.exports.changed {
            let name = change.name.as_deref().unwrap_or("(unnamed)");
            let mut parts = Vec::new();
            if change.old_ordinal != change.new_ordinal {
                parts.push(format!(
                    "ordinal {} -> {}",
                    change.old_ordinal, change.new_ordinal
                ));
            }
            if change.old_forwarder != change.new_forwarder {
                parts.push(format!(
                    "{} -> {}",
                    forwarder_option(change.old_forwarder.as_ref()),
                    forwarder_option(change.new_forwarder.as_ref())
                ));
            }
            writeln!(out, "  ~ {name}: {}", parts.join(", ")).expect("write to string");
        }
    }
    for (label, changes) in [
        ("imports", &differences.imports),
        ("delay-load imports", &differences.delay_imports),
    ] {
        if changes.added.is_empty() && changes.removed.is_empty() && changes.changed.is_empty() {
            writeln!(out, "{label}: unchanged").expect("write to string");
        } else {
            writeln!(out, "{label}:").expect("write to string");
            for dll in &changes.added {
                writeln!(out, "  + {}", dll.dll).expect("write to string");
                for symbol in &dll.symbols {
                    writeln!(out, "      + {}", import_symbol_text(symbol))
                        .expect("write to string");
                }
            }
            for dll in &changes.removed {
                writeln!(out, "  - {}", dll.dll).expect("write to string");
                for symbol in &dll.symbols {
                    writeln!(out, "      - {}", import_symbol_text(symbol))
                        .expect("write to string");
                }
            }
            for change in &changes.changed {
                writeln!(out, "  ~ {}", change.dll).expect("write to string");
                for symbol in &change.added {
                    writeln!(out, "      + {}", import_symbol_text(symbol))
                        .expect("write to string");
                }
                for symbol in &change.removed {
                    writeln!(out, "      - {}", import_symbol_text(symbol))
                        .expect("write to string");
                }
            }
        }
    }
    writeln!(
        out,
        "identical: {}",
        if differences.identical { "yes" } else { "no" }
    )
    .expect("write to string");
    out
}

fn export_ref_text(export: &diff::ExportRef) -> String {
    let name = export.name.as_deref().unwrap_or("(unnamed)");
    let forwarder = export
        .forwarder
        .as_ref()
        .map(|f| format!(", {}", render_forwarder(f)))
        .unwrap_or_default();
    format!("{name} (ordinal {}{forwarder})", export.ordinal)
}

fn forwarder_option(forwarder: Option<&Forwarder>) -> String {
    forwarder
        .map(|f| f.to_string())
        .unwrap_or_else(|| "(none)".to_owned())
}

fn import_symbol_text(symbol: &diff::ImportSymbol) -> String {
    match symbol {
        diff::ImportSymbol::Named(name) => name.clone(),
        diff::ImportSymbol::Ordinal(ordinal) => format!("ordinal {ordinal}"),
    }
}

fn render_abi_check(report: &AbiReport, dll_path: &Path, abi_path: &Path, info: &PeInfo) -> String {
    let mut out = String::new();
    let result = if report.missing.is_empty() {
        "OK"
    } else {
        "FAILED"
    };
    let forwarded = report
        .exports
        .iter()
        .filter(|e| matches!(e.status, AbiStatus::Forwarded))
        .count();
    writeln!(
        out,
        "ABI check: {} against {} ({}): {result}",
        dll_path.display(),
        abi_path.display(),
        info.machine
    )
    .expect("write to string");
    writeln!(
        out,
        "  checked {} export(s), {} missing, {} forwarded, {} extra DLL export(s)",
        report.exports.len(),
        report.missing.len(),
        forwarded,
        report.extra.len()
    )
    .expect("write to string");
    if !report.missing.is_empty() {
        writeln!(out, "  missing:").expect("write to string");
        for export in &report.exports {
            if matches!(export.status, AbiStatus::Missing) {
                writeln!(out, "    {} (type {})", export.name, export.ty).expect("write to string");
            }
        }
    }
    for export in &report.exports {
        if export.status == AbiStatus::OptionalMissing {
            writeln!(out, "  optional export absent: {}", export.name).expect("write to string");
        }
    }
    let forwarded_exports = report
        .exports
        .iter()
        .filter(|e| matches!(e.status, AbiStatus::Forwarded))
        .collect::<Vec<_>>();
    if !forwarded_exports.is_empty() {
        writeln!(out, "  forwarded:").expect("write to string");
        for export in forwarded_exports {
            let forwarder = export
                .forwarder
                .as_ref()
                .map(|f| f.to_string())
                .unwrap_or_default();
            writeln!(
                out,
                "    {} (ordinal {}, {})",
                export.name,
                export.ordinal.unwrap_or(0),
                forwarder
            )
            .expect("write to string");
        }
    }
    if !report.extra.is_empty() {
        writeln!(out, "  extra DLL exports:").expect("write to string");
        for name in report.extra.iter().take(MAX_TEXT_EXTRA) {
            writeln!(out, "    {name}").expect("write to string");
        }
        let more = report.extra.len().saturating_sub(MAX_TEXT_EXTRA);
        if more > 0 {
            writeln!(out, "    ... and {more} more").expect("write to string");
        }
    }
    out
}

#[cfg(test)]
mod tests;
