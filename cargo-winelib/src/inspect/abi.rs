//! Rust ABI contract name checking and signature-free skeleton output.
use super::pe::{Export, Forwarder, PeInfo};
use crate::Result;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    path::Path,
};
use syn::{Item, UseTree, Visibility};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ContractExport {
    pub name: String,
    pub ty: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AbiStatus {
    Present,
    Forwarded,
    Missing,
    OptionalMissing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AbiExportStatus {
    pub name: String,
    pub ty: String,
    pub status: AbiStatus,
    pub ordinal: Option<u32>,
    pub forwarder: Option<Forwarder>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AbiReport {
    pub exports: Vec<AbiExportStatus>,
    pub missing: Vec<String>,
    pub extra: Vec<String>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Parse the export module of a Rust ABI contract. Only the documented subset
/// (`pub mod exports { pub use super::Type as name; }`) is accepted.
pub(super) fn parse_contract(source: &str) -> Result<Vec<ContractExport>> {
    let file = syn::parse_file(source).map_err(|e| format!("invalid ABI contract: {e}"))?;
    let mut exports: Option<Vec<ContractExport>> = None;
    let mut aliases = BTreeSet::new();
    for item in &file.items {
        match item {
            Item::Mod(module) if module.ident == "exports" => {
                if exports.is_some() {
                    return Err("ABI contract has more than one exports module".into());
                }
                exports = Some(parse_exports_module(module)?);
            }
            Item::Type(alias)
                if matches!(alias.vis, Visibility::Public(_))
                    && alias.generics == syn::Generics::default() =>
            {
                aliases.insert(alias.ident.to_string());
            }
            _ => {}
        }
    }
    let exports = exports.ok_or("ABI contract has no `pub mod exports { ... }`")?;
    if exports.is_empty() {
        return Err("ABI contract exports module has no exports".into());
    }
    for export in &exports {
        if !aliases.contains(&export.ty) {
            return Err(format!(
                "ABI export {:?} refers to missing or non-public top-level type alias {:?}",
                export.name, export.ty
            )
            .into());
        }
    }
    Ok(exports)
}

fn parse_exports_module(module: &syn::ItemMod) -> Result<Vec<ContractExport>> {
    if !matches!(module.vis, Visibility::Public(_))
        || module.attrs.iter().any(|a| !a.path().is_ident("doc"))
    {
        return Err("ABI contract exports module must be an unconditional public module".into());
    }
    let (_, items) = module
        .content
        .as_ref()
        .ok_or("ABI contract exports module must be inline")?;
    let expected = "expected `pub use super::FunctionType as export_name;` in exports";
    let mut seen = BTreeSet::new();
    let mut exports = Vec::new();
    for item in items {
        let Item::Use(item_use) = item else {
            return Err(expected.into());
        };
        if !matches!(item_use.vis, Visibility::Public(_))
            || item_use.leading_colon.is_some()
            || item_use.attrs.iter().any(|a| !a.path().is_ident("doc"))
        {
            return Err(expected.into());
        }
        let UseTree::Path(path) = &item_use.tree else {
            return Err(expected.into());
        };
        if path.ident != "super" {
            return Err(expected.into());
        }
        let (name, ty) = match &*path.tree {
            UseTree::Rename(rename) => (rename.rename.to_string(), rename.ident.to_string()),
            UseTree::Name(name) => (name.ident.to_string(), name.ident.to_string()),
            _ => return Err(expected.into()),
        };
        if !valid_name(&name) {
            return Err(format!("invalid ABI export name {name:?}").into());
        }
        if !seen.insert(name.clone()) {
            return Err(format!("duplicate ABI export {name:?}").into());
        }
        exports.push(ContractExport { name, ty });
    }
    Ok(exports)
}

fn find_by_name(info: &PeInfo) -> BTreeMap<&str, &Export> {
    let mut by_name = BTreeMap::new();
    for export in &info.exports {
        for name in &export.names {
            by_name.entry(name.as_str()).or_insert(export);
        }
    }
    by_name
}

pub(super) fn check(info: &PeInfo, contract: &[ContractExport]) -> AbiReport {
    let by_name = find_by_name(info);
    let mut statuses = Vec::with_capacity(contract.len());
    let mut missing = Vec::new();
    for export in contract {
        match by_name.get(export.name.as_str()) {
            Some(found) => {
                let status = if found.forwarder.is_some() {
                    AbiStatus::Forwarded
                } else {
                    AbiStatus::Present
                };
                statuses.push(AbiExportStatus {
                    name: export.name.clone(),
                    ty: export.ty.clone(),
                    status,
                    ordinal: Some(found.ordinal),
                    forwarder: found.forwarder.clone(),
                });
            }
            None => {
                missing.push(export.name.clone());
                statuses.push(AbiExportStatus {
                    name: export.name.clone(),
                    ty: export.ty.clone(),
                    status: AbiStatus::Missing,
                    ordinal: None,
                    forwarder: None,
                });
            }
        }
    }
    let declared = contract
        .iter()
        .map(|e| e.name.as_str())
        .collect::<BTreeSet<_>>();
    let mut extra = BTreeSet::new();
    for export in &info.exports {
        for name in &export.names {
            if !declared.contains(name.as_str()) {
                extra.insert(name.clone());
            }
        }
    }
    AbiReport {
        exports: statuses,
        missing,
        extra: extra.into_iter().collect(),
    }
}

pub(super) fn to_json(
    dll_path: &Path,
    abi_path: &Path,
    info: &PeInfo,
    report: &AbiReport,
) -> Value {
    let exports = report
        .exports
        .iter()
        .map(|export| {
            let status = match export.status {
                AbiStatus::Present => "present",
                AbiStatus::Forwarded => "forwarded",
                AbiStatus::Missing => "missing",
                AbiStatus::OptionalMissing => "optional_missing",
            };
            json!({
                "name": &export.name,
                "type": &export.ty,
                "status": status,
                "ordinal": export.ordinal,
                "forwarder": export.forwarder.as_ref().map(Forwarder::to_json),
            })
        })
        .collect::<Vec<_>>();
    let forwarded = report
        .exports
        .iter()
        .filter(|e| matches!(e.status, AbiStatus::Forwarded))
        .map(|e| e.name.clone())
        .collect::<Vec<_>>();
    json!({
        "dll": dll_path.display().to_string(),
        "abi": abi_path.display().to_string(),
        "machine": info.machine,
        "ok": report.missing.is_empty(),
        "checked": report.exports.len(),
        "exports": exports,
        "missing": &report.missing,
        "forwarded": forwarded,
        "extra": &report.extra,
    })
}

const RUST_KEYWORDS: &[&str] = &[
    "abstract", "as", "async", "await", "become", "box", "break", "const", "continue", "crate",
    "do", "dyn", "else", "enum", "extern", "false", "final", "fn", "for", "if", "impl", "in",
    "let", "loop", "macro", "match", "mod", "move", "mut", "override", "priv", "pub", "ref",
    "return", "self", "Self", "static", "struct", "super", "trait", "true", "try", "type",
    "typeof", "union", "unsafe", "unsized", "use", "virtual", "where", "while", "yield",
];

fn plain_ident(name: &str) -> bool {
    let Some(first) = name.bytes().next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || RUST_KEYWORDS.contains(&name)
    {
        return false;
    }
    matches!(syn::parse_str::<syn::Ident>(name), Ok(ident) if ident == name)
}

/// Emit a contract skeleton with names and ordinals only. Signatures are never
/// inferred; the placeholder type is deliberately unresolved.
pub(super) fn skeleton(info: &PeInfo, path: &Path) -> Result<String> {
    let mut out = String::new();
    writeln!(
        out,
        "// ABI contract skeleton generated by `cargo winelib inspect skeleton`."
    )?;
    writeln!(out, "// Source: {:?}", path.display().to_string())?;
    writeln!(
        out,
        "// DLL: {:?}",
        info.dll_name.as_deref().unwrap_or("<search path DLL>")
    )?;
    writeln!(
        out,
        "// Architecture: {} ({}, {}-bit)",
        info.machine, info.format, info.bits
    )?;
    writeln!(out, "//")?;
    writeln!(
        out,
        "// PE export tables do not record parameter or return types. This skeleton"
    )?;
    writeln!(
        out,
        "// lists export names and ordinals only and deliberately does not guess"
    )?;
    writeln!(
        out,
        "// signatures. Replace `UnresolvedSignature` with the real"
    )?;
    writeln!(
        out,
        "// `unsafe extern \"system\" fn` aliases (and supporting declarations) from the"
    )?;
    writeln!(out, "// DLL's headers or source.")?;
    writeln!(out, "//")?;
    writeln!(
        out,
        "// TODO: `UnresolvedAbiSignature` is intentionally undefined, so this"
    )?;
    writeln!(
        out,
        "// skeleton does not build until the placeholder is replaced."
    )?;
    writeln!(
        out,
        "pub type UnresolvedSignature = UnresolvedAbiSignature;"
    )?;
    writeln!(out)?;
    writeln!(out, "pub mod exports {{")?;

    let mut emitted = 0usize;
    let mut ordinal_only = Vec::new();
    let mut unsupported = Vec::new();
    for export in &info.exports {
        if export.names.is_empty() {
            ordinal_only.push((export.ordinal, export.forwarder.as_ref()));
            continue;
        }
        let valid = export
            .names
            .iter()
            .filter(|name| plain_ident(name))
            .collect::<Vec<_>>();
        for name in &export.names {
            if !plain_ident(name) {
                unsupported.push((export.ordinal, name.as_str(), export.forwarder.as_ref()));
            }
        }
        if valid.is_empty() {
            continue;
        }
        match &export.forwarder {
            Some(forwarder) => writeln!(
                out,
                "    // ordinal {} (forwarder {:?})",
                export.ordinal,
                forwarder.to_string()
            )?,
            None => writeln!(out, "    // ordinal {}", export.ordinal)?,
        }
        for name in valid {
            writeln!(out, "    pub use super::UnresolvedSignature as {name};")?;
            emitted += 1;
        }
    }
    if emitted == 0 {
        writeln!(
            out,
            "    // No export names suitable for the contract were found."
        )?;
    }
    writeln!(out, "}}")?;

    if !ordinal_only.is_empty() {
        writeln!(out)?;
        writeln!(
            out,
            "// Ordinal-only exports (no name; the ABI contract cannot reference them):"
        )?;
        for (ordinal, forwarder) in ordinal_only {
            match forwarder {
                Some(forwarder) => writeln!(
                    out,
                    "//   ordinal {ordinal} (forwarder {:?})",
                    forwarder.to_string()
                )?,
                None => writeln!(out, "//   ordinal {ordinal}")?,
            }
        }
    }
    if !unsupported.is_empty() {
        writeln!(out)?;
        writeln!(
            out,
            "// Exports whose names are not plain Rust identifiers (not representable"
        )?;
        writeln!(out, "// as `pub use super::Type as name;`):")?;
        for (ordinal, name, forwarder) in unsupported {
            match forwarder {
                Some(forwarder) => writeln!(
                    out,
                    "//   ordinal {ordinal} {name:?} (forwarder {:?})",
                    forwarder.to_string()
                )?,
                None => writeln!(out, "//   ordinal {ordinal} {name:?}")?,
            }
        }
    }
    Ok(out)
}
