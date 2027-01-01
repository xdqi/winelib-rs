//! Semantic ABI differences between two PE images.
//!
//! Export RVAs and import hints are deliberately ignored: only architecture,
//! DLL name, export names/ordinals/forwarders and imported symbols matter.
use super::pe::{Forwarder, ImportDll, ImportedSymbol, PeInfo};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ExportRef {
    pub ordinal: u32,
    pub name: Option<String>,
    pub forwarder: Option<Forwarder>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ExportChange {
    pub name: Option<String>,
    pub old_ordinal: u32,
    pub new_ordinal: u32,
    pub old_forwarder: Option<Forwarder>,
    pub new_forwarder: Option<Forwarder>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ExportDiff {
    pub added: Vec<ExportRef>,
    pub removed: Vec<ExportRef>,
    pub changed: Vec<ExportChange>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ImportSymbol {
    Named(String),
    Ordinal(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ImportDllSymbols {
    pub dll: String,
    pub symbols: Vec<ImportSymbol>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ImportDllChange {
    pub dll: String,
    pub added: Vec<ImportSymbol>,
    pub removed: Vec<ImportSymbol>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ImportDiff {
    pub added: Vec<ImportDllSymbols>,
    pub removed: Vec<ImportDllSymbols>,
    pub changed: Vec<ImportDllChange>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Diff {
    pub architecture_changed: bool,
    pub dll_name_changed: bool,
    pub exports: ExportDiff,
    pub imports: ImportDiff,
    pub delay_imports: ImportDiff,
    pub identical: bool,
}

#[derive(Clone)]
struct NamedExport {
    ordinal: u32,
    forwarder: Option<Forwarder>,
}

fn named_exports(info: &PeInfo) -> BTreeMap<String, NamedExport> {
    let mut map = BTreeMap::new();
    for export in &info.exports {
        for name in &export.names {
            map.insert(
                name.clone(),
                NamedExport {
                    ordinal: export.ordinal,
                    forwarder: export.forwarder.clone(),
                },
            );
        }
    }
    map
}

fn unnamed_exports(info: &PeInfo) -> BTreeMap<u32, Option<Forwarder>> {
    info.exports
        .iter()
        .filter(|export| export.names.is_empty())
        .map(|export| (export.ordinal, export.forwarder.clone()))
        .collect()
}

fn export_ref_key(export: &ExportRef) -> (u32, Option<&str>) {
    (export.ordinal, export.name.as_deref())
}

fn export_change_key(change: &ExportChange) -> (u32, Option<&str>) {
    (change.old_ordinal, change.name.as_deref())
}

pub(super) fn compare(old: &PeInfo, new: &PeInfo) -> Diff {
    let architecture_changed =
        old.machine != new.machine || old.format != new.format || old.bits != new.bits;
    let dll_name_changed = old.dll_name != new.dll_name;

    let old_named = named_exports(old);
    let new_named = named_exports(new);
    let mut names = BTreeSet::new();
    for name in old_named.keys().chain(new_named.keys()) {
        names.insert(name.clone());
    }
    let mut exports = ExportDiff::default();
    for name in names {
        match (old_named.get(&name), new_named.get(&name)) {
            (Some(old_export), None) => exports.removed.push(ExportRef {
                ordinal: old_export.ordinal,
                name: Some(name),
                forwarder: old_export.forwarder.clone(),
            }),
            (None, Some(new_export)) => exports.added.push(ExportRef {
                ordinal: new_export.ordinal,
                name: Some(name),
                forwarder: new_export.forwarder.clone(),
            }),
            (Some(old_export), Some(new_export)) => {
                if old_export.ordinal != new_export.ordinal
                    || old_export.forwarder != new_export.forwarder
                {
                    exports.changed.push(ExportChange {
                        name: Some(name),
                        old_ordinal: old_export.ordinal,
                        new_ordinal: new_export.ordinal,
                        old_forwarder: old_export.forwarder.clone(),
                        new_forwarder: new_export.forwarder.clone(),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let old_unnamed = unnamed_exports(old);
    let new_unnamed = unnamed_exports(new);
    let mut ordinals = BTreeSet::new();
    for ordinal in old_unnamed.keys().chain(new_unnamed.keys()) {
        ordinals.insert(*ordinal);
    }
    for ordinal in ordinals {
        match (old_unnamed.get(&ordinal), new_unnamed.get(&ordinal)) {
            (Some(old_forwarder), None) => exports.removed.push(ExportRef {
                ordinal,
                name: None,
                forwarder: old_forwarder.clone(),
            }),
            (None, Some(new_forwarder)) => exports.added.push(ExportRef {
                ordinal,
                name: None,
                forwarder: new_forwarder.clone(),
            }),
            (Some(old_forwarder), Some(new_forwarder)) if old_forwarder != new_forwarder => {
                exports.changed.push(ExportChange {
                    name: None,
                    old_ordinal: ordinal,
                    new_ordinal: ordinal,
                    old_forwarder: old_forwarder.clone(),
                    new_forwarder: new_forwarder.clone(),
                });
            }
            _ => {}
        }
    }
    exports
        .added
        .sort_by(|a, b| export_ref_key(a).cmp(&export_ref_key(b)));
    exports
        .removed
        .sort_by(|a, b| export_ref_key(a).cmp(&export_ref_key(b)));
    exports
        .changed
        .sort_by(|a, b| export_change_key(a).cmp(&export_change_key(b)));

    let imports = compare_imports(&old.imports, &new.imports);
    let delay_imports = compare_imports(&old.delay_imports, &new.delay_imports);
    let identical = !architecture_changed
        && !dll_name_changed
        && exports.added.is_empty()
        && exports.removed.is_empty()
        && exports.changed.is_empty()
        && imports.added.is_empty()
        && imports.removed.is_empty()
        && imports.changed.is_empty()
        && delay_imports == ImportDiff::default();
    Diff {
        architecture_changed,
        dll_name_changed,
        exports,
        imports,
        delay_imports,
        identical,
    }
}

fn compare_imports(old: &[ImportDll], new: &[ImportDll]) -> ImportDiff {
    let old_imports = import_map(old);
    let new_imports = import_map(new);
    let mut dlls = BTreeSet::new();
    for key in old_imports.keys().chain(new_imports.keys()) {
        dlls.insert(key.clone());
    }
    let mut imports = ImportDiff::default();
    for key in dlls {
        match (old_imports.get(&key), new_imports.get(&key)) {
            (Some((old_name, old_symbols)), None) => imports.removed.push(ImportDllSymbols {
                dll: old_name.clone(),
                symbols: old_symbols.iter().cloned().collect(),
            }),
            (None, Some((new_name, new_symbols))) => imports.added.push(ImportDllSymbols {
                dll: new_name.clone(),
                symbols: new_symbols.iter().cloned().collect(),
            }),
            (Some((old_name, old_symbols)), Some((_, new_symbols))) => {
                let added = new_symbols
                    .difference(old_symbols)
                    .cloned()
                    .collect::<Vec<_>>();
                let removed = old_symbols
                    .difference(new_symbols)
                    .cloned()
                    .collect::<Vec<_>>();
                if !added.is_empty() || !removed.is_empty() {
                    imports.changed.push(ImportDllChange {
                        dll: old_name.clone(),
                        added,
                        removed,
                    });
                }
            }
            (None, None) => {}
        }
    }

    imports
}

fn import_map(imports: &[ImportDll]) -> BTreeMap<String, (String, BTreeSet<ImportSymbol>)> {
    let mut map: BTreeMap<String, (String, BTreeSet<ImportSymbol>)> = BTreeMap::new();
    for dll in imports {
        let key = dll.dll.to_ascii_lowercase();
        let entry = map
            .entry(key)
            .or_insert_with(|| (dll.dll.clone(), BTreeSet::new()));
        for symbol in &dll.symbols {
            let symbol = match symbol {
                ImportedSymbol::Named { name, .. } => ImportSymbol::Named(name.clone()),
                ImportedSymbol::Ordinal(ordinal) => ImportSymbol::Ordinal(*ordinal),
            };
            entry.1.insert(symbol);
        }
    }
    map
}

fn export_ref_json(export: &ExportRef) -> Value {
    json!({
        "name": &export.name,
        "ordinal": export.ordinal,
        "forwarder": export.forwarder.as_ref().map(Forwarder::to_json),
    })
}

fn export_change_json(change: &ExportChange) -> Value {
    json!({
        "name": &change.name,
        "old_ordinal": change.old_ordinal,
        "new_ordinal": change.new_ordinal,
        "old_forwarder": change.old_forwarder.as_ref().map(Forwarder::to_json),
        "new_forwarder": change.new_forwarder.as_ref().map(Forwarder::to_json),
    })
}

fn import_symbol_json(symbol: &ImportSymbol) -> Value {
    match symbol {
        ImportSymbol::Named(name) => json!({ "name": name }),
        ImportSymbol::Ordinal(ordinal) => json!({ "ordinal": ordinal }),
    }
}

fn import_dll_json(dll: &ImportDllSymbols) -> Value {
    json!({
        "dll": &dll.dll,
        "symbols": dll.symbols.iter().map(import_symbol_json).collect::<Vec<_>>(),
    })
}

fn import_change_json(change: &ImportDllChange) -> Value {
    json!({
        "dll": &change.dll,
        "added": change.added.iter().map(import_symbol_json).collect::<Vec<_>>(),
        "removed": change.removed.iter().map(import_symbol_json).collect::<Vec<_>>(),
    })
}

impl Diff {
    pub(super) fn to_json(
        &self,
        old_path: &Path,
        new_path: &Path,
        old: &PeInfo,
        new: &PeInfo,
    ) -> Value {
        let side = |path: &Path, info: &PeInfo| {
            json!({
                "path": path.display().to_string(),
                "machine": info.machine,
                "machine_id": info.machine_id,
                "format": info.format,
                "bits": info.bits,
                "dll_name": &info.dll_name,
            })
        };
        json!({
            "old": side(old_path, old),
            "new": side(new_path, new),
            "architecture_changed": self.architecture_changed,
            "dll_name_changed": self.dll_name_changed,
            "exports": {
                "added": self.exports.added.iter().map(export_ref_json).collect::<Vec<_>>(),
                "removed": self.exports.removed.iter().map(export_ref_json).collect::<Vec<_>>(),
                "changed": self.exports.changed.iter().map(export_change_json).collect::<Vec<_>>(),
            },
            "imports": {
                "added": self.imports.added.iter().map(import_dll_json).collect::<Vec<_>>(),
                "removed": self.imports.removed.iter().map(import_dll_json).collect::<Vec<_>>(),
                "changed": self.imports.changed.iter().map(import_change_json).collect::<Vec<_>>(),
            },
            "delay_imports": {
                "added": self.delay_imports.added.iter().map(import_dll_json).collect::<Vec<_>>(),
                "removed": self.delay_imports.removed.iter().map(import_dll_json).collect::<Vec<_>>(),
                "changed": self.delay_imports.changed.iter().map(import_change_json).collect::<Vec<_>>(),
            },
            "identical": self.identical,
        })
    }
}
