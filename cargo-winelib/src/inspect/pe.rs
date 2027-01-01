//! Bounded static parsing of PE32 and PE32+ images.
use crate::Result;
use serde_json::{json, Value};
use std::{collections::BTreeSet, fmt, path::Path};

const MAX_SECTIONS: usize = 1024;
const MAX_EXPORT_FUNCTIONS: u32 = 65_536;
const MAX_EXPORT_NAMES: u32 = 65_536;
const MAX_NAME: usize = 4096;
const MAX_FORWARDER: usize = 4096;
const MAX_IMPORT_DESCRIPTORS: usize = 4096;
const MAX_IMPORTS_PER_DLL: usize = 65_536;
const MAX_TOTAL_IMPORTS: usize = 262_144;
const MAX_RESOURCE_ENTRIES: usize = 65_536;
const MAX_VERSION_RESOURCE: usize = 1024 * 1024;
const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;
const VS_FIXEDFILEINFO_SIGNATURE: u32 = 0xFEEF_04BD;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PeInfo {
    pub size: u64,
    pub machine: &'static str,
    pub machine_id: u16,
    pub format: &'static str,
    pub bits: u8,
    pub is_dll: bool,
    pub characteristics: u16,
    pub image_base: u64,
    pub timestamp: u32,
    pub dll_name: Option<String>,
    pub large_address_aware: bool,
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub exports: Vec<Export>,
    pub imports: Vec<ImportDll>,
    pub delay_imports: Vec<ImportDll>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Export {
    pub ordinal: u32,
    pub names: Vec<String>,
    pub rva: u32,
    pub forwarder: Option<Forwarder>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Forwarder {
    pub module: String,
    pub target: ForwardTarget,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ForwardTarget {
    Symbol(String),
    Ordinal(u32),
}

impl fmt::Display for Forwarder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.target {
            ForwardTarget::Symbol(symbol) => write!(f, "{}.{}", self.module, symbol),
            ForwardTarget::Ordinal(ordinal) => write!(f, "{}.#{}", self.module, ordinal),
        }
    }
}

impl Forwarder {
    pub(super) fn to_json(&self) -> Value {
        match &self.target {
            ForwardTarget::Symbol(symbol) => json!({
                "module": &self.module,
                "symbol": symbol,
                "ordinal": Value::Null,
            }),
            ForwardTarget::Ordinal(ordinal) => json!({
                "module": &self.module,
                "symbol": Value::Null,
                "ordinal": ordinal,
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ImportDll {
    pub dll: String,
    pub symbols: Vec<ImportedSymbol>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ImportedSymbol {
    Named { name: String, hint: u16 },
    Ordinal(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StdcallDecoration {
    pub name: String,
    pub undecorated: String,
    pub bytes: u32,
}

impl StdcallDecoration {
    pub(super) fn to_json(&self) -> Value {
        json!({
            "name": &self.name,
            "undecorated": &self.undecorated,
            "bytes": self.bytes,
        })
    }
}

/// Recognize x86 stdcall decoration (`_Name@12` or `Name@12`).
pub(super) fn stdcall_decoration(name: &str) -> Option<StdcallDecoration> {
    let rest = name.strip_prefix('_').unwrap_or(name);
    let (base, bytes) = rest.rsplit_once('@')?;
    if base.is_empty() || bytes.is_empty() || !bytes.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let first = base.bytes().next()?;
    if !(first.is_ascii_alphabetic() || first == b'_')
        || !base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'?'))
    {
        return None;
    }
    let bytes: u32 = bytes.parse().ok()?;
    Some(StdcallDecoration {
        name: name.to_owned(),
        undecorated: base.to_owned(),
        bytes,
    })
}

impl Export {
    fn to_json(&self) -> Value {
        let stdcall = self
            .names
            .iter()
            .filter_map(|name| stdcall_decoration(name).map(|d| d.to_json()))
            .collect::<Vec<_>>();
        json!({
            "ordinal": self.ordinal,
            "names": &self.names,
            "rva": self.rva,
            "forwarder": self.forwarder.as_ref().map(Forwarder::to_json),
            "stdcall": stdcall,
        })
    }
}

impl ImportedSymbol {
    fn to_json(&self) -> Value {
        match self {
            Self::Named { name, hint } => json!({
                "name": name,
                "hint": hint,
                "stdcall": stdcall_decoration(name).map(|d| d.to_json()),
            }),
            Self::Ordinal(ordinal) => json!({ "ordinal": ordinal }),
        }
    }
}

impl ImportDll {
    fn to_json(&self) -> Value {
        json!({
            "dll": &self.dll,
            "symbols": self.symbols.iter().map(ImportedSymbol::to_json).collect::<Vec<_>>(),
        })
    }
}

impl PeInfo {
    pub(super) fn to_json(&self, path: &Path) -> Value {
        json!({
            "path": path.display().to_string(),
            "size": self.size,
            "machine": self.machine,
            "machine_id": self.machine_id,
            "format": self.format,
            "bits": self.bits,
            "is_dll": self.is_dll,
            "characteristics": self.characteristics,
            "image_base": self.image_base,
            "timestamp": self.timestamp,
            "dll_name": &self.dll_name,
            "large_address_aware": self.large_address_aware,
            "file_version": &self.file_version,
            "product_version": &self.product_version,
            "exports": self.exports.iter().map(Export::to_json).collect::<Vec<_>>(),
            "imports": self.imports.iter().map(ImportDll::to_json).collect::<Vec<_>>(),
            "delay_imports": self.delay_imports.iter().map(ImportDll::to_json).collect::<Vec<_>>(),
        })
    }
}

fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x014c => "i386",
        0x8664 => "x86_64",
        0xaa64 => "aarch64",
        0xa641 => "arm64ec",
        0xa64e => "arm64x",
        0x01c0 => "arm",
        0x01c2 => "thumb",
        0x01c4 => "armnt",
        0x0200 => "ia64",
        _ => "unknown",
    }
}

fn expected_format(machine: u16) -> Option<&'static str> {
    match machine {
        0x014c | 0x01c0 | 0x01c2 | 0x01c4 => Some("pe32"),
        0x0200 | 0x8664 | 0xaa64 | 0xa641 | 0xa64e => Some("pe32+"),
        _ => None,
    }
}

fn u16_at(data: &[u8], at: usize) -> Result<u16> {
    let bytes = data
        .get(at..at.checked_add(2).ok_or("PE offset overflow")?)
        .ok_or("truncated PE data")?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Result<u32> {
    let bytes = data
        .get(at..at.checked_add(4).ok_or("PE offset overflow")?)
        .ok_or("truncated PE data")?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_at(data: &[u8], at: usize) -> Result<u64> {
    let bytes = data
        .get(at..at.checked_add(8).ok_or("PE offset overflow")?)
        .ok_or("truncated PE data")?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

struct Section {
    va: u64,
    span: u64,
    raw_off: u64,
    raw_size: u64,
}

struct Parser<'a> {
    data: &'a [u8],
    sections: Vec<Section>,
    size_of_headers: u64,
    bits: u8,
}

impl Parser<'_> {
    fn rva_extent(&self, rva: u32) -> Result<(usize, usize)> {
        let start = u64::from(rva);
        let header_end = self.size_of_headers.min(self.data.len() as u64);
        if start < header_end {
            return Ok((start as usize, (header_end - start) as usize));
        }
        for section in &self.sections {
            if start >= section.va && start < section.va + section.span {
                let delta = start - section.va;
                if delta >= section.raw_size {
                    return Err(format!("RVA {rva:#x} is not backed by file data").into());
                }
                let offset = section.raw_off + delta;
                let available = section.raw_size - delta;
                let available = available.min((self.data.len() as u64).saturating_sub(offset));
                if available == 0 {
                    return Err(format!("RVA {rva:#x} is not backed by file data").into());
                }
                return Ok((offset as usize, available as usize));
            }
        }
        Err(format!("RVA {rva:#x} is not mapped by any section").into())
    }

    fn read_rva(&self, rva: u32, len: usize) -> Result<&[u8]> {
        let (offset, available) = self.rva_extent(rva)?;
        if len > available {
            return Err(format!(
                "RVA {rva:#x}: requested {len} bytes but only {available} are backed by file data"
            )
            .into());
        }
        Ok(&self.data[offset..offset + len])
    }

    fn read_cstr(&self, rva: u32, max: usize, what: &str) -> Result<String> {
        let (offset, available) = self.rva_extent(rva)?;
        let window_len = available.min(max.saturating_add(1));
        let window = &self.data[offset..offset + window_len];
        let end = window.iter().position(|&b| b == 0).ok_or_else(|| {
            format!("{what}: unterminated or overlong string at RVA {rva:#x} (limit {max} bytes)")
        })?;
        Ok(String::from_utf8_lossy(&window[..end]).into_owned())
    }

    fn parse_exports(&self, dir_rva: u32, dir_size: u32) -> Result<(Option<String>, Vec<Export>)> {
        let dir = self.read_rva(dir_rva, 40)?;
        let name_rva = u32_at(dir, 12)?;
        let base = u32_at(dir, 16)?;
        let functions = u32_at(dir, 20)?;
        let names = u32_at(dir, 24)?;
        let functions_rva = u32_at(dir, 28)?;
        let names_rva = u32_at(dir, 32)?;
        let ordinals_rva = u32_at(dir, 36)?;

        let dll_name = if name_rva == 0 {
            None
        } else {
            let name = self.read_cstr(name_rva, MAX_NAME, "export DLL name")?;
            if name.is_empty() {
                return Err("export DLL name is empty".into());
            }
            Some(name)
        };
        if functions > MAX_EXPORT_FUNCTIONS {
            return Err(format!(
                "export table has too many function slots ({functions}; limit {MAX_EXPORT_FUNCTIONS})"
            )
            .into());
        }
        if names > MAX_EXPORT_NAMES {
            return Err(format!(
                "export table has too many names ({names}; limit {MAX_EXPORT_NAMES})"
            )
            .into());
        }

        struct Slot {
            rva: u32,
            forwarder: Option<Forwarder>,
            names: Vec<String>,
        }

        let mut slots: Vec<Option<Slot>> = Vec::with_capacity(functions as usize);
        if functions > 0 {
            if functions_rva == 0 {
                return Err("export table has no function address table".into());
            }
            let table = self.read_rva(functions_rva, functions as usize * 4)?;
            for i in 0..functions as usize {
                let rva = u32_at(table, i * 4)?;
                if rva == 0 {
                    slots.push(None);
                    continue;
                }
                let forwarder = if in_directory(rva, dir_rva, dir_size) {
                    let raw = self.read_cstr(rva, MAX_FORWARDER, "export forwarder")?;
                    Some(parse_forwarder(&raw)?)
                } else {
                    None
                };
                slots.push(Some(Slot {
                    rva,
                    forwarder,
                    names: Vec::new(),
                }));
            }
        }

        if names > 0 {
            if names_rva == 0 || ordinals_rva == 0 {
                return Err("export table is missing name tables".into());
            }
            let name_ptrs = self.read_rva(names_rva, names as usize * 4)?;
            let ordinals = self.read_rva(ordinals_rva, names as usize * 2)?;
            let mut seen = BTreeSet::new();
            for i in 0..names as usize {
                let name_rva = u32_at(name_ptrs, i * 4)?;
                if name_rva == 0 {
                    return Err("export name RVA is zero".into());
                }
                let name = self.read_cstr(name_rva, MAX_NAME, "export name")?;
                if name.is_empty() {
                    return Err("export name is empty".into());
                }
                if !seen.insert(name.clone()) {
                    return Err(format!("duplicate export name {name:?}").into());
                }
                let index = usize::from(u16_at(ordinals, i * 2)?);
                let slot = slots.get_mut(index).ok_or_else(|| {
                    format!(
                        "export name {name:?} has slot index {index} outside the function table ({functions})"
                    )
                })?;
                match slot {
                    Some(slot) => slot.names.push(name),
                    None => {
                        return Err(format!(
                            "export name {name:?} refers to an empty function slot"
                        )
                        .into())
                    }
                }
            }
        }

        let mut exports = Vec::new();
        for (index, slot) in slots.into_iter().enumerate() {
            let Some(mut slot) = slot else { continue };
            let index = u32::try_from(index).map_err(|_| "export ordinal index overflow")?;
            let ordinal = base.checked_add(index).ok_or("export ordinal overflow")?;
            slot.names.sort();
            exports.push(Export {
                ordinal,
                names: slot.names,
                rva: slot.rva,
                forwarder: slot.forwarder,
            });
        }
        Ok((dll_name, exports))
    }

    fn parse_imports(
        &self,
        dir_rva: u32,
        dir_size: u32,
        total: &mut usize,
    ) -> Result<Vec<ImportDll>> {
        let max_descriptors = if dir_size == 0 {
            MAX_IMPORT_DESCRIPTORS
        } else {
            u64::from(dir_size)
                .div_ceil(20)
                .min(MAX_IMPORT_DESCRIPTORS as u64) as usize
        };
        let mut imports = Vec::new();
        let mut terminated = false;
        for i in 0..max_descriptors {
            let offset = u64::from(dir_rva) + (i as u64) * 20;
            let descriptor_rva =
                u32::try_from(offset).map_err(|_| "import directory exceeds the RVA space")?;
            let descriptor = self.read_rva(descriptor_rva, 20)?;
            if descriptor.iter().all(|&b| b == 0) {
                terminated = true;
                break;
            }
            let original_first_thunk = u32_at(descriptor, 0)?;
            let name_rva = u32_at(descriptor, 12)?;
            let first_thunk = u32_at(descriptor, 16)?;
            if name_rva == 0 {
                return Err(format!("import descriptor {i} has no DLL name").into());
            }
            let dll = self.read_cstr(name_rva, MAX_NAME, "import DLL name")?;
            if dll.is_empty() {
                return Err(format!("import descriptor {i} has an empty DLL name").into());
            }
            let lookup = if original_first_thunk != 0 {
                original_first_thunk
            } else {
                first_thunk
            };
            if lookup == 0 {
                return Err(format!("import descriptor for {dll:?} has no thunk table").into());
            }
            let symbols = self.parse_import_thunks(lookup, &dll, total)?;
            imports.push(ImportDll { dll, symbols });
        }
        if !terminated {
            return Err(format!(
                "unterminated import directory or more than {MAX_IMPORT_DESCRIPTORS} descriptors"
            )
            .into());
        }
        Ok(imports)
    }

    fn parse_delay_imports(
        &self,
        dir_rva: u32,
        dir_size: u32,
        image_base: u64,
        total: &mut usize,
    ) -> Result<Vec<ImportDll>> {
        let max_descriptors = if dir_size == 0 {
            MAX_IMPORT_DESCRIPTORS
        } else {
            u64::from(dir_size)
                .div_ceil(32)
                .min(MAX_IMPORT_DESCRIPTORS as u64) as usize
        };
        let mut imports = Vec::new();
        let mut terminated = false;
        for i in 0..max_descriptors {
            let offset = u64::from(dir_rva) + (i as u64) * 32;
            let descriptor_rva =
                u32::try_from(offset).map_err(|_| "delay-load directory exceeds the RVA space")?;
            let descriptor = self.read_rva(descriptor_rva, 32)?;
            if descriptor.iter().all(|&b| b == 0) {
                terminated = true;
                break;
            }
            let attributes = u32_at(descriptor, 0)?;
            let raw_name = u32_at(descriptor, 4)?;
            let raw_name_table = u32_at(descriptor, 16)?;
            let name_rva = delay_field(raw_name, attributes, image_base, "DLL name")?;
            if name_rva == 0 {
                return Err(format!("delay-load descriptor {i} has no DLL name").into());
            }
            let dll = self.read_cstr(name_rva, MAX_NAME, "delay-load DLL name")?;
            if dll.is_empty() {
                return Err(format!("delay-load descriptor {i} has an empty DLL name").into());
            }
            let lookup = delay_field(raw_name_table, attributes, image_base, "name table")?;
            if lookup == 0 {
                return Err(format!("delay-load descriptor for {dll:?} has no name table").into());
            }
            let symbols = self.parse_import_thunks(lookup, &dll, total)?;
            imports.push(ImportDll { dll, symbols });
        }
        if !terminated {
            return Err(format!(
                "unterminated delay-load directory or more than {MAX_IMPORT_DESCRIPTORS} descriptors"
            )
            .into());
        }
        Ok(imports)
    }

    fn parse_version(&self, dir_rva: u32) -> Option<(String, String)> {
        let root = self.read_rva(dir_rva, 16).ok()?;
        let named = usize::from(u16_at(root, 12).ok()?);
        let ids = usize::from(u16_at(root, 14).ok()?);
        let count = named.checked_add(ids)?;
        if count == 0 || count > MAX_RESOURCE_ENTRIES {
            return None;
        }
        let entries = self
            .read_rva(dir_rva.checked_add(16)?, count.checked_mul(8)?)
            .ok()?;
        let mut type_offset = None;
        for i in 0..count {
            let name_or_id = u32_at(entries, i * 8).ok()?;
            if name_or_id & 0x8000_0000 == 0 && name_or_id == 16 {
                type_offset = Some(u32_at(entries, i * 8 + 4).ok()?);
                break;
            }
        }
        let type_offset = type_offset?;
        if type_offset & 0x8000_0000 == 0 {
            return None;
        }
        let data_entry_rel = self.resource_subdir(dir_rva, type_offset & 0x7fff_ffff, 1)?;
        let data_entry = self
            .read_rva(dir_rva.checked_add(data_entry_rel)?, 16)
            .ok()?;
        let data_rva = u32_at(data_entry, 0).ok()?;
        let data_size = usize::try_from(u32_at(data_entry, 4).ok()?).ok()?;
        if data_size == 0 || data_size > MAX_VERSION_RESOURCE {
            return None;
        }
        let data = self.read_rva(data_rva, data_size).ok()?;
        parse_version_fixed_info(data)
    }

    fn resource_subdir(&self, base_rva: u32, dir_rel: u32, depth: u8) -> Option<u32> {
        let dir_rva = base_rva.checked_add(dir_rel)?;
        let dir = self.read_rva(dir_rva, 16).ok()?;
        let named = usize::from(u16_at(dir, 12).ok()?);
        let ids = usize::from(u16_at(dir, 14).ok()?);
        let count = named.checked_add(ids)?;
        if count == 0 || count > MAX_RESOURCE_ENTRIES {
            return None;
        }
        let entries = self
            .read_rva(dir_rva.checked_add(16)?, count.checked_mul(8)?)
            .ok()?;
        for i in 0..count {
            let offset = u32_at(entries, i * 8 + 4).ok()?;
            if offset & 0x8000_0000 != 0 {
                if depth == 0 {
                    continue;
                }
                if let Some(found) = self.resource_subdir(base_rva, offset & 0x7fff_ffff, depth - 1)
                {
                    return Some(found);
                }
            } else {
                return Some(offset);
            }
        }
        None
    }

    fn parse_import_thunks(
        &self,
        lookup_rva: u32,
        dll: &str,
        total: &mut usize,
    ) -> Result<Vec<ImportedSymbol>> {
        let stride = if self.bits == 32 { 4u64 } else { 8u64 };
        let ordinal_mask = if self.bits == 32 {
            0x8000_0000u64
        } else {
            0x8000_0000_0000_0000u64
        };
        let mut symbols = Vec::new();
        let mut terminated = false;
        for index in 0..=MAX_IMPORTS_PER_DLL {
            let offset = u64::from(lookup_rva) + (index as u64) * stride;
            let entry_rva = u32::try_from(offset)
                .map_err(|_| format!("import thunk RVA overflow for {dll:?}"))?;
            let entry = self.read_rva(entry_rva, stride as usize)?;
            let value = if self.bits == 32 {
                u64::from(u32_at(entry, 0)?)
            } else {
                u64_at(entry, 0)?
            };
            if value == 0 {
                terminated = true;
                break;
            }
            if index == MAX_IMPORTS_PER_DLL {
                return Err(format!(
                    "import thunk table for {dll:?} exceeds {MAX_IMPORTS_PER_DLL} entries"
                )
                .into());
            }
            let symbol = if value & ordinal_mask != 0 {
                ImportedSymbol::Ordinal((value & 0xffff) as u32)
            } else {
                let name_rva = u32::try_from(value)
                    .map_err(|_| format!("import name RVA out of range for {dll:?}"))?;
                let hint = u16_at(self.read_rva(name_rva, 2)?, 0)?;
                let string_rva = name_rva
                    .checked_add(2)
                    .ok_or_else(|| format!("import name RVA overflow for {dll:?}"))?;
                let name = self.read_cstr(string_rva, MAX_NAME, "import symbol name")?;
                if name.is_empty() {
                    return Err(format!("empty import symbol name for {dll:?}").into());
                }
                ImportedSymbol::Named { name, hint }
            };
            *total += 1;
            if *total > MAX_TOTAL_IMPORTS {
                return Err(
                    format!("PE image has more than {MAX_TOTAL_IMPORTS} imported symbols").into(),
                );
            }
            symbols.push(symbol);
        }
        if !terminated {
            return Err(format!(
                "unterminated import thunk table for {dll:?} (limit {MAX_IMPORTS_PER_DLL} entries)"
            )
            .into());
        }
        Ok(symbols)
    }
}

fn delay_field(value: u32, attributes: u32, image_base: u64, what: &str) -> Result<u32> {
    if attributes & 1 != 0 || value == 0 {
        return Ok(value);
    }
    let va = u64::from(value);
    if va < image_base {
        return Err(format!("delay-load {what} VA {value:#x} is below the image base").into());
    }
    u32::try_from(va - image_base)
        .map_err(|_| format!("delay-load {what} VA {value:#x} is out of range").into())
}

fn parse_version_fixed_info(data: &[u8]) -> Option<(String, String)> {
    let key = "VS_VERSION_INFO";
    let mut pos = 6usize;
    for expected in key.encode_utf16() {
        let lo = *data.get(pos)? as u16;
        let hi = *data.get(pos + 1)? as u16;
        if lo | (hi << 8) != expected {
            return None;
        }
        pos += 2;
    }
    if data.get(pos..pos + 2) != Some(&[0u8, 0][..]) {
        return None;
    }
    let fixed_offset = (pos + 2 + 3) & !3;
    let fixed = data.get(fixed_offset..fixed_offset + 52)?;
    if u32_at(fixed, 0).ok()? != VS_FIXEDFILEINFO_SIGNATURE {
        return None;
    }
    let file_ms = u32_at(fixed, 8).ok()?;
    let file_ls = u32_at(fixed, 12).ok()?;
    let product_ms = u32_at(fixed, 16).ok()?;
    let product_ls = u32_at(fixed, 20).ok()?;
    let version =
        |ms: u32, ls: u32| format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff);
    Some((version(file_ms, file_ls), version(product_ms, product_ls)))
}

fn in_directory(rva: u32, dir_rva: u32, dir_size: u32) -> bool {
    if dir_size == 0 {
        return false;
    }
    let start = u64::from(dir_rva);
    let end = start + u64::from(dir_size);
    let rva = u64::from(rva);
    rva >= start && rva < end
}

fn parse_forwarder(raw: &str) -> Result<Forwarder> {
    // Split at the last dot: Wine forwards to module names that themselves
    // contain dots, such as `krnl386.exe16.VxDCall0`.
    let (module, target) = raw
        .rsplit_once('.')
        .ok_or_else(|| format!("malformed export forwarder {raw:?}"))?;
    if module.is_empty() || target.is_empty() {
        return Err(format!("malformed export forwarder {raw:?}").into());
    }
    let target = match target.strip_prefix('#') {
        Some(digits) => {
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("malformed forwarder ordinal in {raw:?}").into());
            }
            let ordinal: u32 = digits
                .parse()
                .map_err(|_| format!("forwarder ordinal out of range in {raw:?}"))?;
            if ordinal == 0 || ordinal > 0xffff {
                return Err(format!("forwarder ordinal out of range in {raw:?}").into());
            }
            ForwardTarget::Ordinal(ordinal)
        }
        None => ForwardTarget::Symbol(target.to_owned()),
    };
    Ok(Forwarder {
        module: module.to_owned(),
        target,
    })
}

pub(super) fn parse(data: &[u8]) -> Result<PeInfo> {
    if data.get(..2) != Some(b"MZ".as_slice()) {
        return Err("not a PE image: missing MZ signature".into());
    }
    let pe_offset = u32_at(data, 0x3c)? as usize;
    if pe_offset >= data.len() {
        return Err(format!("PE header offset {pe_offset:#x} is outside the file").into());
    }
    let signature = data
        .get(
            pe_offset
                ..pe_offset
                    .checked_add(4)
                    .ok_or("PE header offset overflow")?,
        )
        .ok_or("truncated PE signature")?;
    if signature != b"PE\0\0" {
        return Err("not a PE image: missing PE signature".into());
    }

    let coff = pe_offset
        .checked_add(4)
        .ok_or("PE header offset overflow")?;
    let machine = u16_at(data, coff)?;
    let section_count = usize::from(u16_at(data, coff + 2)?);
    let timestamp = u32_at(data, coff + 4)?;
    let optional_size = usize::from(u16_at(data, coff + 16)?);
    let characteristics = u16_at(data, coff + 18)?;

    let optional_offset = coff.checked_add(20).ok_or("optional header overflow")?;
    let optional_end = optional_offset
        .checked_add(optional_size)
        .ok_or("optional header overflow")?;
    let optional = data
        .get(optional_offset..optional_end)
        .ok_or("truncated optional header")?;
    let magic = u16_at(optional, 0)?;
    let (format, bits, directories_offset, image_base) = match magic {
        0x10b => {
            if optional.len() < 96 {
                return Err(format!(
                    "truncated PE32 optional header ({} bytes; need at least 96)",
                    optional.len()
                )
                .into());
            }
            ("pe32", 32u8, 96usize, u64::from(u32_at(optional, 28)?))
        }
        0x20b => {
            if optional.len() < 112 {
                return Err(format!(
                    "truncated PE32+ optional header ({} bytes; need at least 112)",
                    optional.len()
                )
                .into());
            }
            ("pe32+", 64u8, 112usize, u64_at(optional, 24)?)
        }
        other => {
            return Err(format!("unsupported PE optional header magic {other:#x}").into());
        }
    };
    let machine_name = machine_name(machine);
    if let Some(expected) = expected_format(machine) {
        if expected != format {
            return Err(format!(
                "PE machine {machine_name} ({machine:#06x}) is incompatible with a {format} optional header"
            )
            .into());
        }
    }
    let size_of_headers = u64::from(u32_at(optional, 60)?);
    let directory_count = u32_at(optional, directories_offset - 4)? as usize;
    let available_directories = (optional.len() - directories_offset) / 8;
    let directory_count = directory_count.min(available_directories).min(16);
    let directory = |index: usize| -> Result<Option<(u32, u32)>> {
        let offset = directories_offset + index * 8;
        let rva = u32_at(optional, offset)?;
        let size = u32_at(optional, offset + 4)?;
        Ok((rva != 0).then_some((rva, size)))
    };
    let export_directory = if directory_count > 0 {
        directory(0)?
    } else {
        None
    };
    let import_directory = if directory_count > 1 {
        directory(1)?
    } else {
        None
    };
    let resource_directory = if directory_count > 2 {
        directory(2)?
    } else {
        None
    };
    let delay_import_directory = if directory_count > 13 {
        directory(13)?
    } else {
        None
    };

    if section_count > MAX_SECTIONS {
        return Err(format!("too many sections ({section_count}; limit {MAX_SECTIONS})").into());
    }
    let section_table_size = section_count * 40;
    let section_table = data
        .get(
            optional_end
                ..optional_end
                    .checked_add(section_table_size)
                    .ok_or("section table overflow")?,
        )
        .ok_or("truncated section table")?;
    let mut sections = Vec::with_capacity(section_count);
    let (sections_raw, _) = section_table.as_chunks::<40>();
    for (index, raw) in sections_raw.iter().enumerate() {
        let virtual_size = u64::from(u32_at(raw, 8)?);
        let virtual_address = u64::from(u32_at(raw, 12)?);
        let raw_size = u64::from(u32_at(raw, 16)?);
        let raw_offset = u64::from(u32_at(raw, 20)?);
        if raw_size > 0 {
            let end = raw_offset
                .checked_add(raw_size)
                .ok_or_else(|| format!("section {index} raw data range overflow"))?;
            if end > data.len() as u64 {
                return Err(format!("section {index} raw data exceeds file bounds").into());
            }
        }
        let span = virtual_size.max(raw_size);
        virtual_address
            .checked_add(span)
            .ok_or_else(|| format!("section {index} virtual range overflow"))?;
        sections.push(Section {
            va: virtual_address,
            span,
            raw_off: raw_offset,
            raw_size,
        });
    }

    let parser = Parser {
        data,
        sections,
        size_of_headers,
        bits,
    };
    let (dll_name, exports) = match export_directory {
        Some((rva, size)) => parser.parse_exports(rva, size)?,
        None => (None, Vec::new()),
    };
    let mut total_imports = 0usize;
    let imports = match import_directory {
        Some((rva, size)) => parser.parse_imports(rva, size, &mut total_imports)?,
        None => Vec::new(),
    };
    let delay_imports = match delay_import_directory {
        Some((rva, size)) => {
            parser.parse_delay_imports(rva, size, image_base, &mut total_imports)?
        }
        None => Vec::new(),
    };
    let versions = match resource_directory {
        Some((rva, _)) => parser.parse_version(rva),
        None => None,
    };
    let (file_version, product_version) = match versions {
        Some((file, product)) => (Some(file), Some(product)),
        None => (None, None),
    };
    Ok(PeInfo {
        size: data.len() as u64,
        machine: machine_name,
        machine_id: machine,
        format,
        bits,
        is_dll: characteristics & 0x2000 != 0,
        characteristics,
        image_base,
        timestamp,
        dll_name,
        large_address_aware: characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE != 0,
        file_version,
        product_version,
        exports,
        imports,
        delay_imports,
    })
}
