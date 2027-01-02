use super::{
    abi,
    diff::{self, ImportSymbol},
    pe::{self, ForwardTarget, ImportedSymbol},
    read_bounded, render_abi_check, render_diff, render_report, render_report_sections,
    report_json, run, write_stdout, Sections,
};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

const RVA_BASE: u32 = 0x1000;

const MACHINE_I386: u16 = 0x014c;
const MACHINE_AMD64: u16 = 0x8664;
const MACHINE_ARM64: u16 = 0xaa64;
const MACHINE_ARM64EC: u16 = 0xa641;
const MACHINE_ARM64X: u16 = 0xa64e;
const MACHINE_ARMNT: u16 = 0x01c4;
const MACHINE_IA64: u16 = 0x0200;

#[derive(Clone)]
enum ImportSpec {
    Named(String, u16),
    Ordinal(u32),
}

impl ImportSpec {
    fn named(name: &str, hint: u16) -> Self {
        Self::Named(name.into(), hint)
    }
    fn ordinal(ordinal: u32) -> Self {
        Self::Ordinal(ordinal)
    }
}

#[derive(Clone)]
struct SlotSpec {
    index: u32,
    names: Vec<String>,
    forwarder: Option<String>,
    address: u32,
}

#[derive(Clone)]
struct ImageBuilder {
    machine: u16,
    pe32plus: bool,
    characteristics: u16,
    timestamp: u32,
    image_base: u64,
    dll_name: Option<String>,
    export_base: u32,
    has_export_directory: bool,
    slots: Vec<SlotSpec>,
    imports: Vec<(String, Vec<ImportSpec>)>,
    delay_imports: Vec<(String, Vec<ImportSpec>)>,
    version: Option<([u16; 4], [u16; 4])>,
}

impl ImageBuilder {
    fn new(machine: u16, pe32plus: bool) -> Self {
        Self {
            machine,
            pe32plus,
            characteristics: 0x2102,
            timestamp: 0x1234_5678,
            image_base: if pe32plus { 0x1_4000_0000 } else { 0x1000_0000 },
            dll_name: None,
            export_base: 1,
            has_export_directory: false,
            slots: Vec::new(),
            imports: Vec::new(),
            delay_imports: Vec::new(),
            version: None,
        }
    }

    fn pe32() -> Self {
        Self::new(MACHINE_I386, false)
    }

    fn pe64() -> Self {
        Self::new(MACHINE_AMD64, true)
    }

    fn dll_name(&mut self, name: &str) -> &mut Self {
        self.dll_name = Some(name.into());
        self
    }

    fn export_base(&mut self, base: u32) -> &mut Self {
        self.export_base = base;
        self
    }

    fn export_address(&mut self, index: u32, names: &[&str]) -> &mut Self {
        self.export_address_at(index, names, 0x5000)
    }

    fn export_address_at(&mut self, index: u32, names: &[&str], address: u32) -> &mut Self {
        self.has_export_directory = true;
        self.slots.push(SlotSpec {
            index,
            names: names.iter().map(|s| (*s).to_owned()).collect(),
            forwarder: None,
            address,
        });
        self
    }

    fn export_forwarder(&mut self, index: u32, names: &[&str], target: &str) -> &mut Self {
        self.has_export_directory = true;
        self.slots.push(SlotSpec {
            index,
            names: names.iter().map(|s| (*s).to_owned()).collect(),
            forwarder: Some(target.into()),
            address: 0,
        });
        self
    }

    fn import(&mut self, dll: &str, symbols: &[ImportSpec]) -> &mut Self {
        self.imports.push((dll.into(), symbols.to_vec()));
        self
    }

    fn delay_import(&mut self, dll: &str, symbols: &[ImportSpec]) -> &mut Self {
        self.delay_imports.push((dll.into(), symbols.to_vec()));
        self
    }

    fn version(&mut self, file: [u16; 4], product: [u16; 4]) -> &mut Self {
        self.version = Some((file, product));
        self
    }

    fn large_address_aware(&mut self, enabled: bool) -> &mut Self {
        if enabled {
            self.characteristics |= 0x0020;
        } else {
            self.characteristics &= !0x0020;
        }
        self
    }

    fn optional_size(&self) -> usize {
        if self.pe32plus {
            240
        } else {
            224
        }
    }

    fn optional_offset(&self) -> usize {
        0x98
    }

    fn directories_offset(&self) -> usize {
        self.optional_offset() + if self.pe32plus { 112 } else { 96 }
    }

    fn section_table_offset(&self) -> usize {
        self.optional_offset() + self.optional_size()
    }

    fn raw_offset(&self) -> usize {
        let header_end = self.section_table_offset() + 40;
        (header_end + 0x1ff) & !0x1ff
    }

    fn rva_offset(&self, rva: u32) -> usize {
        self.raw_offset() + (rva - RVA_BASE) as usize
    }

    fn build(&self) -> Vec<u8> {
        let mut data = Vec::new();
        let export = if self.has_export_directory || !self.slots.is_empty() {
            Some(self.build_exports(&mut data))
        } else {
            None
        };
        let import = if self.imports.is_empty() {
            None
        } else {
            Some(self.build_imports(&mut data))
        };
        let delay_import = if self.delay_imports.is_empty() {
            None
        } else {
            Some(self.build_delay_imports(&mut data))
        };
        let resource = self
            .version
            .map(|(file, product)| self.build_version_resource(&mut data, file, product));

        let raw_off = self.raw_offset();
        let mut file = vec![0u8; raw_off];
        file[..2].copy_from_slice(b"MZ");
        put_u32(&mut file, 0x3c, 0x80);
        file[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        put_u16(&mut file, coff, self.machine);
        put_u16(&mut file, coff + 2, 1);
        put_u32(&mut file, coff + 4, self.timestamp);
        put_u16(&mut file, coff + 16, self.optional_size() as u16);
        put_u16(&mut file, coff + 18, self.characteristics);

        let opt = self.optional_offset();
        put_u16(&mut file, opt, if self.pe32plus { 0x20b } else { 0x10b });
        if self.pe32plus {
            put_u64(&mut file, opt + 24, self.image_base);
        } else {
            put_u32(&mut file, opt + 28, self.image_base as u32);
        }
        put_u32(&mut file, opt + 60, raw_off as u32);
        let directories = self.directories_offset();
        put_u32(&mut file, directories - 4, 16);
        if let Some((rva, size)) = export {
            put_u32(&mut file, directories, rva);
            put_u32(&mut file, directories + 4, size);
        }
        if let Some((rva, size)) = import {
            put_u32(&mut file, directories + 8, rva);
            put_u32(&mut file, directories + 12, size);
        }
        if let Some((rva, size)) = resource {
            put_u32(&mut file, directories + 16, rva);
            put_u32(&mut file, directories + 20, size);
        }
        if let Some((rva, size)) = delay_import {
            put_u32(&mut file, directories + 104, rva);
            put_u32(&mut file, directories + 108, size);
        }

        let table = self.section_table_offset();
        file[table..table + 8].copy_from_slice(b".rdata\0\0");
        put_u32(&mut file, table + 8, data.len() as u32);
        put_u32(&mut file, table + 12, RVA_BASE);
        put_u32(&mut file, table + 16, data.len() as u32);
        put_u32(&mut file, table + 20, raw_off as u32);
        file.extend_from_slice(&data);
        file
    }

    fn build_exports(&self, data: &mut Vec<u8>) -> (u32, u32) {
        let start = data.len();
        let max_index = self.slots.iter().map(|s| s.index).max();
        let function_count = max_index.map_or(0, |m| m + 1);
        let mut names = self
            .slots
            .iter()
            .flat_map(|s| {
                s.names
                    .iter()
                    .map(move |name| (name.clone(), s.index as u16))
            })
            .collect::<Vec<_>>();
        names.sort_by(|a, b| a.0.cmp(&b.0));

        let dir_rva = add_rva(data, &[0u8; 40]);
        let functions_rva = if function_count == 0 {
            0
        } else {
            add_rva(data, &vec![0u8; function_count as usize * 4])
        };
        let names_rva = if names.is_empty() {
            0
        } else {
            add_rva(data, &vec![0u8; names.len() * 4])
        };
        let ordinals_rva = if names.is_empty() {
            0
        } else {
            add_rva(data, &vec![0u8; names.len() * 2])
        };
        let dll_name_rva = self
            .dll_name
            .as_deref()
            .map(|name| add_str(data, name))
            .unwrap_or(0);

        let mut function_values = vec![0u32; function_count as usize];
        for slot in &self.slots {
            let value = match &slot.forwarder {
                Some(target) => add_str(data, target),
                None => slot.address,
            };
            function_values[slot.index as usize] = value;
        }
        for (i, value) in function_values.iter().enumerate() {
            put_u32(data, rva_to_data(functions_rva) + i * 4, *value);
        }
        for (j, (name, index)) in names.iter().enumerate() {
            let name_rva = add_str(data, name);
            put_u32(data, rva_to_data(names_rva) + j * 4, name_rva);
            put_u16(data, rva_to_data(ordinals_rva) + j * 2, *index);
        }

        let dir_size = (data.len() - start) as u32;
        let dir = rva_to_data(dir_rva);
        put_u32(data, dir + 12, dll_name_rva);
        put_u32(data, dir + 16, self.export_base);
        put_u32(data, dir + 20, function_count);
        put_u32(data, dir + 24, names.len() as u32);
        put_u32(data, dir + 28, functions_rva);
        put_u32(data, dir + 32, names_rva);
        put_u32(data, dir + 36, ordinals_rva);
        (dir_rva, dir_size)
    }

    fn build_imports(&self, data: &mut Vec<u8>) -> (u32, u32) {
        let stride = if self.pe32plus { 8usize } else { 4usize };
        let descriptor_bytes = (self.imports.len() + 1) * 20;
        let dir_rva = add_rva(data, &vec![0u8; descriptor_bytes]);
        for (i, (dll, symbols)) in self.imports.iter().enumerate() {
            let dll_rva = add_str(data, dll);
            let thunk_rva = add_rva(data, &vec![0u8; (symbols.len() + 1) * stride]);
            for (j, symbol) in symbols.iter().enumerate() {
                let value = match symbol {
                    ImportSpec::Named(name, hint) => {
                        let by_name = add_rva(data, &hint.to_le_bytes());
                        add_str(data, name);
                        u64::from(by_name)
                    }
                    ImportSpec::Ordinal(ordinal) => {
                        let flag = if self.pe32plus {
                            0x8000_0000_0000_0000u64
                        } else {
                            0x8000_0000u64
                        };
                        flag | u64::from(*ordinal)
                    }
                };
                let at = rva_to_data(thunk_rva) + j * stride;
                if self.pe32plus {
                    put_u64(data, at, value);
                } else {
                    put_u32(data, at, value as u32);
                }
            }
            let desc = rva_to_data(dir_rva) + i * 20;
            put_u32(data, desc, thunk_rva);
            put_u32(data, desc + 12, dll_rva);
            put_u32(data, desc + 16, thunk_rva);
        }
        (dir_rva, descriptor_bytes as u32)
    }

    fn build_delay_imports(&self, data: &mut Vec<u8>) -> (u32, u32) {
        let stride = if self.pe32plus { 8usize } else { 4usize };
        let descriptor_bytes = (self.delay_imports.len() + 1) * 32;
        let dir_rva = add_rva(data, &vec![0u8; descriptor_bytes]);
        for (i, (dll, symbols)) in self.delay_imports.iter().enumerate() {
            let dll_rva = add_str(data, dll);
            let thunk_rva = add_rva(data, &vec![0u8; (symbols.len() + 1) * stride]);
            for (j, symbol) in symbols.iter().enumerate() {
                let value = match symbol {
                    ImportSpec::Named(name, hint) => {
                        let by_name = add_rva(data, &hint.to_le_bytes());
                        add_str(data, name);
                        u64::from(by_name)
                    }
                    ImportSpec::Ordinal(ordinal) => {
                        let flag = if self.pe32plus {
                            0x8000_0000_0000_0000u64
                        } else {
                            0x8000_0000u64
                        };
                        flag | u64::from(*ordinal)
                    }
                };
                let at = rva_to_data(thunk_rva) + j * stride;
                if self.pe32plus {
                    put_u64(data, at, value);
                } else {
                    put_u32(data, at, value as u32);
                }
            }
            let desc = rva_to_data(dir_rva) + i * 32;
            put_u32(data, desc, 1); // dlattrRva
            put_u32(data, desc + 4, dll_rva);
            put_u32(data, desc + 12, thunk_rva);
            put_u32(data, desc + 16, thunk_rva);
        }
        (dir_rva, descriptor_bytes as u32)
    }

    fn build_version_resource(
        &self,
        data: &mut Vec<u8>,
        file: [u16; 4],
        product: [u16; 4],
    ) -> (u32, u32) {
        let base_rva = RVA_BASE + data.len() as u32;
        let mut res = vec![0u8; 88];
        // root directory: one ID entry (RT_VERSION = 16) -> type directory
        put_u16(&mut res, 14, 1);
        put_u32(&mut res, 16, 16);
        put_u32(&mut res, 20, 0x8000_0000 | 24);
        // type directory: one ID entry (name 1) -> name directory
        put_u16(&mut res, 24 + 14, 1);
        put_u32(&mut res, 24 + 16, 1);
        put_u32(&mut res, 24 + 20, 0x8000_0000 | 48);
        // name directory: one ID entry (lang 0x409) -> data entry
        put_u16(&mut res, 48 + 14, 1);
        put_u32(&mut res, 48 + 16, 0x409);
        put_u32(&mut res, 48 + 20, 72);

        let mut blob = Vec::new();
        blob.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
        blob.extend_from_slice(&52u16.to_le_bytes());
        blob.extend_from_slice(&0u16.to_le_bytes());
        for unit in "VS_VERSION_INFO".encode_utf16() {
            blob.extend_from_slice(&unit.to_le_bytes());
        }
        blob.extend_from_slice(&0u16.to_le_bytes());
        while blob.len() % 4 != 0 {
            blob.push(0);
        }
        let fixed = |value: u32| value.to_le_bytes();
        blob.extend_from_slice(&fixed(0xFEEF_04BD));
        blob.extend_from_slice(&fixed(0x0001_0000));
        blob.extend_from_slice(&fixed((u32::from(file[0]) << 16) | u32::from(file[1])));
        blob.extend_from_slice(&fixed((u32::from(file[2]) << 16) | u32::from(file[3])));
        blob.extend_from_slice(&fixed(
            (u32::from(product[0]) << 16) | u32::from(product[1]),
        ));
        blob.extend_from_slice(&fixed(
            (u32::from(product[2]) << 16) | u32::from(product[3]),
        ));
        blob.extend_from_slice(&[0u8; 32]);
        let length = blob.len() as u16;
        blob[..2].copy_from_slice(&length.to_le_bytes());

        let blob_rva = base_rva + res.len() as u32;
        // data entry: OffsetToData (RVA), Size, CodePage, Reserved
        put_u32(&mut res, 72, blob_rva);
        put_u32(&mut res, 76, blob.len() as u32);
        res.extend_from_slice(&blob);
        let size = res.len() as u32;
        debug_assert_eq!(add_rva(data, &res), base_rva);
        (base_rva, size)
    }
}

fn rva_to_data(rva: u32) -> usize {
    (rva - RVA_BASE) as usize
}

fn add_rva(data: &mut Vec<u8>, bytes: &[u8]) -> u32 {
    let rva = RVA_BASE + data.len() as u32;
    data.extend_from_slice(bytes);
    rva
}

fn add_str(data: &mut Vec<u8>, value: &str) -> u32 {
    let rva = add_rva(data, value.as_bytes());
    data.push(0);
    rva
}

fn put_u16(data: &mut [u8], at: usize, value: u16) {
    data[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(data: &mut [u8], at: usize, value: u64) {
    data[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn parse_error(data: &[u8]) -> String {
    pe::parse(data)
        .expect_err("expected PE parsing to fail")
        .to_string()
}

static TEMP_ID: AtomicUsize = AtomicUsize::new(0);

struct TempFile(PathBuf);

impl TempFile {
    fn new(stem: &str, bytes: &[u8]) -> Self {
        let id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "winelib-inspect-{}-{}-{stem}",
            std::process::id(),
            id
        ));
        fs::write(&path, bytes).expect("write temp file");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn parses_pe64_exports_forwarders_and_imports() {
    let mut builder = ImageBuilder::pe64();
    builder
        .dll_name("sample.dll")
        .export_address(0, &["scale_v1"])
        .export_forwarder(1, &["sleep", "SleepAlias"], "KERNEL32.Sleep")
        .export_forwarder(2, &[], "NTDLL.#42")
        .export_address_at(3, &["zeta", "alpha"], 0x6000)
        .export_address(5, &["late"])
        .import(
            "KERNEL32.dll",
            &[
                ImportSpec::named("GetLastError", 5),
                ImportSpec::ordinal(7),
                ImportSpec::named("CloseHandle", 0x10),
            ],
        )
        .import("USER32.dll", &[ImportSpec::ordinal(1)]);
    let data = builder.build();
    let info = pe::parse(&data).expect("valid PE");

    assert_eq!(info.machine, "x86_64");
    assert_eq!(info.machine_id, MACHINE_AMD64);
    assert_eq!(info.format, "pe32+");
    assert_eq!(info.bits, 64);
    assert!(info.is_dll);
    assert_eq!(info.image_base, 0x1_4000_0000);
    assert_eq!(info.timestamp, 0x1234_5678);
    assert_eq!(info.dll_name.as_deref(), Some("sample.dll"));
    assert_eq!(info.exports.len(), 5);

    let ordinals = info.exports.iter().map(|e| e.ordinal).collect::<Vec<_>>();
    assert_eq!(ordinals, [1, 2, 3, 4, 6]);
    assert_eq!(info.exports[0].names, ["scale_v1"]);
    assert_eq!(info.exports[0].rva, 0x5000);
    assert!(info.exports[0].forwarder.is_none());
    assert_eq!(info.exports[1].names, ["SleepAlias", "sleep"]);
    assert_eq!(
        info.exports[1].forwarder.as_ref().unwrap().module,
        "KERNEL32"
    );
    assert_eq!(
        info.exports[1].forwarder.as_ref().unwrap().target,
        ForwardTarget::Symbol("Sleep".into())
    );
    assert!(info.exports[2].names.is_empty());
    assert_eq!(
        info.exports[2].forwarder.as_ref().unwrap().target,
        ForwardTarget::Ordinal(42)
    );
    assert_eq!(info.exports[3].names, ["alpha", "zeta"]);
    assert_eq!(info.exports[3].rva, 0x6000);
    assert_eq!(info.exports[4].names, ["late"]);

    assert_eq!(info.imports.len(), 2);
    assert_eq!(info.imports[0].dll, "KERNEL32.dll");
    assert_eq!(
        info.imports[0].symbols,
        [
            ImportedSymbol::Named {
                name: "GetLastError".into(),
                hint: 5
            },
            ImportedSymbol::Ordinal(7),
            ImportedSymbol::Named {
                name: "CloseHandle".into(),
                hint: 0x10
            },
        ]
    );
    assert_eq!(info.imports[1].dll, "USER32.dll");
    assert_eq!(info.imports[1].symbols, [ImportedSymbol::Ordinal(1)]);

    let json = info.to_json(Path::new("sample.dll"));
    assert_eq!(json["machine"], "x86_64");
    assert_eq!(json["format"], "pe32+");
    assert_eq!(json["bits"], 64);
    assert_eq!(json["is_dll"], true);
    assert_eq!(json["dll_name"], "sample.dll");
    assert_eq!(json["exports"][1]["names"][0], "SleepAlias");
    assert_eq!(json["exports"][1]["forwarder"]["module"], "KERNEL32");
    assert_eq!(json["exports"][1]["forwarder"]["symbol"], "Sleep");
    assert!(json["exports"][1]["forwarder"]["ordinal"].is_null());
    assert_eq!(json["exports"][2]["forwarder"]["ordinal"], 42);
    assert_eq!(json["exports"][3]["rva"], 0x6000);
    assert_eq!(json["imports"][0]["symbols"][1]["ordinal"], 7);
    assert_eq!(json["imports"][0]["symbols"][0]["hint"], 5);

    let text = render_report(&info, Path::new("sample.dll"));
    assert!(text.contains("x86_64 (PE32+, 64-bit)"));
    assert!(text.contains("forwarder KERNEL32.Sleep"));
    assert!(text.contains("ordinal 7"));
}

#[test]
fn parses_pe32_and_ordinal_imports() {
    let mut builder = ImageBuilder::pe32();
    builder
        .dll_name("legacy.dll")
        .export_base(10)
        .export_address(0, &["first"])
        .export_forwarder(2, &["third"], "OTHER.#65535")
        .import(
            "KERNEL32.dll",
            &[
                ImportSpec::named("ExitProcess", 1),
                ImportSpec::ordinal(0x1234),
            ],
        );
    let data = builder.build();
    let info = pe::parse(&data).expect("valid PE32");
    assert_eq!(info.machine, "i386");
    assert_eq!(info.format, "pe32");
    assert_eq!(info.bits, 32);
    assert_eq!(info.image_base, 0x1000_0000);
    let ordinals = info.exports.iter().map(|e| e.ordinal).collect::<Vec<_>>();
    assert_eq!(ordinals, [10, 12]);
    assert_eq!(
        info.exports[1].forwarder.as_ref().unwrap().target,
        ForwardTarget::Ordinal(65535)
    );
    assert_eq!(
        info.imports[0].symbols,
        [
            ImportedSymbol::Named {
                name: "ExitProcess".into(),
                hint: 1
            },
            ImportedSymbol::Ordinal(0x1234),
        ]
    );
}

#[test]
fn recognizes_architectures() {
    for (machine, pe32plus, name, format, bits) in [
        (MACHINE_I386, false, "i386", "pe32", 32),
        (MACHINE_AMD64, true, "x86_64", "pe32+", 64),
        (MACHINE_ARM64, true, "aarch64", "pe32+", 64),
        (MACHINE_ARM64EC, true, "arm64ec", "pe32+", 64),
        (MACHINE_ARM64X, true, "arm64x", "pe32+", 64),
        (MACHINE_ARMNT, false, "armnt", "pe32", 32),
        (MACHINE_IA64, true, "ia64", "pe32+", 64),
        (0x1234, true, "unknown", "pe32+", 64),
    ] {
        let info = pe::parse(&ImageBuilder::new(machine, pe32plus).build()).expect("valid PE");
        assert_eq!(info.machine, name);
        assert_eq!(info.format, format);
        assert_eq!(info.bits, bits);
        assert_eq!(info.machine_id, machine);
    }
    let mismatch = parse_error(&ImageBuilder::new(MACHINE_I386, true).build());
    assert!(mismatch.contains("incompatible"), "{mismatch}");
    let mismatch = parse_error(&ImageBuilder::new(MACHINE_AMD64, false).build());
    assert!(mismatch.contains("incompatible"), "{mismatch}");
}

#[test]
fn reports_non_dll_and_missing_tables() {
    let mut builder = ImageBuilder::pe64();
    builder.characteristics = 0x0002;
    let info = pe::parse(&builder.build()).expect("valid PE");
    assert!(!info.is_dll);
    assert!(info.exports.is_empty());
    assert!(info.imports.is_empty());
    assert!(info.dll_name.is_none());
}

#[test]
fn rejects_truncated_or_invalid_headers() {
    assert!(parse_error(b"").contains("MZ"));
    assert!(parse_error(b"MZ").contains("truncated"));
    let valid = ImageBuilder::pe64().build();
    let mut bad = valid.clone();
    let len = bad.len() as u32;
    put_u32(&mut bad, 0x3c, len);
    assert!(parse_error(&bad).contains("outside"));
    let mut bad = valid.clone();
    bad[0x80..0x84].copy_from_slice(b"PE\0\x01");
    assert!(parse_error(&bad).contains("PE signature"));
    let mut bad = valid.clone();
    put_u16(&mut bad, 0x98, 0x999);
    assert!(parse_error(&bad).contains("magic"));
    let mut bad = valid.clone();
    put_u16(&mut bad, 0x84 + 2, 1025);
    assert!(parse_error(&bad).contains("too many sections"));
    let mut bad = valid.clone();
    let table = 0x98 + 240;
    put_u32(&mut bad, table + 16, 0xffff_ffff);
    assert!(parse_error(&bad).contains("section 0"));
    assert!(parse_error(&valid[..0x9a]).contains("optional header"));
}

#[test]
fn rejects_truncated_or_malformed_exports() {
    let mut builder = ImageBuilder::pe64();
    builder
        .dll_name("sample.dll")
        .export_address(0, &["a"])
        .export_address(1, &["b"]);
    let valid = builder.build();
    let dir = builder.rva_offset(RVA_BASE);

    let mut bad = valid.clone();
    let dirs = builder.directories_offset();
    put_u32(&mut bad, dirs, 0x9000);
    assert!(parse_error(&bad).contains("not mapped"));

    let mut bad = valid.clone();
    put_u32(
        &mut bad,
        dirs,
        (valid.len() - builder.raw_offset() - 8) as u32 + RVA_BASE,
    );
    assert!(parse_error(&bad).contains("requested 40 bytes"));

    let mut bad = valid.clone();
    put_u32(&mut bad, dir + 20, 0x1_0001);
    assert!(parse_error(&bad).contains("too many function slots"));

    let mut bad = valid.clone();
    put_u32(&mut bad, dir + 24, 0x1_0001);
    assert!(parse_error(&bad).contains("too many names"));

    let ordinals_rva = u32::from_le_bytes(valid[dir + 36..dir + 40].try_into().unwrap());
    let mut bad = valid.clone();
    put_u16(&mut bad, builder.rva_offset(ordinals_rva), 9);
    assert!(parse_error(&bad).contains("outside the function table"));

    let mut builder = ImageBuilder::pe64();
    builder.export_address(2, &["late"]);
    let valid = builder.build();
    let dir = builder.rva_offset(RVA_BASE);
    let ordinals_rva = u32::from_le_bytes(valid[dir + 36..dir + 40].try_into().unwrap());
    let mut bad = valid.clone();
    put_u16(&mut bad, builder.rva_offset(ordinals_rva), 0);
    assert!(parse_error(&bad).contains("empty function slot"));
}

#[test]
fn rejects_duplicate_and_overlong_export_names() {
    let mut builder = ImageBuilder::pe64();
    builder
        .export_address(0, &["same"])
        .export_address(1, &["same"]);
    assert!(parse_error(&builder.build()).contains("duplicate export name"));

    let mut builder = ImageBuilder::pe64();
    builder.export_address(0, &["x"]);
    builder.dll_name(&"d".repeat(5000));
    assert!(parse_error(&builder.build()).contains("overlong string"));

    let mut builder = ImageBuilder::pe64();
    let long_name = "e".repeat(5000);
    builder.export_address(0, &[&long_name]);
    assert!(parse_error(&builder.build()).contains("overlong string"));
}

#[test]
fn validates_forwarder_syntax() {
    for (target, expected) in [
        ("NO_DOT", "malformed export forwarder"),
        (".Foo", "malformed export forwarder"),
        ("DLL.", "malformed export forwarder"),
        ("DLL.#", "malformed forwarder ordinal"),
        ("DLL.#abc", "malformed forwarder ordinal"),
        ("DLL.#0", "forwarder ordinal out of range"),
        ("DLL.#65536", "forwarder ordinal out of range"),
    ] {
        let mut builder = ImageBuilder::pe64();
        builder.export_forwarder(0, &["bad"], target);
        let error = parse_error(&builder.build());
        assert!(
            error.contains(expected),
            "target {target:?}: expected {expected:?}, got {error:?}"
        );
    }
    let mut builder = ImageBuilder::pe64();
    builder.export_forwarder(0, &["ok"], "api-ms-win-core-file-l1-1-0.CreateFileW");
    let info = pe::parse(&builder.build()).expect("valid forwarder");
    assert_eq!(
        info.exports[0].forwarder.as_ref().unwrap().module,
        "api-ms-win-core-file-l1-1-0"
    );
    assert_eq!(
        info.exports[0].forwarder.as_ref().unwrap().target,
        ForwardTarget::Symbol("CreateFileW".into())
    );
    let mut builder = ImageBuilder::pe32();
    builder.export_forwarder(0, &[], "krnl386.exe16.VxDCall0");
    let info = pe::parse(&builder.build()).expect("valid dotted module forwarder");
    assert_eq!(
        info.exports[0].forwarder.as_ref().unwrap().module,
        "krnl386.exe16"
    );
    assert_eq!(
        info.exports[0].forwarder.as_ref().unwrap().target,
        ForwardTarget::Symbol("VxDCall0".into())
    );
}

#[test]
fn rejects_truncated_or_malformed_imports() {
    let mut builder = ImageBuilder::pe64();
    builder.import("KERNEL32.dll", &[ImportSpec::named("GetLastError", 0)]);
    let valid = builder.build();
    let dir = builder.rva_offset(RVA_BASE);
    let dirs = builder.directories_offset();

    let mut bad = valid.clone();
    put_u32(&mut bad, dir + 12, 0);
    assert!(parse_error(&bad).contains("no DLL name"));

    let mut builder = ImageBuilder::pe64();
    builder.import("", &[ImportSpec::ordinal(1)]);
    assert!(parse_error(&builder.build()).contains("empty DLL name"));

    let mut bad = valid.clone();
    put_u32(&mut bad, dirs + 12, 20);
    assert!(parse_error(&bad).contains("unterminated import directory"));

    let mut bad = valid.clone();
    let end_rva = RVA_BASE + (valid.len() - builder.raw_offset()) as u32;
    put_u32(&mut bad, dir, end_rva - 4);
    put_u32(&mut bad, dir + 16, end_rva - 4);
    assert!(parse_error(&bad).contains("requested 8 bytes"));

    let mut bad = valid.clone();
    let thunk_rva = u32::from_le_bytes(valid[dir..dir + 4].try_into().unwrap());
    let stride = 8usize;
    let entries = (valid.len() - builder.rva_offset(thunk_rva)) / stride;
    for i in 0..entries {
        let at = builder.rva_offset(thunk_rva) + i * stride;
        bad[at..at + stride].fill(0xff);
    }
    assert!(parse_error(&bad).contains("requested 8 bytes"));
}

#[test]
fn import_lookup_uses_first_thunk_when_original_is_zero() {
    let mut builder = ImageBuilder::pe32();
    builder.import("KERNEL32.dll", &[ImportSpec::named("Sleep", 2)]);
    let mut image = builder.build();
    let dir = builder.rva_offset(RVA_BASE);
    put_u32(&mut image, dir, 0);
    let info = pe::parse(&image).expect("FirstThunk fallback");
    assert_eq!(
        info.imports[0].symbols,
        [ImportedSymbol::Named {
            name: "Sleep".into(),
            hint: 2
        }]
    );
}

#[test]
fn diff_reports_semantic_changes() {
    let mut old_builder = ImageBuilder::pe64();
    old_builder
        .dll_name("same.dll")
        .export_address(0, &["stable"])
        .export_address(1, &["renamed"])
        .export_forwarder(2, &["forwarded"], "A.Old")
        .export_forwarder(3, &[], "B.#1")
        .import(
            "KERNEL32.dll",
            &[
                ImportSpec::named("Keep", 1),
                ImportSpec::named("Drop", 2),
                ImportSpec::ordinal(9),
            ],
        )
        .import("USER32.dll", &[ImportSpec::named("MessageBoxW", 3)]);
    let mut new_builder = ImageBuilder::pe64();
    new_builder
        .dll_name("same.dll")
        .export_address_at(0, &["stable"], 0x7777)
        .export_address(1, &["other"])
        .export_address(2, &["renamed"])
        .export_forwarder(3, &["forwarded"], "C.New")
        .export_forwarder(4, &[], "B.#2")
        .export_address(5, &["added"])
        .import(
            "KERNEL32.dll",
            &[ImportSpec::named("Keep", 99), ImportSpec::named("New", 0)],
        )
        .import("USER32.dll", &[ImportSpec::named("MessageBoxW", 3)])
        .import("ADVAPI32.dll", &[ImportSpec::named("RegOpenKeyExW", 1)]);
    let old = pe::parse(&old_builder.build()).expect("old PE");
    let new = pe::parse(&new_builder.build()).expect("new PE");
    let changes = diff::compare(&old, &new);
    assert!(!changes.identical);
    assert!(!changes.architecture_changed);
    assert!(!changes.dll_name_changed);

    let added_names = changes
        .exports
        .added
        .iter()
        .map(|e| e.name.as_deref())
        .collect::<Vec<_>>();
    assert_eq!(added_names, [Some("other"), None, Some("added")]);
    assert_eq!(changes.exports.added[0].ordinal, 2);
    assert_eq!(changes.exports.added[1].ordinal, 5);
    assert_eq!(
        changes.exports.added[1]
            .forwarder
            .as_ref()
            .unwrap()
            .to_string(),
        "B.#2"
    );
    assert_eq!(changes.exports.added[2].ordinal, 6);

    let removed_names = changes
        .exports
        .removed
        .iter()
        .map(|e| e.name.as_deref())
        .collect::<Vec<_>>();
    assert_eq!(removed_names, [None]);
    assert_eq!(changes.exports.removed[0].ordinal, 4);
    assert_eq!(
        changes.exports.removed[0]
            .forwarder
            .as_ref()
            .unwrap()
            .to_string(),
        "B.#1"
    );

    assert_eq!(changes.exports.changed.len(), 2);
    let renamed = changes
        .exports
        .changed
        .iter()
        .find(|c| c.name.as_deref() == Some("renamed"))
        .unwrap();
    assert_eq!((renamed.old_ordinal, renamed.new_ordinal), (2, 3));
    let forwarded = changes
        .exports
        .changed
        .iter()
        .find(|c| c.name.as_deref() == Some("forwarded"))
        .unwrap();
    assert_eq!(
        forwarded.old_forwarder.as_ref().unwrap().to_string(),
        "A.Old"
    );
    assert_eq!(
        forwarded.new_forwarder.as_ref().unwrap().to_string(),
        "C.New"
    );

    assert_eq!(changes.imports.added.len(), 1);
    assert_eq!(changes.imports.added[0].dll, "ADVAPI32.dll");
    assert_eq!(
        changes.imports.added[0].symbols,
        [ImportSymbol::Named("RegOpenKeyExW".into())]
    );
    assert!(changes.imports.removed.is_empty());
    assert_eq!(changes.imports.changed.len(), 1);
    assert_eq!(changes.imports.changed[0].dll, "KERNEL32.dll");
    assert_eq!(
        changes.imports.changed[0].added,
        [ImportSymbol::Named("New".into())]
    );
    assert_eq!(
        changes.imports.changed[0].removed,
        [ImportSymbol::Named("Drop".into()), ImportSymbol::Ordinal(9)]
    );

    let json = changes.to_json(Path::new("old.dll"), Path::new("new.dll"), &old, &new);
    assert_eq!(json["identical"], false);
    assert_eq!(json["exports"]["changed"][0]["name"], "renamed");
    assert_eq!(json["exports"]["changed"][0]["old_ordinal"], 2);
    assert_eq!(json["exports"]["changed"][0]["new_ordinal"], 3);
    assert_eq!(json["imports"]["changed"][0]["added"][0]["name"], "New");

    let text = render_diff(
        &changes,
        Path::new("old.dll"),
        Path::new("new.dll"),
        &old,
        &new,
    );
    assert!(text.contains("+ other (ordinal 2)"));
    assert!(text.contains("~ renamed: ordinal 2 -> 3"));
    assert!(text.contains("identical: no"));
}

#[test]
fn diff_ignores_rvas_hints_and_dll_name_case() {
    let mut old_builder = ImageBuilder::pe64();
    old_builder
        .dll_name("same.dll")
        .export_address_at(0, &["export"], 0x5000)
        .import("KERNEL32.dll", &[ImportSpec::named("GetLastError", 1)]);
    let mut new_builder = ImageBuilder::pe64();
    new_builder
        .dll_name("same.dll")
        .export_address_at(0, &["export"], 0x9000)
        .import("kernel32.dll", &[ImportSpec::named("GetLastError", 900)]);
    let old = pe::parse(&old_builder.build()).expect("old PE");
    let new = pe::parse(&new_builder.build()).expect("new PE");
    let changes = diff::compare(&old, &new);
    assert!(changes.identical, "{changes:?}");
    let text = render_diff(&changes, Path::new("a"), Path::new("b"), &old, &new);
    assert!(text.contains("identical: yes"));
}

#[test]
fn diff_reports_architecture_dll_name_and_ordinal_forwarder() {
    let old = pe::parse(&ImageBuilder::pe32().build()).expect("old PE");
    let new = pe::parse(&ImageBuilder::pe64().build()).expect("new PE");
    let changes = diff::compare(&old, &new);
    assert!(changes.architecture_changed);
    assert!(!changes.dll_name_changed);
    assert!(!changes.identical);
    let json = changes.to_json(Path::new("old"), Path::new("new"), &old, &new);
    assert_eq!(json["architecture_changed"], true);
    assert_eq!(json["old"]["machine"], "i386");
    assert_eq!(json["new"]["machine"], "x86_64");

    let mut old_builder = ImageBuilder::pe64();
    old_builder.dll_name("a.dll").export_address(0, &["x"]);
    let mut new_builder = ImageBuilder::pe64();
    new_builder.dll_name("b.dll").export_address(0, &["x"]);
    let old = pe::parse(&old_builder.build()).expect("old PE");
    let new = pe::parse(&new_builder.build()).expect("new PE");
    let changes = diff::compare(&old, &new);
    assert!(changes.dll_name_changed);
    assert!(!changes.identical);

    let mut old_builder = ImageBuilder::pe64();
    old_builder.export_forwarder(0, &[], "A.#1");
    let mut new_builder = ImageBuilder::pe64();
    new_builder.export_forwarder(0, &[], "A.#2");
    let old = pe::parse(&old_builder.build()).expect("old PE");
    let new = pe::parse(&new_builder.build()).expect("new PE");
    let changes = diff::compare(&old, &new);
    assert!(changes.exports.added.is_empty());
    assert!(changes.exports.removed.is_empty());
    assert_eq!(changes.exports.changed.len(), 1);
    assert_eq!(changes.exports.changed[0].name, None);
    assert_eq!(
        (
            changes.exports.changed[0].old_ordinal,
            changes.exports.changed[0].new_ordinal
        ),
        (1, 1)
    );
}

#[test]
fn abi_contract_check_matches_names_and_reports_forwarders() {
    let mut builder = ImageBuilder::pe64();
    builder
        .dll_name("sample.dll")
        .export_address(0, &["scale_v1"])
        .export_forwarder(1, &["sleep"], "KERNEL32.Sleep")
        .export_address(2, &["extra"])
        .export_forwarder(3, &[], "NTDLL.#7");
    let info = pe::parse(&builder.build()).expect("valid PE");

    let source = r#"
pub type Scale = unsafe extern "system" fn(u64, u32) -> i64;

pub mod exports {
    pub use super::Scale as scale_v1;
    pub use super::Scale as sleep;
}
"#;
    let contract = abi::parse_contract(source).expect("valid contract");
    let report = abi::check(&info, &contract);
    assert!(report.missing.is_empty());
    assert_eq!(report.extra, ["extra"]);
    assert_eq!(report.exports[0].status, abi::AbiStatus::Present);
    assert_eq!(report.exports[0].ordinal, Some(1));
    assert_eq!(report.exports[1].status, abi::AbiStatus::Forwarded);
    assert_eq!(report.exports[1].ordinal, Some(2));
    assert_eq!(
        report.exports[1].forwarder.as_ref().unwrap().to_string(),
        "KERNEL32.Sleep"
    );
    let json = abi::to_json(Path::new("sample.dll"), Path::new("c.rs"), &info, &report);
    assert_eq!(json["ok"], true);
    assert_eq!(json["checked"], 2);
    assert_eq!(json["exports"][1]["status"], "forwarded");
    assert_eq!(json["exports"][1]["forwarder"]["module"], "KERNEL32");
    assert_eq!(json["forwarded"], json!(["sleep"]));

    let text = render_abi_check(&report, Path::new("sample.dll"), Path::new("c.rs"), &info);
    assert!(text.contains("OK"));
    assert!(text.contains("forwarded:"));
    assert!(text.contains("extra DLL exports:"));
}

#[test]
fn abi_check_reports_missing_exports_and_cli_failure() {
    let mut builder = ImageBuilder::pe64();
    builder.export_address(0, &["present"]);
    let info = pe::parse(&builder.build()).expect("valid PE");
    let source = r#"
pub type FnTy = unsafe extern "system" fn();
pub mod exports {
    pub use super::FnTy as present;
    pub use super::FnTy as missing;
}
"#;
    let contract = abi::parse_contract(source).unwrap();
    let report = abi::check(&info, &contract);
    assert_eq!(report.missing, ["missing"]);
    let json = abi::to_json(Path::new("d.dll"), Path::new("c.rs"), &info, &report);
    assert_eq!(json["ok"], false);
    assert_eq!(json["missing"], json!(["missing"]));
    assert_eq!(json["exports"][1]["status"], "missing");
    assert!(json["exports"][1]["ordinal"].is_null());

    let dll = TempFile::new("missing.dll", &builder.build());
    let contract_file = TempFile::new("missing.rs", source.as_bytes());
    let error = run(vec![
        "check-abi".into(),
        dll.path().display().to_string(),
        contract_file.path().display().to_string(),
    ])
    .expect_err("missing export must fail");
    assert!(error.to_string().contains("missing"));

    for (name, ok) in [("missing", true), ("typo", false)] {
        assert_eq!(
            run(vec![
                "check-abi".into(),
                dll.path().display().to_string(),
                contract_file.path().display().to_string(),
                "--optional".into(),
                name.into()
            ])
            .is_ok(),
            ok
        );
    }
    let ok_source = r#"
pub type FnTy = unsafe extern "system" fn();
pub mod exports { pub use super::FnTy as present; }
"#;
    let ok_file = TempFile::new("ok.rs", ok_source.as_bytes());
    run(vec![
        "check-abi".into(),
        "--json".into(),
        dll.path().display().to_string(),
        ok_file.path().display().to_string(),
    ])
    .expect("matching contract passes with JSON");
}

#[test]
fn abi_contract_parser_rejects_unsupported_forms() {
    let cases = [
        ("", "no `pub mod exports"),
        ("pub mod exports { }", "no exports"),
        ("mod exports { }", "must be an unconditional public module"),
        (
            "pub type A = unsafe extern \"system\" fn();\npub mod exports { pub use super::Missing as x; }",
            "missing or non-public",
        ),
        (
            "type A = unsafe extern \"system\" fn();\npub mod exports { pub use super::A as x; }",
            "missing or non-public",
        ),
        (
            "pub type A = unsafe extern \"system\" fn();\npub mod exports { pub use super::A as x; pub use super::A as x; }",
            "duplicate",
        ),
        (
            "pub type A = unsafe extern \"system\" fn();\npub mod exports { pub use super::A as r#type; }",
            "invalid ABI export name",
        ),
        (
            "pub type A = unsafe extern \"system\" fn();\npub mod exports { fn f() {} }",
            "expected `pub use super::FunctionType as export_name;`",
        ),
        (
            "pub type A = unsafe extern \"system\" fn();\nmod exports { pub use super::A as x; }",
            "must be an unconditional public module",
        ),
        (
            "pub type A = unsafe extern \"system\" fn();\nextern crate exports;",
            "no `pub mod exports",
        ),
    ];
    for (source, expected) in cases {
        let error = abi::parse_contract(source)
            .expect_err("contract should be rejected")
            .to_string();
        assert!(
            error.contains(expected),
            "source {source:?}: expected {expected:?}, got {error:?}"
        );
    }
    let duplicate_module = r#"
pub type A = unsafe extern "system" fn();
pub mod exports { pub use super::A as x; }
pub mod exports { pub use super::A as y; }
"#;
    assert!(abi::parse_contract(duplicate_module)
        .expect_err("duplicate module")
        .to_string()
        .contains("more than one exports module"));
}

#[test]
fn skeleton_lists_names_without_guessing_signatures() {
    let mut builder = ImageBuilder::pe64();
    builder
        .dll_name("sample.dll")
        .export_address(0, &["scale_v1"])
        .export_forwarder(1, &["sleep"], "KERNEL32.Sleep")
        .export_address(2, &["type", "bad-name", "aliased"])
        .export_forwarder(3, &[], "NTDLL.#7");
    let info = pe::parse(&builder.build()).expect("valid PE");
    let skeleton = abi::skeleton(&info, Path::new("sample.dll")).expect("skeleton");
    assert!(skeleton.contains("pub use super::UnresolvedSignature as scale_v1;"));
    assert!(skeleton.contains("pub use super::UnresolvedSignature as sleep;"));
    assert!(skeleton.contains("pub use super::UnresolvedSignature as aliased;"));
    assert!(skeleton.contains("pub type UnresolvedSignature = UnresolvedAbiSignature;"));
    assert!(skeleton.contains("ordinal 2"));
    assert!(skeleton.contains("KERNEL32.Sleep"));
    assert!(skeleton.contains("Ordinal-only"));
    assert!(skeleton.contains("NTDLL.#7"));
    assert!(skeleton.contains("\"type\""));
    assert!(skeleton.contains("\"bad-name\""));
    assert!(
        !skeleton.contains("fn("),
        "skeleton must not guess signatures"
    );
    assert!(syn::parse_file(&skeleton).is_ok(), "{skeleton}");

    let dll = TempFile::new("skeleton.dll", &builder.build());
    run(vec!["skeleton".into(), dll.path().display().to_string()])
        .expect("skeleton command succeeds");
    assert!(run(vec![
        "skeleton".into(),
        "--json".into(),
        dll.path().display().to_string(),
    ])
    .is_err());
}

#[test]
fn cli_handles_reports_json_and_usage_errors() {
    let mut builder = ImageBuilder::pe64();
    builder
        .dll_name("cli.dll")
        .export_address(0, &["entry"])
        .import("KERNEL32.dll", &[ImportSpec::named("GetLastError", 0)]);
    let dll = TempFile::new("cli.dll", &builder.build());
    let path = dll.path().display().to_string();

    run(vec![
        "diff".into(),
        path.clone(),
        "--json".into(),
        path.clone(),
    ])
    .expect("options between paths");
    run(vec![path.clone()]).expect("text report");
    run(vec![path.clone(), "--json".into()]).expect("JSON report");
    run(vec!["--".into(), path.clone()]).expect("explicit end of options");
    run(vec!["--help".into()]).expect("help");
    assert!(run(Vec::new()).is_err());
    assert!(run(vec!["--unknown".into()]).is_err());
    assert!(run(vec!["diff".into(), path.clone()]).is_err());
    assert!(run(vec!["check-abi".into(), path.clone()]).is_err());
    assert!(run(vec!["a".into(), "b".into()]).is_err());
    assert!(run(vec![
        "diff".into(),
        path.clone(),
        path.clone(),
        "--json".into()
    ])
    .is_ok());
}

#[test]
fn parses_delay_imports_version_stdcall_and_laa() {
    let mut builder = ImageBuilder::pe32();
    builder
        .dll_name("features.dll")
        .large_address_aware(true)
        .version([1, 2, 3, 4], [5, 6, 7, 8])
        .export_address(0, &["_Foo@12"])
        .import("KERNEL32.dll", &[ImportSpec::named("_Bar@8", 2)])
        .delay_import(
            "USER32.dll",
            &[
                ImportSpec::named("_MessageBoxA@16", 0),
                ImportSpec::ordinal(9),
            ],
        );
    let data = builder.build();
    let info = pe::parse(&data).expect("valid PE");
    assert!(info.large_address_aware);
    assert_eq!(info.file_version.as_deref(), Some("1.2.3.4"));
    assert_eq!(info.product_version.as_deref(), Some("5.6.7.8"));
    assert_eq!(info.delay_imports.len(), 1);
    let mut without_delay = info.clone();
    without_delay.delay_imports.clear();
    let changes = diff::compare(&without_delay, &info);
    assert!(!changes.identical);
    assert_eq!(changes.delay_imports.added[0].dll, "USER32.dll");
    assert_eq!(info.delay_imports[0].dll, "USER32.dll");
    assert_eq!(info.delay_imports[0].symbols.len(), 2);
    assert_eq!(info.delay_imports[0].symbols[1], ImportedSymbol::Ordinal(9));

    let json = report_json(&info, Path::new("features.dll"), Sections::default());
    assert_eq!(json["large_address_aware"], true);
    assert_eq!(json["file_version"], "1.2.3.4");
    assert_eq!(json["product_version"], "5.6.7.8");
    assert_eq!(json["delay_imports"][0]["dll"], "USER32.dll");
    assert_eq!(json["exports"][0]["stdcall"][0]["undecorated"], "Foo");
    assert_eq!(json["exports"][0]["stdcall"][0]["bytes"], 12);
    assert_eq!(
        json["imports"][0]["symbols"][0]["stdcall"]["undecorated"],
        "Bar"
    );
    assert_eq!(
        json["delay_imports"][0]["symbols"][0]["stdcall"]["bytes"],
        16
    );

    let text = render_report(&info, Path::new("features.dll"));
    assert!(text.contains("large address aware: yes"));
    assert!(text.contains("file version: 1.2.3.4"));
    assert!(text.contains("product version: 5.6.7.8"));
    assert!(text.contains("delay-load imports (1 DLLs, 2 symbols)"));
    assert!(text.contains("stdcall Foo (12 bytes)"));
    assert!(text.contains("stdcall Bar (8 bytes)"));

    let only_imports = report_json(
        &info,
        Path::new("features.dll"),
        Sections {
            imports: true,
            exports: false,
        },
    );
    assert!(only_imports.get("exports").is_none());
    assert!(only_imports.get("imports").is_some());
    assert!(only_imports.get("delay_imports").is_some());
    let only_exports = report_json(
        &info,
        Path::new("features.dll"),
        Sections {
            imports: false,
            exports: true,
        },
    );
    assert!(only_exports.get("imports").is_none());
    assert!(only_exports.get("delay_imports").is_none());
    assert!(only_exports.get("exports").is_some());

    let text = render_report_sections(
        &info,
        Path::new("features.dll"),
        Sections {
            imports: true,
            exports: false,
        },
    );
    assert!(!text.contains("exports ("));
    assert!(text.contains("imports (1 DLLs"));
    assert!(text.contains("delay-load imports"));
}

#[test]
fn reports_absent_laa_version_and_stdcall_edge_cases() {
    let builder = ImageBuilder::pe64();
    let info = pe::parse(&builder.build()).expect("valid PE");
    assert!(!info.large_address_aware);
    assert!(info.file_version.is_none());
    assert!(info.product_version.is_none());
    let json = info.to_json(Path::new("plain.dll"));
    assert_eq!(json["large_address_aware"], false);
    assert!(json["file_version"].is_null());
    let text = render_report(&info, Path::new("plain.dll"));
    assert!(text.contains("large address aware: no"));
    assert!(!text.contains("file version:"));

    assert_eq!(
        pe::stdcall_decoration("_Foo@12").unwrap().undecorated,
        "Foo"
    );
    assert_eq!(pe::stdcall_decoration("Foo@0").unwrap().bytes, 0);
    assert!(pe::stdcall_decoration("Foo").is_none());
    assert!(pe::stdcall_decoration("_Foo@").is_none());
    assert!(pe::stdcall_decoration("_Foo@x").is_none());
    assert!(pe::stdcall_decoration("@Fast@8").is_none());
}

#[test]
fn rejects_malformed_delay_imports() {
    let mut builder = ImageBuilder::pe64();
    let mut data = builder
        .delay_import("K.dll", &[ImportSpec::named("f", 0)])
        .build();
    // Corrupt the delay DLL name RVA to point outside mapped data.
    let raw = builder.raw_offset();
    put_u32(&mut data, raw + 4, 0xffff_fff0);
    let parser_err = pe::parse(&data)
        .expect_err("bad delay name RVA")
        .to_string();
    assert!(parser_err.contains("RVA"), "{parser_err}");

    // A directory without a terminating zero descriptor is rejected.
    let mut data = builder.build();
    let desc = raw + 32;
    put_u32(&mut data, desc, 1);
    put_u32(&mut data, desc + 4, 0x1000);
    let parser_err = pe::parse(&data)
        .expect_err("unterminated delay directory")
        .to_string();
    assert!(parser_err.contains("delay-load"), "{parser_err}");
}

#[test]
fn broken_pipe_output_is_ignored() {
    struct BrokenPipe;
    impl std::io::Write for BrokenPipe {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    struct OtherError;
    impl std::io::Write for OtherError {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::Other.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    std::io::Write::write_all(&mut std::io::sink(), b"ok").expect("sink");
    assert!(write_stdout(BrokenPipe, b"data").is_ok());
    assert!(write_stdout(OtherError, b"data").is_err());
}

#[test]
fn bounded_reader_enforces_limits_and_rejects_non_files() {
    let file = TempFile::new("limit", b"12345");
    assert!(read_bounded(file.path(), 4, "test").is_err());
    assert_eq!(read_bounded(file.path(), 5, "test").unwrap(), b"12345");
    assert!(read_bounded(Path::new("/"), 100, "test").is_err());
    assert!(read_bounded(Path::new("does-not-exist"), 100, "test").is_err());
}
