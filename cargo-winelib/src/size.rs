//! Report file sizes and binary section breakdowns for built applications.
use crate::Result;
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

const USAGE: &str = "usage: cargo winelib size FILE_OR_DIR...";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Section {
    name: String,
    size: u64,
    nobits: bool,
}

#[derive(Debug)]
struct Entry {
    path: PathBuf,
    bytes: u64,
    sections: Option<Vec<Section>>,
}

/// Measure every file named on the command line, recursively for directories.
pub fn run(args: Vec<String>) -> Result<()> {
    let paths: Vec<PathBuf> = args
        .into_iter()
        .filter(|arg| arg != "--")
        .map(PathBuf::from)
        .collect();
    if paths.is_empty() {
        return Err(USAGE.into());
    }
    let entries = measure(&paths)?;
    let total: u64 = entries.iter().map(|entry| entry.bytes).sum();
    let mut out = String::new();
    for entry in &entries {
        out.push_str(&format!("{:>10}  {}\n", entry.bytes, entry.path.display()));
    }
    out.push_str(&format!(
        "{:>10}  total ({} {})\n",
        total,
        entries.len(),
        if entries.len() == 1 { "file" } else { "files" }
    ));
    for entry in &entries {
        let Some(sections) = &entry.sections else {
            continue;
        };
        if sections.is_empty() {
            continue;
        }
        out.push_str(&format!("\nSections of {}:\n", entry.path.display()));
        for section in sections {
            out.push_str(&format!(
                "{:>10}  {}{}\n",
                section.size,
                section.name,
                if section.nobits { " (nobits)" } else { "" }
            ));
        }
    }
    print!("{out}");
    Ok(())
}

fn measure(paths: &[PathBuf]) -> Result<Vec<Entry>> {
    let mut files = Vec::new();
    for path in paths {
        collect_files(path, true, &mut files)?;
    }
    files.sort();
    files.dedup();
    files
        .into_iter()
        .map(|path| {
            let bytes = fs::metadata(&path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .len();
            let sections = read_sections(&path, bytes);
            Ok(Entry {
                path,
                bytes,
                sections,
            })
        })
        .collect()
}

// Follow a symlink given directly as an argument, but never follow links found
// while walking a directory: that avoids cycles and matches how build output
// directories are meant to be measured.
fn collect_files(path: &Path, top_level: bool, out: &mut Vec<PathBuf>) -> Result<()> {
    let metadata = if top_level {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    }
    .map_err(|e| format!("{}: {e}", path.display()))?;
    if metadata.is_dir() {
        let mut children = Vec::new();
        for entry in fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))? {
            let entry = entry.map_err(|e| format!("{}: {e}", path.display()))?;
            children.push(entry.path());
        }
        children.sort();
        for child in children {
            collect_files(&child, false, out)?;
        }
    } else if metadata.is_file() {
        out.push(path.to_path_buf());
    }
    Ok(())
}

fn read_sections(path: &Path, len: u64) -> Option<Vec<Section>> {
    let mut file = File::open(path).ok()?;
    let mut magic = [0u8; 4];
    let read = file.read(&mut magic).ok()?;
    let magic = &magic[..read];
    let candidate = magic == b"\x7fELF"
        || (magic.len() >= 2 && magic.starts_with(b"MZ"))
        || is_macho_magic(magic);
    if !candidate || len < 4 {
        return None;
    }
    let data = fs::read(path).ok()?;
    if data.starts_with(b"\x7fELF") {
        elf_sections(&data)
    } else if is_macho_magic(&data) {
        macho_sections(&data)
    } else if data.starts_with(b"MZ") {
        pe_sections(&data)
    } else {
        None
    }
}

fn u16_at(data: &[u8], offset: usize, le: bool) -> Option<u16> {
    let bytes: [u8; 2] = data.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    })
}

fn u32_at(data: &[u8], offset: usize, le: bool) -> Option<u32> {
    let bytes: [u8; 4] = data.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

fn u64_at(data: &[u8], offset: usize, le: bool) -> Option<u64> {
    let bytes: [u8; 8] = data.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    })
}

fn slice_at(data: &[u8], offset: usize, size: usize) -> Option<&[u8]> {
    data.get(offset..offset.checked_add(size)?)
}

fn c_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn elf_name(table: &[u8], offset: usize) -> String {
    if offset >= table.len() {
        return String::new();
    }
    c_name(&table[offset..])
}

#[derive(Clone, Copy)]
struct ElfSectionHeader {
    name: u32,
    kind: u32,
    offset: u64,
    size: u64,
    link: u32,
}

fn elf_sections(data: &[u8]) -> Option<Vec<Section>> {
    if data.len() < 16 || &data[..4] != b"\x7fELF" {
        return None;
    }
    let le = match data[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    let wide = match data[4] {
        1 => false,
        2 => true,
        _ => return None,
    };
    let (shoff, shentsize, shnum, shstrndx, min_header) = if wide {
        if data.len() < 64 {
            return None;
        }
        (
            u64_at(data, 0x28, le)?,
            u16_at(data, 0x3a, le)? as u64,
            u16_at(data, 0x3c, le)? as u64,
            u16_at(data, 0x3e, le)? as u64,
            64usize,
        )
    } else {
        if data.len() < 52 {
            return None;
        }
        (
            u32_at(data, 0x20, le)? as u64,
            u16_at(data, 0x2e, le)? as u64,
            u16_at(data, 0x30, le)? as u64,
            u16_at(data, 0x32, le)? as u64,
            40usize,
        )
    };
    if shoff == 0 || shentsize < min_header as u64 {
        return None;
    }
    let read_header = |index: u64| -> Option<ElfSectionHeader> {
        let offset = usize::try_from(shoff.checked_add(index.checked_mul(shentsize)?)?).ok()?;
        let header = slice_at(data, offset, min_header)?;
        Some(if wide {
            ElfSectionHeader {
                name: u32_at(header, 0, le)?,
                kind: u32_at(header, 4, le)?,
                offset: u64_at(header, 24, le)?,
                size: u64_at(header, 32, le)?,
                link: u32_at(header, 40, le)?,
            }
        } else {
            ElfSectionHeader {
                name: u32_at(header, 0, le)?,
                kind: u32_at(header, 4, le)?,
                offset: u32_at(header, 16, le)? as u64,
                size: u32_at(header, 20, le)? as u64,
                link: u32_at(header, 24, le)?,
            }
        })
    };
    let first = read_header(0)?;
    let count = if shnum == 0 { first.size } else { shnum };
    if count > 1_000_000 {
        return None;
    }
    let string_index = if shstrndx == 0xffff {
        first.link as u64
    } else {
        shstrndx
    };
    let names: &[u8] = if string_index == 0 {
        &[]
    } else {
        let header = read_header(string_index)?;
        if header.kind == 8 {
            return None;
        }
        let start = usize::try_from(header.offset).ok()?;
        let size = usize::try_from(header.size).ok()?;
        slice_at(data, start, size)?
    };
    let mut sections = Vec::new();
    for index in 1..count {
        let header = read_header(index)?;
        if header.kind == 0 || header.size == 0 {
            continue;
        }
        let name = elf_name(names, header.name as usize);
        sections.push(Section {
            name: if name.is_empty() {
                format!("<section {index}>")
            } else {
                name
            },
            size: header.size,
            nobits: header.kind == 8,
        });
    }
    Some(sections)
}

fn is_macho_magic(data: &[u8]) -> bool {
    let Some(bytes) = data
        .get(..4)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
    else {
        return false;
    };
    matches!(
        u32::from_le_bytes(bytes),
        0xfeedfacf | 0xcffaedfe | 0xfeedface | 0xcefaedfe
    )
}

fn macho_sections(data: &[u8]) -> Option<Vec<Section>> {
    let magic = u32_at(data, 0, true)?;
    let (wide, le) = match magic {
        0xfeedfacf => (true, true),
        0xcffaedfe => (true, false),
        0xfeedface => (false, true),
        0xcefaedfe => (false, false),
        _ => return None,
    };
    let header_size = if wide { 32 } else { 28 };
    if data.len() < header_size {
        return None;
    }
    let commands = u32_at(data, 16, le)? as usize;
    let mut cursor = header_size;
    let mut sections = Vec::new();
    for _ in 0..commands {
        let command_end = cursor.checked_add(8)?;
        if command_end > data.len() {
            return None;
        }
        let command = u32_at(data, cursor, le)?;
        let size = u32_at(data, cursor + 4, le)? as usize;
        if size < 8 || cursor.checked_add(size)? > data.len() {
            return None;
        }
        let segment = match command {
            0x19 if wide => Some(72usize),
            0x1 if !wide => Some(56usize),
            _ => None,
        };
        if let Some(segment_size) = segment {
            if size < segment_size {
                return None;
            }
            let count = u32_at(data, cursor + segment_size - 8, le)? as usize;
            let section_size = if wide { 80usize } else { 68usize };
            let base = cursor.checked_add(segment_size)?;
            let table_end = base.checked_add(count.checked_mul(section_size)?)?;
            if table_end > cursor.checked_add(size)? {
                return None;
            }
            for index in 0..count {
                let at = base + index * section_size;
                let header = slice_at(data, at, section_size)?;
                let name = c_name(&header[..16]);
                let segment_name = c_name(&header[16..32]);
                let (section_bytes, offset, flags) = if wide {
                    (
                        u64_at(header, 40, le)?,
                        u64_at(header, 48, le)?,
                        u32_at(header, 64, le)?,
                    )
                } else {
                    (
                        u32_at(header, 36, le)? as u64,
                        u32_at(header, 40, le)? as u64,
                        u32_at(header, 56, le)?,
                    )
                };
                if name.is_empty() || section_bytes == 0 {
                    continue;
                }
                let nobits = matches!(flags & 0xff, 0x1 | 0xc | 0x12);
                if !nobits && offset.checked_add(section_bytes)? > data.len() as u64 {
                    return None;
                }
                sections.push(Section {
                    name: if segment_name.is_empty() {
                        name
                    } else {
                        format!("{segment_name},{name}")
                    },
                    size: section_bytes,
                    nobits,
                });
            }
        }
        cursor += size;
    }
    Some(sections)
}

fn pe_sections(data: &[u8]) -> Option<Vec<Section>> {
    if data.len() < 0x40 || !data.starts_with(b"MZ") {
        return None;
    }
    let pe = u32_at(data, 0x3c, true)? as usize;
    if slice_at(data, pe, 4)? != b"PE\0\0" {
        return None;
    }
    let count = u16_at(data, pe + 6, true)? as usize;
    let optional_size = u16_at(data, pe + 20, true)? as usize;
    let table = pe.checked_add(24)?.checked_add(optional_size)?;
    let mut sections = Vec::new();
    for index in 0..count {
        let at = table.checked_add(index.checked_mul(40)?)?;
        let header = slice_at(data, at, 40)?;
        let raw_size = u32_at(header, 16, true)? as u64;
        let raw_offset = u32_at(header, 20, true)? as u64;
        let virtual_size = u32_at(header, 8, true)? as u64;
        let size = if raw_size > 0 { raw_size } else { virtual_size };
        if size == 0 {
            continue;
        }
        let nobits = raw_size == 0;
        if !nobits && raw_offset.checked_add(raw_size)? > data.len() as u64 {
            return None;
        }
        let name = c_name(&header[..8]);
        sections.push(Section {
            name: if name.is_empty() {
                format!("<section {index}>")
            } else {
                name
            },
            size,
            nobits,
        });
    }
    Some(sections)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "cargo-winelib-size-{tag}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn push_u16(bytes: &mut [u8], at: usize, value: u16, le: bool) {
        let raw = if le {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        bytes[at..at + 2].copy_from_slice(&raw);
    }

    fn push_u32(bytes: &mut [u8], at: usize, value: u32, le: bool) {
        let raw = if le {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        bytes[at..at + 4].copy_from_slice(&raw);
    }

    fn push_u64(bytes: &mut [u8], at: usize, value: u64, le: bool) {
        let raw = if le {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        };
        bytes[at..at + 8].copy_from_slice(&raw);
    }

    fn synthetic_elf64() -> Vec<u8> {
        let names = b"\0.text\0.bss\0.shstrtab\0";
        let mut data = vec![0u8; 0x200 + names.len()];
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 1;
        push_u64(&mut data, 0x28, 64, true);
        push_u16(&mut data, 0x3a, 64, true);
        push_u16(&mut data, 0x3c, 4, true);
        push_u16(&mut data, 0x3e, 3, true);
        let sections = [
            (0usize, 0u32, 0u64, 0u64),
            (1, 1, 0x10, 0x100),
            (7, 8, 0x20, 0),
            (12, 3, names.len() as u64, 0x200),
        ];
        for (index, (name, kind, size, offset)) in sections.into_iter().enumerate() {
            let at = 64 + index * 64;
            push_u32(&mut data, at, name as u32, true);
            push_u32(&mut data, at + 4, kind, true);
            push_u64(&mut data, at + 24, offset, true);
            push_u64(&mut data, at + 32, size, true);
        }
        data[0x200..].copy_from_slice(names);
        data
    }

    #[test]
    fn el64_section_names_sizes_and_nobits() {
        let sections = elf_sections(&synthetic_elf64()).unwrap();
        assert_eq!(
            sections,
            vec![
                Section {
                    name: ".text".into(),
                    size: 0x10,
                    nobits: false,
                },
                Section {
                    name: ".bss".into(),
                    size: 0x20,
                    nobits: true,
                },
                Section {
                    name: ".shstrtab".into(),
                    size: 22,
                    nobits: false,
                },
            ]
        );
    }

    #[test]
    fn malformed_elf_is_ignored() {
        assert!(elf_sections(b"\x7fELF").is_none());
        let mut data = synthetic_elf64();
        push_u64(&mut data, 0x28, u64::MAX - 63, true);
        assert!(elf_sections(&data).is_none());
    }

    #[test]
    fn macho_sections_and_zerofill() {
        let mut data = vec![0u8; 0x200];
        push_u32(&mut data, 0, 0xfeedfacf, true);
        push_u32(&mut data, 16, 1, true);
        let command = 32usize;
        push_u32(&mut data, command, 0x19, true);
        push_u32(&mut data, command + 4, 72 + 2 * 80, true);
        data[command + 8..command + 14].copy_from_slice(b"__TEXT");
        push_u32(&mut data, command + 64, 2, true);
        let text = command + 72;
        data[text..text + 6].copy_from_slice(b"__text");
        data[text + 16..text + 22].copy_from_slice(b"__TEXT");
        push_u64(&mut data, text + 40, 0x20, true);
        push_u32(&mut data, text + 48, 0x100, true);
        push_u32(&mut data, text + 64, 0x80000400, true);
        let bss = text + 80;
        data[bss..bss + 5].copy_from_slice(b"__bss");
        data[bss + 16..bss + 22].copy_from_slice(b"__DATA");
        push_u64(&mut data, bss + 40, 0x30, true);
        push_u32(&mut data, bss + 64, 1, true);
        let sections = macho_sections(&data).unwrap();
        assert_eq!(
            sections,
            vec![
                Section {
                    name: "__TEXT,__text".into(),
                    size: 0x20,
                    nobits: false,
                },
                Section {
                    name: "__DATA,__bss".into(),
                    size: 0x30,
                    nobits: true,
                },
            ]
        );
    }

    #[test]
    fn pe_raw_and_virtual_sections() {
        let mut data = vec![0u8; 0x600];
        data[..2].copy_from_slice(b"MZ");
        push_u32(&mut data, 0x3c, 0x40, true);
        data[0x40..0x44].copy_from_slice(b"PE\0\0");
        push_u16(&mut data, 0x46, 2, true);
        push_u16(&mut data, 0x54, 0xe0, true);
        let table = 0x40 + 24 + 0xe0;
        data[table..table + 5].copy_from_slice(b".text");
        push_u32(&mut data, table + 8, 0x10, true);
        push_u32(&mut data, table + 16, 0x200, true);
        push_u32(&mut data, table + 20, 0x400, true);
        let bss = table + 40;
        data[bss..bss + 4].copy_from_slice(b".bss");
        push_u32(&mut data, bss + 8, 0x30, true);
        let sections = pe_sections(&data).unwrap();
        assert_eq!(
            sections,
            vec![
                Section {
                    name: ".text".into(),
                    size: 0x200,
                    nobits: false,
                },
                Section {
                    name: ".bss".into(),
                    size: 0x30,
                    nobits: true,
                },
            ]
        );
    }

    #[test]
    fn measure_recurses_sorts_and_skips_nested_symlinks() {
        let dir = temp_dir("walk");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("z.txt"), b"abc").unwrap();
        fs::write(dir.join("sub/a.bin"), b"12345").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("z.txt"), dir.join("sub/link")).unwrap();
        let entries = measure(std::slice::from_ref(&dir)).unwrap();
        let names: Vec<_> = entries
            .iter()
            .map(|entry| entry.path.strip_prefix(&dir).unwrap().to_path_buf())
            .collect();
        assert_eq!(
            names,
            vec![PathBuf::from("sub/a.bin"), PathBuf::from("z.txt")]
        );
        assert_eq!(entries.iter().map(|entry| entry.bytes).sum::<u64>(), 8);
        assert!(entries.iter().all(|entry| entry.sections.is_none()));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn measure_deduplicates_repeated_paths() {
        let dir = temp_dir("dedup");
        let file = dir.join("a");
        fs::write(&file, b"1234").unwrap();
        let entries = measure(&[dir.clone(), file.clone(), file]).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].bytes, 4);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_path_and_empty_args_are_errors() {
        let dir = temp_dir("missing");
        let missing = dir.join("absent");
        let err = measure(std::slice::from_ref(&missing)).unwrap_err();
        assert!(err.to_string().contains("absent"), "{err}");
        fs::remove_dir_all(dir).unwrap();
        let err = run(Vec::new()).unwrap_err();
        assert!(err.to_string().contains("usage"), "{err}");
    }
}
