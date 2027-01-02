//! Report file sizes and binary section breakdowns for built applications.
use crate::Result;
use object::{
    read::{
        elf::SectionHeader as _,
        macho::{MachHeader, Section as _, Segment as _},
    },
    Bytes, Endianness, FileKind, LittleEndian as LE, ReadRef, StringTable,
};
use std::{
    fs::{self, File},
    io::Read,
    mem,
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

fn c_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn elf_sections(data: &[u8]) -> Option<Vec<Section>> {
    match FileKind::parse(data).ok()? {
        FileKind::Elf32 => elf_sections_for::<object::elf::FileHeader32<Endianness>>(data),
        FileKind::Elf64 => elf_sections_for::<object::elf::FileHeader64<Endianness>>(data),
        _ => None,
    }
}

fn elf_sections_for<Elf>(data: &[u8]) -> Option<Vec<Section>>
where
    Elf: object::read::elf::FileHeader<Endian = Endianness>,
{
    let header: &Elf = data.read_at(0).ok()?;
    let endian = header.endian().ok()?;
    let shoff: u64 = header.e_shoff(endian).into();
    if shoff == 0 {
        return None;
    }
    let headers = header.section_headers(endian, data).ok()?;
    if headers.len() > 1_000_000 {
        return None;
    }
    let shstrndx = header.e_shstrndx(endian);
    let string_index = if shstrndx == object::elf::SHN_XINDEX {
        header.section_0(endian, data).ok()??.sh_link(endian)
    } else {
        u32::from(shstrndx)
    };
    let strings = if string_index == 0 {
        StringTable::default()
    } else {
        let shstrtab = headers.get(string_index as usize)?;
        let (offset, size) = shstrtab.file_range(endian)?;
        let end = offset.checked_add(size)?;
        let start = usize::try_from(offset).ok()?;
        let end = usize::try_from(end).ok()?;
        let bytes = data.get(start..end)?;
        StringTable::new(bytes, 0, size)
    };
    let mut sections = Vec::new();
    for (index, header) in headers.iter().enumerate().skip(1) {
        let kind = header.sh_type(endian);
        let size: u64 = header.sh_size(endian).into();
        if kind == object::elf::SHT_NULL || size == 0 {
            continue;
        }
        let name = strings
            .get(header.sh_name(endian))
            .map(c_name)
            .unwrap_or_default();
        sections.push(Section {
            name: if name.is_empty() {
                format!("<section {index}>")
            } else {
                name
            },
            size,
            nobits: kind == object::elf::SHT_NOBITS,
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
    match FileKind::parse(data).ok()? {
        FileKind::MachO32 => macho_sections_for::<object::macho::MachHeader32<Endianness>>(data),
        FileKind::MachO64 => macho_sections_for::<object::macho::MachHeader64<Endianness>>(data),
        _ => None,
    }
}

fn macho_sections_for<Mach>(data: &[u8]) -> Option<Vec<Section>>
where
    Mach: MachHeader<Endian = Endianness>,
{
    let header: &Mach = data.read_at(0).ok()?;
    let endian = header.endian().ok()?;
    let wide = header.is_type_64();
    let mut cursor = mem::size_of::<Mach>();
    let mut sections = Vec::new();
    for _ in 0..header.ncmds(endian) {
        if cursor.checked_add(8)? > data.len() {
            return None;
        }
        let mut command_bytes = Bytes(data.get(cursor..)?);
        let command: &object::macho::LoadCommand<Endianness> = command_bytes.read().ok()?;
        let command_kind = command.cmd.get(endian);
        let size = command.cmdsize.get(endian) as usize;
        let end = cursor.checked_add(size)?;
        if size < 8 || end > data.len() {
            return None;
        }
        let is_segment = if wide {
            command_kind == object::macho::LC_SEGMENT_64
        } else {
            command_kind == object::macho::LC_SEGMENT
        };
        if is_segment {
            let segment_size = mem::size_of::<Mach::Segment>();
            if size < segment_size {
                return None;
            }
            let mut segment_bytes = Bytes(data.get(cursor..end)?);
            let segment: &Mach::Segment = segment_bytes.read().ok()?;
            // PAGEZERO and LINKEDIT normally have no section records.
            if segment.nsects(endian) == 0 {
                cursor = end;
                continue;
            }
            for section in segment.sections(endian, segment_bytes.0).ok()? {
                let name = c_name(section.name());
                let segment_name = c_name(section.segment_name());
                let section_bytes_len: u64 = section.size(endian).into();
                if name.is_empty() || section_bytes_len == 0 {
                    continue;
                }
                let file_range = section.file_range(endian);
                let nobits = file_range.is_none();
                if let Some((offset, range_size)) = file_range {
                    if offset.checked_add(range_size)? > data.len() as u64 {
                        return None;
                    }
                }
                sections.push(Section {
                    name: if segment_name.is_empty() {
                        name
                    } else {
                        format!("{segment_name},{name}")
                    },
                    size: section_bytes_len,
                    nobits,
                });
            }
        }
        cursor = end;
    }
    Some(sections)
}

fn pe_sections(data: &[u8]) -> Option<Vec<Section>> {
    let dos_header = object::pe::ImageDosHeader::parse(data).ok()?;
    let nt = u64::from(dos_header.nt_headers_offset());
    let signature = data.read_bytes_at(nt, 4).ok()?;
    if signature != object::pe::IMAGE_NT_SIGNATURE.to_le_bytes().as_slice() {
        return None;
    }
    let mut offset = nt.checked_add(4)?;
    let file_header =
        <object::pe::ImageFileHeader as object::read::coff::CoffHeader>::parse(data, &mut offset)
            .ok()?;
    let table = object::read::pe::SectionTable::parse(file_header, data, offset).ok()?;
    let mut sections = Vec::new();
    for (index, section) in table.iter().enumerate() {
        let raw_size = u64::from(section.size_of_raw_data.get(LE));
        let raw_offset = u64::from(section.pointer_to_raw_data.get(LE));
        let virtual_size = u64::from(section.virtual_size.get(LE));
        let size = if raw_size > 0 { raw_size } else { virtual_size };
        if size == 0 {
            continue;
        }
        let nobits = raw_size == 0;
        if !nobits && raw_offset.checked_add(raw_size)? > data.len() as u64 {
            return None;
        }
        let name = c_name(section.raw_name());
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

    fn synthetic_elf32() -> Vec<u8> {
        let names = b"\0.text\0.shstrtab\0";
        let mut data = vec![0u8; 0x100 + names.len()];
        data[..4].copy_from_slice(b"\x7fELF");
        data[4] = 1;
        data[5] = 1;
        data[6] = 1;
        push_u32(&mut data, 0x20, 52, true);
        push_u16(&mut data, 0x2e, 40, true);
        push_u16(&mut data, 0x30, 3, true);
        push_u16(&mut data, 0x32, 2, true);
        let sections = [
            (0usize, 0u32, 0u32, 0u32),
            (1, 1, 0x20, 0x10),
            (7, 3, names.len() as u32, 0x100),
        ];
        for (index, (name, kind, size, offset)) in sections.into_iter().enumerate() {
            let at = 52 + index * 40;
            push_u32(&mut data, at, name as u32, true);
            push_u32(&mut data, at + 4, kind, true);
            push_u32(&mut data, at + 16, offset, true);
            push_u32(&mut data, at + 20, size, true);
        }
        data[0x100..].copy_from_slice(names);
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
    fn el32_section_names_sizes_and_nobits() {
        let sections = elf_sections(&synthetic_elf32()).unwrap();
        assert_eq!(
            sections,
            vec![
                Section {
                    name: ".text".into(),
                    size: 0x20,
                    nobits: false,
                },
                Section {
                    name: ".shstrtab".into(),
                    size: 17,
                    nobits: false,
                },
            ]
        );
    }

    #[test]
    fn elf_without_shstrtab_uses_placeholders() {
        let mut data = synthetic_elf64();
        push_u16(&mut data, 0x3e, 0, true);
        let names: Vec<_> = elf_sections(&data)
            .unwrap()
            .into_iter()
            .map(|section| section.name)
            .collect();
        assert_eq!(names, ["<section 1>", "<section 2>", "<section 3>"]);
    }

    #[test]
    fn malformed_elf_is_ignored() {
        assert!(elf_sections(b"\x7fELF").is_none());
        let mut data = synthetic_elf64();
        push_u64(&mut data, 0x28, u64::MAX - 63, true);
        assert!(elf_sections(&data).is_none());
    }

    fn synthetic_macho64() -> Vec<u8> {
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
        data
    }

    #[test]
    fn macho_empty_segment_before_text() {
        let mut data = synthetic_macho64();
        data.splice(32..32, [0; 72]);
        push_u32(&mut data, 16, 2, true);
        push_u32(&mut data, 32, 0x19, true);
        push_u32(&mut data, 36, 72, true);
        assert_eq!(macho_sections(&data).unwrap().len(), 2);
    }

    #[test]
    fn macho_sections_and_zerofill() {
        let sections = macho_sections(&synthetic_macho64()).unwrap();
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
    fn macho_truncated_section_data_is_ignored() {
        let mut data = synthetic_macho64();
        push_u32(&mut data, 32 + 72 + 48, 0x1f0, true);
        assert!(macho_sections(&data).is_none());
    }

    #[test]
    fn macho32_sections_are_read() {
        let mut data = vec![0u8; 0x100];
        push_u32(&mut data, 0, 0xfeedface, true);
        push_u32(&mut data, 16, 1, true);
        let command = 28usize;
        push_u32(&mut data, command, 0x1, true);
        push_u32(&mut data, command + 4, 56 + 68, true);
        data[command + 8..command + 14].copy_from_slice(b"__TEXT");
        push_u32(&mut data, command + 48, 1, true);
        let text = command + 56;
        data[text..text + 6].copy_from_slice(b"__text");
        data[text + 16..text + 22].copy_from_slice(b"__TEXT");
        push_u32(&mut data, text + 36, 0x40, true);
        push_u32(&mut data, text + 40, 0x20, true);
        push_u32(&mut data, text + 56, 0x80000400, true);
        assert_eq!(
            macho_sections(&data).unwrap(),
            vec![Section {
                name: "__TEXT,__text".into(),
                size: 0x40,
                nobits: false,
            }]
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
        push_u32(&mut data, table + 20, 0x401, true);
        assert!(pe_sections(&data).is_none());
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
