//! Give the executable a private, page-aligned SONAME slot. GNU ld includes
//! the extra bytes from name.ld in .dynstr but not in DT_STRSZ. Redirect
//! DT_SONAME and extend DT_STRSZ without moving sections or rewriting symbols.
//!
//! The same file also carries the constructor deferral: the module's own
//! DT_INIT, DT_INIT_ARRAY and DT_INIT_ARRAYSZ are renamed in place to tags
//! glibc ignores, and crt.c runs them from the Win32 entry point instead.
use super::{Result, Target};
use crate::image::{half, range, wide, word};
use std::{fs, path::Path};

pub(crate) const PLACEHOLDER: &str = "placeholder-winelib";
const SLOT_SIZE: usize = 8192;
const MARKER: &[u8] = b"Winelib-application-name";

pub(crate) fn finish(file: &Path, target: Target) -> Result<()> {
    let mut elf = fs::read(file)?;
    patch(&mut elf, target)?;
    fs::write(file, elf)?;
    Ok(())
}

fn patch(elf: &mut [u8], target: Target) -> Result<()> {
    let (class, machine, width, sh_size) = match target {
        Target::I386 => (1, 3, 4, 40),
        Target::X86_64 => (2, 62, 8, 64),
        Target::Aarch64 => return Err("aarch64 does not use native SONAME patching".into()),
    };
    let header = range(elf, 0, 64)?;
    if &header[..4] != b"\x7fELF"
        || header[4..7] != [class, 1, 1]
        || !matches!(half(header, 16), 2 | 3)
        || half(header, 18) != machine
    {
        return Err("expected a matching native ELF executable".into());
    }
    let number = |bytes: &[u8], at| match target {
        Target::I386 => u64::from(word(bytes, at)),
        Target::X86_64 => wide(bytes, at),
        Target::Aarch64 => unreachable!(),
    };
    // e_entry, e_phoff and e_shoff are the only variable-width fields
    // in the ELF header. The section table starts with two u32 fields,
    // then sh_flags, sh_addr, sh_offset and sh_size of the target width.
    let sh_offset = number(header, 24 + 2 * width);
    let sh_count = half(header, 36 + 3 * width);
    if half(header, 34 + 3 * width) != sh_size || sh_count == 0 {
        return Err("unsupported ELF section table".into());
    }
    let table = range(elf, sh_offset, (sh_size * sh_count) as u64)?;
    let mut sections = table.chunks_exact(sh_size);
    let dynamic = sections
        .clone()
        .find(|sh| word(sh, 4) == 6) // SHT_DYNAMIC
        .ok_or("missing ELF dynamic section")?;
    let strings = sections
        .nth(word(dynamic, 8 + 4 * width) as usize) // sh_link
        .filter(|sh| word(sh, 4) == 3 && number(sh, 8) == 2) // SHT_STRTAB, SHF_ALLOC only
        .ok_or("missing read-only dynamic string table")?;
    let offset = |sh: &[u8]| number(sh, 8 + 2 * width);
    let size = |sh: &[u8]| number(sh, 8 + 3 * width);
    let addr = number(strings, 8 + width);
    let names = range(elf, offset(strings), size(strings))?;
    let slot = names
        .len()
        .checked_sub(SLOT_SIZE)
        .ok_or("missing SONAME slot")?;
    let reserved = &names[slot..];
    if addr.checked_add(slot as u64).is_none_or(|v| v % 4096 != 0)
        || !reserved.starts_with(MARKER)
        || reserved[MARKER.len()..].iter().any(|&b| b != 0)
    {
        return Err("invalid native SONAME reservation".into());
    }

    let start = offset(dynamic);
    let bytes = range(elf, start, size(dynamic))?;
    let stride = 2 * width;
    if number(dynamic, 16 + 5 * width) != stride as u64 || !bytes.len().is_multiple_of(stride) {
        return Err("malformed ELF dynamic section".into());
    }
    let end = bytes
        .chunks_exact(stride)
        .position(|row| number(row, 0) == 0)
        .ok_or("unterminated ELF dynamic section")?;
    let entry = |tag| -> Result<(usize, u64)> {
        let mut matches = bytes
            .chunks_exact(stride)
            .take(end)
            .enumerate()
            .filter(|(_, row)| number(row, 0) == tag);
        let (i, row) = matches
            .next()
            .ok_or_else(|| format!("missing ELF dynamic tag {tag}"))?;
        if matches.next().is_some() {
            return Err(format!("duplicate ELF dynamic tag {tag}").into());
        }
        Ok((start as usize + i * stride + width, number(row, width)))
    };
    let (_, table_addr) = entry(5)?; // DT_STRTAB
    let (len_at, len) = entry(10)?; // DT_STRSZ
    let (name_at, name) = entry(14)?; // DT_SONAME
    if table_addr != addr
        || len > slot as u64
        || name >= len
        || !names[name as usize..len as usize]
            .strip_prefix(PLACEHOLDER.as_bytes())
            .is_some_and(|rest| rest.starts_with(&[0]))
    {
        return Err("unexpected ELF string table or SONAME".into());
    }
    let new_len = names.len() as u64;
    elf[len_at..len_at + width].copy_from_slice(&new_len.to_le_bytes()[..width]);
    elf[name_at..name_at + width].copy_from_slice(&(slot as u64).to_le_bytes()[..width]);
    Ok(())
}

/// Private dynamic tags that glibc leaves alone; crt.c recognizes them.
const DEFERRED_INIT: u64 = 0x6000_9996;
const DEFERRED_INIT_ARRAY: u64 = 0x6000_9994;
const DEFERRED_INIT_ARRAYSZ: u64 = 0x6000_9995;

pub(crate) fn fixup_ctors(file: &Path, target: Target) -> Result<()> {
    let mut elf = fs::read(file)?;
    patch_ctors(&mut elf, target)?;
    fs::write(file, elf)?;
    Ok(())
}

fn patch_ctors(elf: &mut [u8], target: Target) -> Result<()> {
    let (class, machine, width, phentsize, phentsize_at, phnum_at) = match target {
        Target::I386 => (1, 3, 4, 32, 42, 44),
        Target::X86_64 => (2, 62, 8, 56, 54, 56),
        Target::Aarch64 => return Err("aarch64 does not use native constructor patching".into()),
    };
    // p_type, then p_flags (64-bit only), then p_offset; p_filesz follows
    // p_vaddr and p_paddr.
    let (offset_at, size_at) = match target {
        Target::I386 => (4, 16),
        Target::X86_64 => (8, 32),
        Target::Aarch64 => unreachable!(),
    };
    let header = range(elf, 0, 64)?;
    if &header[..4] != b"\x7fELF"
        || header[4..7] != [class, 1, 1]
        || !matches!(half(header, 16), 2 | 3)
        || half(header, 18) != machine
        || half(header, phentsize_at) != phentsize
    {
        return Err("expected a matching native ELF shared object".into());
    }
    let number = |bytes: &[u8], at| match target {
        Target::I386 => u64::from(word(bytes, at)),
        Target::X86_64 => wide(bytes, at),
        Target::Aarch64 => unreachable!(),
    };
    let count = half(header, phnum_at);
    let table = range(elf, number(header, 24 + width), (phentsize * count) as u64)?;
    let dynamic = table
        .chunks_exact(phentsize)
        .find(|ph| word(ph, 0) == 2) // PT_DYNAMIC
        .ok_or("missing PT_DYNAMIC segment")?;
    let start = usize::try_from(number(dynamic, offset_at))?;
    let stride = 2 * width;
    let bytes = range(elf, number(dynamic, offset_at), number(dynamic, size_at))?;
    if !bytes.len().is_multiple_of(stride) {
        return Err("malformed ELF dynamic table".into());
    }
    let end = bytes
        .chunks_exact(stride)
        .position(|row| number(row, 0) == 0)
        .ok_or("unterminated ELF dynamic table")?;
    let deferred: Vec<(usize, u64)> = bytes[..end * stride]
        .chunks_exact(stride)
        .enumerate()
        .filter_map(|(i, row)| {
            match number(row, 0) {
                12 => Some(DEFERRED_INIT),
                25 => Some(DEFERRED_INIT_ARRAY),
                27 => Some(DEFERRED_INIT_ARRAYSZ),
                _ => None,
            }
            .map(|tag| (start + i * stride, tag))
        })
        .collect();
    for (at, tag) in deferred {
        elf[at..at + width].copy_from_slice(&tag.to_le_bytes()[..width]);
    }
    Ok(())
}

#[test]
#[ignore = "requires GNU binutils with i386 and x86-64 support"]
fn reserve_only_the_dedicated_pages() -> Result<()> {
    use crate::{check, output};
    use std::{
        env,
        process::{self, Command},
    };

    // Link without a libc or an i686 Rust toolchain. Exercise GNU ld's
    // actual section layout, not another copy of the ELF offset arithmetic.
    let dir = env::temp_dir().join(format!("winelib-soname-{}", process::id()));
    fs::create_dir(&dir)?;
    fs::write(dir.join("name.ld"), include_str!("name.ld"))?;
    fs::write(
        dir.join("slot.s"),
        ".section .winelib_name,\"a\"\n.balign 4096\n.asciz \"Winelib-application-name\"\n.org 8192\n",
    )?;
    for (target, mode, emulation) in [
        (Target::I386, "--32", "elf_i386"),
        (Target::X86_64, "--64", "elf_x86_64"),
    ] {
        check(
            Command::new("as")
                .current_dir(&dir)
                .args([mode, "-o", "slot.o", "slot.s"]),
        )?;
        check(Command::new("ld").current_dir(&dir).args([
            "-m",
            emulation,
            "-shared",
            "-T",
            "name.ld",
            "-soname",
            PLACEHOLDER,
            "-o",
            "test.elf",
            "slot.o",
        ]))?;
        let file = dir.join("test.elf");
        let mut elf = fs::read(&file)?;
        let at = elf.windows(MARKER.len()).position(|s| s == MARKER).unwrap();
        elf[at + SLOT_SIZE - 1] = 1;
        assert!(patch(&mut elf, target).is_err());
        finish(&file, target)?;
        let tags = output(Command::new("readelf").arg("-dW").arg(&file))?;
        assert!(String::from_utf8(tags)?.contains("[Winelib-application-name]"));
        assert!(finish(&file, target).is_err());
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // A minimal shared object: ELF header, one PT_DYNAMIC header, then the
    // given dynamic entries (values 0x1000 + index) and an optional DT_NULL.
    fn image(target: Target, tags: &[u64], terminated: bool) -> Vec<u8> {
        let (width, phentsize, phentsize_at, phnum_at, offset_at, size_at) = match target {
            Target::I386 => (4, 32, 42, 44, 4usize, 16usize),
            Target::X86_64 => (8, 56, 54, 56, 8, 32),
            Target::Aarch64 => unreachable!(),
        };
        let (class, machine) = match target {
            Target::I386 => (1u8, 3usize),
            Target::X86_64 => (2, 62),
            Target::Aarch64 => unreachable!(),
        };
        let stride = 2 * width;
        let mut elf = vec![0; 64 + phentsize + stride * (tags.len() + 1)];
        elf[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', class, 1, 1]);
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&(machine as u16).to_le_bytes());
        elf[24 + width..24 + 2 * width].copy_from_slice(&64u64.to_le_bytes()[..width]); // e_phoff
        elf[phentsize_at..phentsize_at + 2].copy_from_slice(&(phentsize as u16).to_le_bytes());
        elf[phnum_at..phnum_at + 2].copy_from_slice(&1u16.to_le_bytes());
        let ph = &mut elf[64..64 + phentsize];
        ph[..4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        let len = (stride * (tags.len() + usize::from(terminated))) as u64;
        ph[offset_at..offset_at + width]
            .copy_from_slice(&((64 + phentsize) as u64).to_le_bytes()[..width]);
        ph[size_at..size_at + width].copy_from_slice(&len.to_le_bytes()[..width]);
        let at = 64 + phentsize;
        for (i, tag) in tags.iter().chain(std::iter::once(&0)).enumerate() {
            let row = at + i * stride;
            elf[row..row + width].copy_from_slice(&tag.to_le_bytes()[..width]);
            elf[row + width..row + 2 * width]
                .copy_from_slice(&(0x1000 + i as u64).to_le_bytes()[..width]);
        }
        elf
    }

    fn tags(elf: &[u8], target: Target, count: usize) -> Vec<u64> {
        let (width, phentsize) = match target {
            Target::I386 => (4, 32),
            Target::X86_64 => (8, 56),
            Target::Aarch64 => unreachable!(),
        };
        let start = 64 + phentsize;
        let mut out = Vec::new();
        for i in 0..count {
            let row = start + i * 2 * width;
            let tag = match target {
                Target::I386 => u64::from(word(elf, row)),
                Target::X86_64 => wide(elf, row),
                Target::Aarch64 => unreachable!(),
            };
            let value = match target {
                Target::I386 => u64::from(word(elf, row + width)),
                Target::X86_64 => wide(elf, row + width),
                Target::Aarch64 => unreachable!(),
            };
            out.push(tag);
            assert_eq!(value, 0x1000 + i as u64, "values must not change");
        }
        out
    }

    #[test]
    fn elf64_defers_only_constructor_tags() -> Result<()> {
        let mut elf = image(Target::X86_64, &[1, 25, 27, 12, 5, 26, 28], true);
        patch_ctors(&mut elf, Target::X86_64)?;
        assert_eq!(
            tags(&elf, Target::X86_64, 8),
            [1, 0x6000_9994, 0x6000_9995, 0x6000_9996, 5, 26, 28, 0]
        );
        let once = elf.clone();
        patch_ctors(&mut elf, Target::X86_64)?;
        assert_eq!(elf, once, "idempotent");
        Ok(())
    }

    #[test]
    fn elf32_defers_only_constructor_tags() -> Result<()> {
        let mut elf = image(Target::I386, &[12, 1, 27, 25], true);
        patch_ctors(&mut elf, Target::I386)?;
        assert_eq!(
            tags(&elf, Target::I386, 5),
            [0x6000_9996, 1, 0x6000_9995, 0x6000_9994, 0]
        );
        Ok(())
    }

    #[test]
    fn malformed_tables_are_rejected() {
        assert!(patch_ctors(&mut image(Target::X86_64, &[25, 12], false), Target::X86_64).is_err());
        assert!(patch_ctors(&mut image(Target::I386, &[25, 12], false), Target::I386).is_err());
        // Truncated PT_DYNAMIC: p_filesz covers only part of an entry.
        let mut elf = image(Target::X86_64, &[25, 12], true);
        elf[64 + 32..64 + 40].copy_from_slice(&12u64.to_le_bytes());
        assert!(patch_ctors(&mut elf, Target::X86_64).is_err());
        // Wrong class and wrong machine for the target.
        assert!(patch_ctors(&mut image(Target::I386, &[12], true), Target::X86_64).is_err());
        let mut elf = image(Target::X86_64, &[12], true);
        elf[18..20].copy_from_slice(&3u16.to_le_bytes());
        assert!(patch_ctors(&mut elf, Target::X86_64).is_err());
        // An executable without PT_DYNAMIC.
        let mut elf = image(Target::X86_64, &[12], true);
        elf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        assert!(patch_ctors(&mut elf, Target::X86_64).is_err());
    }
}
