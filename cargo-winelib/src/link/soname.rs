//! Give the executable a private, page-aligned SONAME slot. GNU ld includes
//! the extra bytes from name.ld in .dynstr but not in DT_STRSZ. Redirect
//! DT_SONAME and extend DT_STRSZ without moving sections or rewriting symbols.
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
    fs::write(dir.join("slot.s"), ".section .winelib_name,\"a\"\n.balign 4096\n.asciz \"Winelib-application-name\"\n.org 8192\n")?;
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
