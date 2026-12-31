//! Validate linked images without loading application code in the build process.
use crate::{check as run, output, selection::Selection, wine::Wine, Result};
use std::{fmt::Write as _, fs, io::Read, os::unix::ffi::OsStrExt, path::Path, process::Command};

// Little-endian x86-64 DSOs, PIE and fixed-address executables. Check each table extent
// before indexing a fixed-size header; reject extended numbering.
pub(crate) fn half(h: &[u8], at: usize) -> usize {
    u16::from_le_bytes(h[at..at + 2].try_into().unwrap()) as usize
}
pub(crate) fn word(h: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(h[at..at + 4].try_into().unwrap())
}
pub(crate) fn wide(h: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(h[at..at + 8].try_into().unwrap())
}
pub(crate) fn range(data: &[u8], offset: u64, size: u64) -> Result<&[u8]> {
    let end = offset.checked_add(size).ok_or("ELF range overflow")?;
    data.get(usize::try_from(offset)?..usize::try_from(end)?)
        .ok_or_else(|| "truncated ELF range".into())
}
// The rtld maps complete pages (4 KiB on Linux x86-64). A later segment
// sharing a page can change both the contents and the effective protections.
pub(crate) fn loads(elf: &[u8]) -> Result<impl Iterator<Item = &[u8]>> {
    if elf.len() < 64
        || &elf[..7] != b"\x7fELF\x02\x01\x01"
        || !matches!(half(elf, 16), 2 | 3)
        || half(elf, 18) != 62
        || word(elf, 20) != 1
        || half(elf, 52) != 64
        || half(elf, 54) != 56
        || half(elf, 56) == 0xffff
    {
        return Err("expected a linked x86-64 ELF image".into());
    }
    let programs = range(elf, wide(elf, 32), (half(elf, 56) * 56) as u64)?;
    let (headers, _) = programs.as_chunks::<56>();
    let segments = || {
        headers
            .iter()
            .map(|ph| ph.as_slice())
            .filter(|ph| word(ph, 0) == 1)
    };
    let mut previous = None;
    for ph in segments() {
        let (offset, va, filesz, memsz, align) = (
            wide(ph, 8),
            wide(ph, 16),
            wide(ph, 32),
            wide(ph, 40),
            wide(ph, 48),
        );
        let end = va
            .checked_add(memsz)
            .ok_or("ELF PT_LOAD address overflow")?;
        if memsz == 0
            || filesz > memsz
            || !matches!(word(ph, 4) & 7, 4..=6)
            || (align > 1 && !align.is_power_of_two())
            || (offset ^ va) & (align.max(4096) - 1) != 0
            || previous.is_some_and(|last| (va >> 12) <= last)
        {
            return Err("malformed or overlapping ELF PT_LOAD".into());
        }
        range(elf, offset, filesz)?;
        previous = Some((end - 1) >> 12);
    }
    if previous.is_none() {
        return Err("ELF image has no load segments".into());
    }
    Ok(segments())
}

pub fn check(file: &Path, selection: Selection) -> Result<()> {
    validate(file, selection, false)
}

pub fn check_single(file: &Path, selection: Selection) -> Result<()> {
    validate(file, selection, true)
}

fn validate(file: &Path, selection: Selection, single: bool) -> Result<()> {
    let mut header = [0; 64];
    fs::File::open(file)?.read_exact(&mut header)?;
    let (class, machine) = if selection.target == "i386" {
        (1, 3)
    } else {
        (2, 62)
    };
    let kind = if single && selection.base().is_some() {
        2
    } else {
        3
    };
    if &header[..4] != b"\x7fELF"
        || header[4..7] != [class, 1, 1]
        || header[16..20] != [kind, 0, machine, 0]
        || (single
            && if class == 1 {
                word(&header, 24) == 0
            } else {
                wide(&header, 24) == 0
            })
    {
        return Err(format!("expected a matching ELF image: {}", file.display()).into());
    }
    selection.check_symbols(file, !single && selection.has_wow64(), true)?;
    if let Some(base) = selection.base() {
        // Ensure the linker actually honored the hint. The launcher and the
        // runtime must check again with the real bias and effective limit.
        let elf = fs::read(file)?;
        let ceiling = if selection.memory == "low31" {
            1 << 31
        } else {
            1 << 32
        };
        for (i, ph) in loads(&elf)?.enumerate() {
            let start = wide(ph, 16);
            let size = wide(ph, 40);
            if (i == 0 && start != base)
                || start < base
                || start >= ceiling
                || size > ceiling - start
            {
                return Err(format!("ELF PT_LOAD {start:#x}+{size:#x} outside requested image range {base:#x}..{ceiling:#x}").into());
            }
        }
    }
    Ok(())
}

pub(crate) fn c_string(bytes: &[u8]) -> String {
    let mut result = String::from("\"");
    for byte in bytes {
        write!(result, "\\x{byte:02x}").unwrap();
    }
    result.push('"');
    result
}

// Seal the staged files into this particular launcher. A digest detects stale
// or substituted components, not a malicious replacement of the whole bundle.
pub fn launcher(
    stage: &Path,
    app: &Path,
    exe: &str,
    selection: Selection,
    wine: &Wine,
) -> Result<()> {
    let base = selection.base().ok_or("expected a constrained image")?;
    let wow64 = selection.target == "wow64";
    let dual = selection.is_dual();
    let lib = wine.unix_libdir();
    let nt = lib.join("x86_64-unix/ntdll.so").canonicalize()?;
    if !nt.starts_with(&wine.root) || !nt.is_file() {
        return Err("expected x86_64-unix/ntdll.so from the selected Wine installation".into());
    }
    let mut config = format!(
        "#define IMAGE_BASE {base:#x}UL\n#define IMAGE_LIMIT {:#x}UL\n#define WOW64 {}\n#define DEFAULT_NTDLL {}\n",
        if selection.memory == "low31" { 0x7fff_ffffu64 } else { 0xffff_ffff },
        u8::from(wow64), c_string(nt.as_os_str().as_bytes())
    );
    if dual {
        writeln!(
            config,
            "#define DUAL 1\n#define BRIDGE_LINK_TARGET {}",
            c_string(format!("../{exe}.so").as_bytes())
        )?;
    }
    let mut files = vec![format!("{exe}.so")];
    // Native winebuild reserves padding in .init for a synthetic PE header.
    // Only Wine may replace that particular 64 KiB-aligned header page.
    let mut pe_header = 0;
    if !wow64 {
        let symbols = output(
            Command::new("nm")
                .arg("--defined-only")
                .arg(app.join(&files[0])),
        )?;
        for line in std::str::from_utf8(&symbols)?.lines() {
            if let Some(value) = line
                .strip_suffix(" t __wine_spec_pe_header")
                .or_else(|| line.strip_suffix(" T __wine_spec_pe_header"))
            {
                pe_header = u64::from_str_radix(value, 16)?
                    .checked_next_multiple_of(65536)
                    .ok_or("invalid native PE header reservation")?;
            }
        }
        if pe_header == 0 {
            return Err("missing native PE header symbol __wine_spec_pe_header".into());
        }
    }
    writeln!(config, "#define NATIVE_PE_HEADER {pe_header:#x}UL")?;
    if wow64 {
        files[0] = "x86_64-unix/winelib_bridge.so".into();
    }
    if wow64 || dual {
        files.push(format!("i386-windows/{exe}"));
        let mut extra = Vec::new();
        for entry in fs::read_dir(app.join("i386-windows"))? {
            let entry = entry?;
            if entry.file_name() != exe {
                extra.push(format!(
                    "i386-windows/{}",
                    entry.file_name().to_str().ok_or("invalid DLL filename")?
                ));
            }
        }
        extra.sort();
        files.extend(extra);
    }
    write_config(stage, app, config, files, false)?;
    fs::write(stage.join("launch.c"), include_str!("launch.c"))?;
    run(Command::new("cc")
        .current_dir(stage)
        .args([
            "-m64",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-fPIE",
            "-pie",
            "-Wl,--export-dynamic-symbol=winelib_verify_image_v3",
            "launch.c",
            "-ldl",
            "-lcrypto",
            "-o",
        ])
        .arg(app.join(if wow64 || dual { "launch" } else { exe })))
}

fn write_config(
    stage: &Path,
    app: &Path,
    mut config: String,
    files: Vec<String>,
    single: bool,
) -> Result<()> {
    config.push_str("static struct artifact files[] = {\n");
    if single {
        config.push_str("    { .name = NULL },\n");
    }
    for file in files {
        let digest = output(Command::new("sha256sum").arg("--zero").arg(app.join(&file)))?;
        let hex = digest.get(..64).ok_or("missing SHA-256 digest")?;
        let (pairs, _) = hex.as_chunks::<2>();
        let digest = pairs
            .iter()
            .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
            .collect::<Result<Vec<u8>>>()?;
        writeln!(
            config,
            "    {{ .name = {}, .digest = {} }},",
            c_string(file.as_bytes()),
            c_string(&digest)
        )?;
    }
    config.push_str("};\n");
    fs::write(stage.join("launch.h"), config)?;
    Ok(())
}

/// For a constrained executable the main ELF is its own verifier. Pin its
/// identity at entry; build-time digests are only needed for external DLLs.
pub fn single_verifier(stage: &Path, selection: Selection) -> Result<()> {
    let base = selection.base().ok_or("expected a constrained image")?;
    let app = stage.join("app");
    let mut files = Vec::new();
    if app.join("i386-windows").is_dir() {
        for entry in fs::read_dir(app.join("i386-windows"))? {
            files.push(format!(
                "i386-windows/{}",
                entry?.file_name().to_str().ok_or("invalid DLL name")?
            ));
        }
        files.sort();
    }
    let mut config = format!(
        "#define SINGLE_ELF 1\n#define IMAGE_BASE {base:#x}UL\n#define IMAGE_LIMIT {:#x}UL\n#define WOW64 {}\n",
        if selection.memory == "low31" { 0x7fff_ffffu64 } else { 0xffff_ffff },
        u8::from(selection.target == "wow64")
    );
    if selection.is_dual() {
        config.push_str("#define DUAL 1\n");
    }
    write_config(stage, &app, config, files, true)?;
    fs::write(stage.join("verify.c"), include_str!("launch.c"))?;
    Ok(())
}
