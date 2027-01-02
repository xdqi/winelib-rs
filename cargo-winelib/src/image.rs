//! Validate linked images without loading application code in the build process.
use crate::{check as run, output, selection::Selection, Result};
use std::{fmt::Write as _, fs, io::Read, path::Path, process::Command};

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
        || !matches!(half(elf, 18), 62 | 183)
        || word(elf, 20) != 1
        || half(elf, 52) != 64
        || half(elf, 54) != 56
        || half(elf, 56) == 0xffff
    {
        return Err("expected a linked 64-bit ELF image".into());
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

struct MachSegment {
    name: String,
    vmaddr: u64,
    vmsize: u64,
    vm_end: u64,
    filesize: u64,
    initprot: u32,
}

fn validate_macho(file: &Path, selection: Selection, single: bool) -> Result<()> {
    if selection.target == "i386" {
        return Err("i386 Mach-O images are not supported".into());
    }
    let macho = fs::read(file)?;
    if macho.len() < 32
        || word(&macho, 0) != 0xfeed_facf
        || word(&macho, 4) != 0x0100_0007
        || word(&macho, 12) != if single { 2 } else { 6 }
    {
        return Err(format!(
            "expected a matching x86-64 Mach-O image: {}",
            file.display()
        )
        .into());
    }
    if single && (word(&macho, 24) & 0x0020_0000) != 0 {
        return Err(format!(
            "Mach-O executable unexpectedly has MH_PIE set: {}",
            file.display()
        )
        .into());
    }
    let ncmds = word(&macho, 16) as usize;
    let sizeofcmds = u64::from(word(&macho, 20));
    let cmds = range(&macho, 32, sizeofcmds)?;

    let mut off = 0usize;
    let mut segs = Vec::new();
    for _ in 0..ncmds {
        if cmds.len() - off < 8 {
            return Err("truncated Mach-O load command".into());
        }
        let cmd = word(cmds, off);
        let cmdsize = word(cmds, off + 4) as usize;
        if cmdsize < 8 || !cmdsize.is_multiple_of(4) || cmdsize > cmds.len() - off {
            return Err("malformed Mach-O load command".into());
        }
        let lc = &cmds[off..off + cmdsize];
        off += cmdsize;
        if cmd == 0x19 {
            if cmdsize < 72 {
                return Err("truncated Mach-O LC_SEGMENT_64".into());
            }
            let nsects = word(lc, 64) as usize;
            if nsects
                .checked_mul(80)
                .and_then(|bytes| bytes.checked_add(72))
                != Some(cmdsize)
            {
                return Err("malformed Mach-O segment section table".into());
            }
            let name_bytes = &lc[8..24];
            let name_len = name_bytes.iter().position(|&b| b == 0).unwrap_or(16);
            let name = std::str::from_utf8(&name_bytes[..name_len])
                .map_err(|_| "non-UTF8 Mach-O segment name")?
                .to_owned();
            let vmaddr = wide(lc, 24);
            let vmsize = wide(lc, 32);
            let fileoff = wide(lc, 40);
            let filesize = wide(lc, 48);
            let initprot = word(lc, 60);
            let vm_end = vmaddr
                .checked_add(vmsize)
                .ok_or("Mach-O segment address overflow")?;
            if (vmsize == 0 && filesize != 0) || filesize > vmsize {
                return Err(format!("invalid Mach-O segment {name} sizes").into());
            }
            range(&macho, fileoff, filesize)?;
            if initprot & 6 == 6 {
                return Err(format!("Mach-O segment {name} is W+X").into());
            }
            segs.push(MachSegment {
                name,
                vmaddr,
                vmsize,
                vm_end,
                filesize,
                initprot,
            });
        }
    }
    if off != cmds.len() {
        return Err("trailing bytes in Mach-O load commands".into());
    }

    let is_reserved_name = |name: &str| {
        matches!(
            name,
            "__PAGEZERO" | "WINE_RESERVE" | "WINE_RES_LO" | "WINE_RES_HI" | "WINE_TOP_DOWN"
        )
    };
    let mut reserved = Vec::new();
    let mut real = Vec::new();
    for seg in &segs {
        if is_reserved_name(&seg.name) {
            if seg.filesize != 0 {
                return Err(format!(
                    "Mach-O reservation segment {} must have filesize 0",
                    seg.name
                )
                .into());
            }
            if seg.name == "__PAGEZERO" && (seg.vmaddr != 0 || seg.initprot != 0) {
                return Err("invalid Mach-O __PAGEZERO segment".into());
            }
            reserved.push(seg);
        } else {
            real.push(seg);
        }
    }

    selection.check_symbols(file, !single && selection.has_wow64(), true)?;

    let require_seg = |list: &[&MachSegment], name: &str, vmaddr: u64, vmsize: u64| -> Result<()> {
        let mut matches = list.iter().filter(|s| s.name == name);
        let seg = matches
            .next()
            .ok_or_else(|| format!("missing Mach-O segment {name}"))?;
        if matches.next().is_some() || seg.vmaddr != vmaddr || seg.vmsize != vmsize {
            return Err(format!(
                "Mach-O segment {name} mismatch: expected {vmaddr:#x}+{vmsize:#x}, got {:#x}+{:#x}",
                seg.vmaddr, seg.vmsize
            )
            .into());
        }
        Ok(())
    };

    if let Some(base) = selection.base() {
        if !single {
            return Err("constrained Mach-O images require --single-file".into());
        }
        let ceiling = if selection.memory == "low31" {
            1u64 << 31
        } else {
            1u64 << 32
        };
        let window_end = base + 0x0700_0000;
        let text = real
            .iter()
            .find(|s| s.name == "__TEXT")
            .ok_or("missing Mach-O __TEXT segment")?;
        if text.vmaddr != base || text.vmsize == 0 {
            return Err(format!(
                "Mach-O __TEXT at {:#x} does not match requested base {base:#x}",
                text.vmaddr
            )
            .into());
        }
        for seg in &real {
            if seg.vmsize == 0
                || seg.vmaddr < base
                || seg.vm_end > ceiling
                || seg.vm_end > window_end
            {
                return Err(format!(
                    "Mach-O segment {} ({:#x}..{:#x}) outside constrained window {base:#x}..{:#x}",
                    seg.name,
                    seg.vmaddr,
                    seg.vm_end,
                    ceiling.min(window_end)
                )
                .into());
            }
        }
        if reserved.iter().any(|s| s.name == "WINE_RESERVE") {
            return Err("unexpected WINE_RESERVE in constrained Mach-O image".into());
        }
        require_seg(&reserved, "__PAGEZERO", 0, 0x1000)?;
        require_seg(&reserved, "WINE_RES_LO", 0x1000, base - 0x1000)?;
        require_seg(
            &reserved,
            "WINE_RES_HI",
            window_end,
            0x2_0000_0000 - window_end,
        )?;
        require_seg(&reserved, "WINE_TOP_DOWN", 0x7ff0_0000_0000, 0x01ff_0000)?;
    } else if single {
        let text = real
            .iter()
            .find(|s| s.name == "__TEXT")
            .ok_or("missing Mach-O __TEXT segment")?;
        if text.vmaddr != 0x2_0000_0000 || text.vmsize == 0 {
            return Err(format!(
                "Mach-O __TEXT at {:#x} does not match expected mixed base 0x200000000",
                text.vmaddr
            )
            .into());
        }
        for seg in &real {
            if seg.vmsize == 0 || seg.vmaddr < 0x2_0000_0000 || seg.vm_end > 0x7ff0_0000_0000 {
                return Err(format!(
                    "Mach-O segment {} ({:#x}..{:#x}) overlaps Wine reservation ranges",
                    seg.name, seg.vmaddr, seg.vm_end
                )
                .into());
            }
        }
        if reserved
            .iter()
            .any(|s| matches!(s.name.as_str(), "WINE_RES_LO" | "WINE_RES_HI"))
        {
            return Err("unexpected constrained reservation segment in mixed Mach-O image".into());
        }
        require_seg(&reserved, "__PAGEZERO", 0, 0x1000)?;
        require_seg(&reserved, "WINE_RESERVE", 0x1000, 0x1_ffff_f000)?;
        require_seg(&reserved, "WINE_TOP_DOWN", 0x7ff0_0000_0000, 0x01ff_0000)?;
    } else if real.is_empty() || !reserved.is_empty() {
        return Err(format!("invalid Mach-O dynamic library layout: {}", file.display()).into());
    }
    Ok(())
}

fn validate(file: &Path, selection: Selection, single: bool) -> Result<()> {
    let mut header = [0; 64];
    fs::File::open(file)?.read_exact(&mut header)?;
    if header[..4] == [0xcf, 0xfa, 0xed, 0xfe] {
        return validate_macho(file, selection, single);
    }
    let (class, machine) = match selection.arch() {
        winelib_bindgen::Target::I386 => (1, 3),
        winelib_bindgen::Target::X86_64 => (2, 62),
        winelib_bindgen::Target::Aarch64 => (2, 183),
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
    selection.check_symbols(
        file,
        !single && (selection.has_wow64() || selection.is_pe64()),
        true,
    )?;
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
pub fn launcher(stage: &Path, app: &Path, exe: &str, selection: Selection) -> Result<()> {
    let base = selection.base().ok_or("expected a constrained image")?;
    let wow64 = selection.target == "wow64";
    let dual = selection.is_dual();
    let arm64 = selection.is_linux_arm64();
    let arm64_dual = selection.is_arm64_dual();
    let arm64_pe64 = selection.is_arm64_pe64();
    let paired_launch = wow64 || arm64_pe64;
    let unix_dir = selection.unix_arch_dir();
    // launch.c resolves the runtime ntdll.so itself; no Wine path is baked in.
    let mut config = format!(
        "#define IMAGE_BASE {base:#x}UL\n#define IMAGE_LIMIT {:#x}UL\n#define WOW64 {}\n#define PAIRED_LAUNCH {}\n#define UNIX_ARCH_DIR {}\n",
        if selection.memory == "low31" {
            0x7fff_ffffu64
        } else {
            0xffff_ffff
        },
        u8::from(wow64),
        u8::from(paired_launch),
        c_string(unix_dir.as_bytes()),
    );
    if arm64 {
        config.push_str("#define WINELIB_NO_NATIVE_SPEC 1\n");
    }
    if dual {
        config.push_str("#define DUAL 1\n");
        if arm64_dual {
            config.push_str("#define DUAL_ARM64 1\n");
            writeln!(
                config,
                "#define BRIDGE_LINK_NAME {}",
                c_string(b"winelib_bridge_ec.so")
            )?;
            writeln!(
                config,
                "#define BRIDGE_LINK_TARGET {}",
                c_string(b"winelib_bridge.so")
            )?;
        } else {
            writeln!(
                config,
                "#define BRIDGE_LINK_NAME {}",
                c_string(b"winelib_bridge.so")
            )?;
            writeln!(
                config,
                "#define BRIDGE_LINK_TARGET {}",
                c_string(format!("../{exe}.so").as_bytes())
            )?;
        }
    }
    let mut files = vec![format!("{exe}.so")];
    // The emitted spec reserves padding in .init for a synthetic PE header.
    // Only Wine may replace that particular 64 KiB-aligned header page.
    let mut pe_header = 0;
    if !wow64 && !arm64 {
        let symbols = output(
            Command::new(selection.host_nm())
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
    if paired_launch || arm64_dual {
        files[0] = format!("{unix_dir}/winelib_bridge.so");
    }
    let collect_extra = |subdir: &str, skip_exe: bool| -> Result<Vec<String>> {
        let dir = app.join(subdir);
        let mut extra = Vec::new();
        if dir.is_dir() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                if skip_exe && entry.file_name() == exe {
                    continue;
                }
                extra.push(format!(
                    "{subdir}/{}",
                    entry.file_name().to_str().ok_or("invalid DLL filename")?
                ));
            }
        }
        extra.sort();
        Ok(extra)
    };
    if arm64_dual {
        // Indices 1, 2, 3 match winelib_dual_select return codes (Win64, WoW64, AArch64).
        files.push(format!("x86_64-windows/{exe}"));
        files.push(format!("i386-windows/{exe}"));
        files.push(format!("aarch64-windows/{exe}"));
        for subdir in ["x86_64-windows", "i386-windows", "aarch64-windows"] {
            files.extend(collect_extra(subdir, true)?);
        }
    } else if arm64_pe64 {
        let subdir = if selection.target == "aarch64" {
            "aarch64-windows"
        } else {
            "x86_64-windows"
        };
        files.push(format!("{subdir}/{exe}"));
        files.extend(collect_extra(subdir, true)?);
        if selection.target == "x86_64" {
            files.extend(collect_extra("aarch64-windows", false)?);
        }
    } else if wow64 || dual {
        files.push(format!("i386-windows/{exe}"));
        files.extend(collect_extra("i386-windows", true)?);
        if dual {
            files.extend(collect_extra("x86_64-windows", false)?);
        }
    }
    write_config(stage, app, config, files, false)?;
    fs::write(stage.join("launch.c"), include_str!("launch.c"))?;
    fs::write(stage.join("ntdll.h"), include_str!("ntdll.h"))?;
    let mut cc = Command::new(selection.host_cc());
    cc.current_dir(stage);
    if arm64 {
        cc.arg("-DWINELIB_BUILTIN_SHA256");
    } else {
        cc.arg("-m64");
    }
    cc.args([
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
    ]);
    if !arm64 {
        cc.arg("-lcrypto");
    }
    run(cc
        .arg("-o")
        .arg(app.join(if paired_launch || dual { "launch" } else { exe })))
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
        #[cfg(target_os = "macos")]
        let digest = output(
            Command::new("shasum")
                .args(["-a", "256"])
                .arg(app.join(&file)),
        )?;
        #[cfg(not(target_os = "macos"))]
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
    for subdir in ["i386-windows", "x86_64-windows", "aarch64-windows"] {
        let dir = app.join(subdir);
        if dir.is_dir() {
            for entry in fs::read_dir(&dir)? {
                files.push(format!(
                    "{subdir}/{}",
                    entry?.file_name().to_str().ok_or("invalid DLL name")?
                ));
            }
        }
    }
    files.sort();
    let mut config = format!(
        "#define SINGLE_ELF 1\n#define IMAGE_BASE {base:#x}UL\n#define IMAGE_LIMIT {:#x}UL\n#define WOW64 {}\n",
        if selection.memory == "low31" { 0x7fff_ffffu64 } else { 0xffff_ffff },
        u8::from(selection.target == "wow64")
    );
    if selection.is_linux_arm64() {
        config.push_str("#define WINELIB_NO_NATIVE_SPEC 1\n");
    }
    if selection.is_dual() {
        config.push_str("#define DUAL 1\n");
        if selection.is_arm64_dual() {
            config.push_str("#define DUAL_ARM64 1\n");
        }
    }
    write_config(stage, &app, config, files, true)?;
    fs::write(stage.join("verify.c"), include_str!("launch.c"))?;
    Ok(())
}
