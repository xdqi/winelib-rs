//! Link the Rust staticlib twice: first discover callbacks, then embed the
//! matching PE and check the final ELF/Mach-O before publishing either artifact.
use super::{check, check_pe_exe, image, PeArch, Selection};
use crate::{manifest, Result};
use image::{half, range, word};
use std::{fs, path::Path, process::Command};

pub(super) fn package(
    stage: &Path,
    name: &str,
    archive: &Path,
    selection: Selection,
    mut guest: Command,
    pe_arch: PeArch,
) -> Result<()> {
    fs::write(stage.join("host.c"), include_str!("host.c"))?;
    fs::write(stage.join("ntdll.h"), include_str!("../ntdll.h"))?;
    fs::write(stage.join("boot.c"), include_str!("boot.c"))?;
    fs::write(stage.join("boot.h"), include_str!("boot.h"))?;
    fs::write(stage.join("guest.S"), include_str!("guest.S"))?;
    if selection.base().is_some() {
        image::single_verifier(stage, selection)?;
    }
    let pe64 = pe_arch.is_pe64();
    let section = pe_arch.callback_section();
    // host.c locates the runtime Wine's ntdll.so itself; nothing is linked
    // against a build-time Wine.
    #[cfg(not(target_os = "macos"))]
    let link = |out: &Path, offset: usize| -> Result<()> {
        let arm64 = selection.is_linux_arm64();
        if pe64 && !arm64 {
            return Err("PE64 single packaging on Linux requires aarch64-unknown-linux-gnu".into());
        }
        let mut cmd = Command::new(selection.host_cc());
        cmd.current_dir(stage);
        if !arm64 {
            cmd.arg("-m64");
        }
        cmd.args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIE",
            "-pie",
            "-Wl,-z,relro,-z,now,-z,defs,-z,separate-code",
        ])
        .arg(format!("-DTICKET_OFFSET={offset}u"))
        .arg(format!(
            "-DUNIX_ARCH_DIR={}",
            image::c_string(selection.unix_arch_dir().as_bytes())
        ))
        .arg(format!(
            "-DWINELIB_PE_SUBDIR={}",
            image::c_string(pe_arch.subdir().as_bytes())
        ));
        if pe64 {
            cmd.arg("-DWINELIB_PE64");
        }
        if let Some(base) = selection.base() {
            cmd.arg(format!("-Wl,-Ttext-segment={base:#x}")).args([
                "-DCONSTRAINED",
                "-Wl,--export-dynamic-symbol=winelib_verify_image_v3",
                "verify.c",
            ]);
            if arm64 {
                cmd.arg("-DWINELIB_BUILTIN_SHA256");
            } else {
                cmd.arg("-lcrypto");
            }
        }
        check(
            cmd.args(["host.c", "guest.S"])
                .arg(archive)
                .args(["-ldl", "-lpthread", "-lm", "-lrt", "-lutil", "-o"])
                .arg(out),
        )
    };
    #[cfg(target_os = "macos")]
    let link = |out: &Path, offset: usize| -> Result<()> {
        let mut cmd = Command::new("cc");
        cmd.current_dir(stage)
            .args([
                "-arch",
                "x86_64",
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wl,-no_pie",
                "-Wl,-pagezero_size,0x1000",
                "-Wl,-data_const",
            ])
            .arg(format!("-DTICKET_OFFSET={offset}u"));
        if pe64 {
            cmd.arg("-DWINELIB_PE64");
        }
        match selection.base() {
            None => {
                cmd.args([
                    "-Wl,-segaddr,__TEXT,0x200000000",
                    "-Wl,-segaddr,WINE_RESERVE,0x1000",
                    "-Wl,-segaddr,WINE_TOP_DOWN,0x7ff000000000",
                ]);
            }
            Some(0x3100_0000) => {
                cmd.args([
                    "-DCONSTRAINED",
                    "-DWINELIB_LOW31",
                    "-Wl,-segaddr,__TEXT,0x31000000",
                    "-Wl,-segaddr,WINE_RES_LO,0x1000",
                    "-Wl,-segaddr,WINE_RES_HI,0x38000000",
                    "-Wl,-segaddr,WINE_TOP_DOWN,0x7ff000000000",
                    "verify.c",
                ]);
            }
            Some(0xb100_0000) => {
                cmd.args([
                    "-DCONSTRAINED",
                    "-DWINELIB_LOW32",
                    "-Wl,-segaddr,__TEXT,0xb1000000",
                    "-Wl,-segaddr,WINE_RES_LO,0x1000",
                    "-Wl,-segaddr,WINE_RES_HI,0xb8000000",
                    "-Wl,-segaddr,WINE_TOP_DOWN,0x7ff000000000",
                    "verify.c",
                ]);
            }
            Some(other) => {
                return Err(format!("unsupported constrained base address {other:#x}").into());
            }
        }
        check(
            cmd.args(["host.c", "guest.S"])
                .arg(archive)
                .args(["-lpthread", "-lm", "-o"])
                .arg(out),
        )
    };
    let template = stage.join("guest.exe");
    let first = stage.join("discovery");
    fs::write(&template, [])?;
    link(&first, 0)?;
    manifest::generate_for(&first, stage, section)?;
    check(&mut guest)?;
    check_pe_exe(&template, pe_arch, selection.laa)?;
    let offset = ticket_offset(&fs::read(template)?)?;
    let output = stage.join("app").join(format!("{name}.dll"));
    link(&output, offset)?;
    image::check_single(&output, selection)?;
    let final_dir = stage.join("final");
    fs::create_dir(&final_dir)?;
    manifest::generate_for(&output, &final_dir, section)?;
    if fs::read(stage.join("callbacks.h"))? != fs::read(final_dir.join("callbacks.h"))? {
        return Err("Winelib callback manifest changed after embedding PE".into());
    }
    Ok(())
}

// check_exe already validated the machine, PE signature, magic and LAA.
// Only a unique, read-only, file-backed template can carry the launch ticket.
pub(crate) fn ticket_offset(pe: &[u8]) -> Result<usize> {
    let nt = u64::from(word(range(pe, 0, 64)?, 60));
    let header = range(pe, nt, 24)?;
    let start = nt + 24 + half(header, 20) as u64;
    let sections = range(pe, start, 40 * half(header, 6) as u64)?;
    let (headers, _) = sections.as_chunks::<40>();
    let mut candidates = headers.iter().filter(|h| &h[..8] == b".wlboot\0");
    let section = candidates.next().ok_or("missing WoW64 bootstrap section")?;
    let offset = u64::from(word(section, 20));
    let mut empty = [0u8; 24];
    empty[0] = 1;
    if candidates.next().is_some()
        || word(section, 36) & 0xe000_0000 != 0x4000_0000
        || word(section, 8) != 24
        || word(section, 16) < 24
        || offset < start + sections.len() as u64
        || range(pe, offset, 24)? != empty
    {
        return Err("invalid WoW64 bootstrap section".into());
    }
    Ok(offset as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_one_read_only_unfilled_ticket() {
        let mut pe = [0u8; 536];
        pe[60] = 64;
        pe[70] = 1;
        pe[84] = 224;
        let h = &mut pe[312..352];
        h[..8].copy_from_slice(b".wlboot\0");
        h[8] = 24;
        h[16] = 24;
        h[21] = 2;
        h[39] = 0x40;
        pe[512] = 1;
        assert_eq!(ticket_offset(&pe).unwrap(), 512);
        for n in [0, 60, 65, 311, 351, 535] {
            assert!(ticket_offset(&pe[..n]).is_err());
        }
        for (at, value) in [
            (312, 0),
            (320, 23),
            (328, 0),
            (333, 1),
            (351, 0xc0),
            (351, 0x60),
            (520, 1),
        ] {
            let mut invalid = pe;
            invalid[at] = value;
            assert!(ticket_offset(&invalid).is_err(), "accepted change at {at}");
        }
        pe[70] = 2;
        pe.copy_within(312..352, 352);
        assert!(ticket_offset(&pe).is_err());
    }
}
