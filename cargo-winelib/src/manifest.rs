//! Discover linked callbacks without loading the application or running its
//! constructors. Only the staged ELF determines entry order and ordinals.
use crate::{
    image::{half, loads, range, wide, word},
    Result,
};
use std::{collections::BTreeSet, fmt::Write, fs, path::Path};

#[path = "callback_format.rs"]
mod wire;
use wire::{__CallbackDescriptor as Descriptor, kind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallbackSection {
    /// PE32 (`wow64` and `dual` WoW64 side): `winelib_cb` / `winelib_ad`.
    Pe32,
    /// PE64 (`x86_64` on macOS/ARM64EC and `dual` Win64 side): `winelib_cb64` / `winelib_ad64`.
    Pe64,
    /// Pure ARM64 PE64 (`aarch64` and ARM64 `dual` AArch64 side): `winelib_cba64` / `winelib_ada64`.
    Aarch64,
}

impl CallbackSection {
    pub fn is_pe64(self) -> bool {
        !matches!(self, Self::Pe32)
    }

    fn elf_names(self) -> (&'static [u8], &'static [u8]) {
        match self {
            Self::Pe32 => (b"winelib_cb", b"winelib_ad"),
            Self::Pe64 => (b"winelib_cb64", b"winelib_ad64"),
            Self::Aarch64 => (b"winelib_cba64", b"winelib_ada64"),
        }
    }

    fn macho_names(self) -> (&'static [u8], &'static [u8]) {
        match self {
            Self::Pe32 => (b"__winelib_cb", b"__winelib_ad"),
            Self::Pe64 => (b"__winelib_cb64", b"__winelib_ad64"),
            Self::Aarch64 => (b"__winelib_cba64", b"__winelib_ada64"),
        }
    }
}

pub fn generate(so: &Path, stage: &Path) -> Result<()> {
    generate_for(so, stage, CallbackSection::Pe32)
}

pub fn generate_for(object: &Path, out: &Path, section: CallbackSection) -> Result<()> {
    let image = fs::read(object)?;
    let records = discover(&image, section)
        .map_err(|e| format!("{}: Winelib callbacks: {e}", object.display()))?;
    fs::write(
        out.join("callbacks.h"),
        render(&records, section.is_pe64())?,
    )?;
    Ok(())
}

fn section<'a>(data: &'a [u8], sh: &[u8]) -> Result<&'a [u8]> {
    range(data, wide(sh, 24), wide(sh, 32))
}

fn discover(image: &[u8], kind_sec: CallbackSection) -> Result<Vec<Descriptor>> {
    if image.starts_with(b"\x7fELF") {
        discover_elf(image, kind_sec)
    } else if image.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) {
        discover_macho(image, kind_sec)
    } else {
        Err("expected a linked 64-bit ELF or Mach-O image".into())
    }
}

fn macho_name(field: &[u8]) -> &[u8] {
    match field.iter().position(|&b| b == 0) {
        Some(end) => &field[..end],
        None => field,
    }
}

fn discover_macho(macho: &[u8], kind_sec: CallbackSection) -> Result<Vec<Descriptor>> {
    let (cb_name, ad_name) = kind_sec.macho_names();
    if macho.len() < 32
        || word(macho, 0) != 0xfeed_facf
        || word(macho, 4) != 0x0100_0007
        || !matches!(word(macho, 12), 2 | 6)
    {
        return Err("expected a linked x86-64 Mach-O image".into());
    }
    let ncmds = word(macho, 16) as usize;
    let sizeofcmds = u64::from(word(macho, 20));
    let cmds = range(macho, 32, sizeofcmds)?;

    let mut descriptors = None;
    let mut adapters = None;
    let mut cursor = 0usize;
    for _ in 0..ncmds {
        if cmds.len() - cursor < 8 {
            return Err("truncated Mach-O load command".into());
        }
        let cmd = word(cmds, cursor);
        let cmdsize = word(cmds, cursor + 4) as usize;
        if cmdsize < 8 || !cmdsize.is_multiple_of(4) || cmdsize > cmds.len() - cursor {
            return Err("malformed Mach-O load command".into());
        }
        let seg = &cmds[cursor..cursor + cmdsize];
        if cmd == 0x19 {
            if cmdsize < 72 {
                return Err("truncated Mach-O segment command".into());
            }
            let nsects = word(seg, 64) as usize;
            if nsects
                .checked_mul(80)
                .and_then(|bytes| bytes.checked_add(72))
                != Some(cmdsize)
            {
                return Err("malformed Mach-O segment section table".into());
            }
            let seg_name = macho_name(&seg[8..24]);
            let vmaddr = wide(seg, 24);
            let vmsize = wide(seg, 32);
            let fileoff = wide(seg, 40);
            let filesize = wide(seg, 48);
            let initprot = word(seg, 60);
            let flags = word(seg, 68);
            let vm_end = vmaddr
                .checked_add(vmsize)
                .ok_or("Mach-O segment address overflow")?;
            if filesize > vmsize {
                return Err("Mach-O segment filesize exceeds vmsize".into());
            }
            range(macho, fileoff, filesize)?;
            let file_end = fileoff + filesize;

            let (sections, _) = seg[72..].as_chunks::<80>();
            for s in sections {
                let sectname = macho_name(&s[0..16]);
                let sect_segname = macho_name(&s[16..32]);
                let addr = wide(s, 32);
                let size = wide(s, 40);
                let offset = u64::from(word(s, 48));
                let align = word(s, 52);

                let (slot, expected_seg, writable) =
                    if sect_segname == b"__DATA_CONST" && sectname == cb_name {
                        (&mut descriptors, b"__DATA_CONST".as_slice(), false)
                    } else if sect_segname == b"__DATA" && sectname == ad_name {
                        (&mut adapters, b"__DATA".as_slice(), true)
                    } else {
                        continue;
                    };
                let prot_ok = if writable {
                    initprot & 4 == 0 && initprot & 2 != 0
                } else {
                    initprot & 4 == 0 && (initprot & 2 == 0 || flags & 0x10 != 0)
                };
                if slot.is_some()
                    || seg_name != expected_seg
                    || !prot_ok
                    || align != 3
                    || !addr.is_multiple_of(8)
                    || !offset.is_multiple_of(8)
                    || addr < vmaddr
                    || !addr.checked_add(size).is_some_and(|e| e <= vm_end)
                    || offset < fileoff
                    || !offset.checked_add(size).is_some_and(|e| e <= file_end)
                {
                    return Err(
                        "duplicate, malformed or incorrectly mapped callback section".into(),
                    );
                }
                *slot = Some(range(macho, offset, size)?);
            }
        }
        cursor += cmdsize;
    }

    let data = descriptors
        .ok_or_else(|| format!("missing {} section", String::from_utf8_lossy(cb_name)))?;
    let routes =
        adapters.ok_or_else(|| format!("missing {} section", String::from_utf8_lossy(ad_name)))?;
    decode(data, routes)
}

fn discover_elf(elf: &[u8], kind_sec: CallbackSection) -> Result<Vec<Descriptor>> {
    let (cb_name, ad_name) = kind_sec.elf_names();
    let programs: Vec<_> = loads(elf)?.collect();
    if half(elf, 58) != 64 || half(elf, 60) >= 0xff00 {
        return Err("invalid ELF section table".into());
    }
    let sections = range(elf, wide(elf, 40), (half(elf, 60) * 64) as u64)?;
    let (sections, _) = sections.as_chunks::<64>();
    let strings = sections
        .get(half(elf, 62))
        .filter(|sh| word(*sh, 4) == 3)
        .ok_or("invalid section string table")?;
    let names = section(elf, strings)?;
    let mut descriptors = None;
    let mut adapters = None;
    for sh in sections {
        let tail = names
            .get(word(sh, 0) as usize..)
            .ok_or("invalid section name")?;
        let name = &tail[..tail
            .iter()
            .position(|&b| b == 0)
            .ok_or("unterminated section name")?];
        let (slot, flags) = if name == cb_name {
            (&mut descriptors, 2)
        } else if name == ad_name {
            (&mut adapters, 3)
        } else {
            continue;
        };
        let va = wide(sh, 16);
        let offset = wide(sh, 24);
        let size = wide(sh, 32);
        // SHF_ALLOC, plus SHF_WRITE only for the relocated adapter section.
        // SHF_GNU_RETAIN may be set on either by the target compiler.
        if slot.is_some()
            || word(sh, 4) != 1
            || wide(sh, 8) & !0x20_0000 != flags
            || wide(sh, 48) != 8
            || !va.is_multiple_of(8)
            || !offset.is_multiple_of(8)
            || va.checked_add(size).is_none()
            || !programs.iter().any(|ph| {
                let Some(delta) = offset.checked_sub(wide(ph, 8)) else {
                    return false;
                };
                word(ph, 4) & 7 == if flags == 2 { 4 } else { 6 }
                    && wide(ph, 16).checked_add(delta) == Some(va)
                    && delta
                        .checked_add(size)
                        .is_some_and(|end| end <= wide(ph, 32))
            })
        {
            return Err("duplicate, malformed or incorrectly mapped callback section".into());
        }
        *slot = Some(section(elf, sh)?);
    }
    let data = descriptors
        .ok_or_else(|| format!("missing {} section", String::from_utf8_lossy(cb_name)))?;
    let routes =
        adapters.ok_or_else(|| format!("missing {} section", String::from_utf8_lossy(ad_name)))?;
    decode(data, routes)
}

fn decode(data: &[u8], routes: &[u8]) -> Result<Vec<Descriptor>> {
    let (descriptors, data_tail) = data.as_chunks::<{ wire::SIZE }>();
    let (routes, route_tail) = routes.as_chunks::<{ wire::SIZE + 16 }>();
    if !(1..=wire::LIMIT).contains(&descriptors.len())
        || !data_tail.is_empty()
        || !route_tail.is_empty()
        || routes.len() != descriptors.len()
    {
        return Err("invalid callback descriptor or adapter count".into());
    }
    let mut ids = BTreeSet::new();
    let mut records = Vec::with_capacity(descriptors.len());
    for &bytes in descriptors {
        let info = Descriptor(bytes);
        if !info.valid() || !ids.insert(info.id()) {
            return Err("invalid or duplicate callback descriptor".into());
        }
        records.push(info);
    }
    if !ids.contains(&0) {
        return Err("missing callback anchor".into());
    }
    // Only compare the inline record. The pointers on either side of it
    // require relocation; the runtime checks their association at startup.
    let mut expected: BTreeSet<_> = records.iter().map(|info| info.0).collect();
    for route in routes {
        if !expected.remove(&route[8..8 + wire::SIZE]) {
            return Err("callback adapter does not match its descriptor".into());
        }
    }
    Ok(records)
}

fn c_type(code: u8) -> &'static str {
    match code {
        kind::VOID => "void",
        kind::U8 | kind::BOOL => "uint8_t",
        kind::I8 => "int8_t",
        kind::U16 => "uint16_t",
        kind::I16 => "int16_t",
        kind::U32 => "uint32_t",
        kind::I32 => "int32_t",
        kind::U64 => "uint64_t",
        kind::I64 => "int64_t",
        kind::USIZE => "uintptr_t",
        kind::ISIZE => "intptr_t",
        kind::CONST => "const void *",
        kind::MUT => "void *",
        kind::HANDLE => "HANDLE",
        kind::F32 => "float",
        kind::F64 => "double",
        _ => unreachable!("validated descriptor"),
    }
}

fn entry(c: &mut String, index: usize, info: Descriptor, pe64: bool) -> Result<()> {
    let ret = info.0[4];
    let n = info.0[5] as usize;
    let args = &info.0[8..8 + n];
    let ty = c_type(ret);
    write!(c, "static {ty} WINAPI winelib_cb_{index}(")?;
    if n == 0 {
        c.push_str("void");
    }
    for (i, &code) in args.iter().enumerate() {
        if i != 0 {
            c.push_str(", ");
        }
        write!(c, "{} a{i}", c_type(code))?;
    }
    let packet = if pe64 {
        wire::packet_64(index, n)
    } else {
        wire::packet(index, n)
    };
    writeln!(
        c,
        ")\n{{\n    uint64_t p[{}] = {{ {packet:#x}ULL, {:#x}ULL, (uintptr_t)winelib_cb_{index}, 0 }};",
        n + 4,
        info.id()
    )?;
    for (i, &code) in args.iter().enumerate() {
        let slot = i + 4;
        let cast = match code {
            kind::F32 | kind::F64 => {
                writeln!(c, "    __builtin_memcpy(&p[{slot}], &a{i}, sizeof(a{i}));")?;
                continue;
            }
            kind::CONST | kind::MUT | kind::HANDLE => "uintptr_t",
            kind::USIZE | kind::ISIZE if pe64 => "uintptr_t",
            kind::U8 | kind::I8 | kind::BOOL => "uint8_t",
            kind::U16 | kind::I16 => "uint16_t",
            kind::U64 | kind::I64 => "uint64_t",
            _ => "uint32_t",
        };
        writeln!(c, "    p[{slot}] = ({cast})a{i};")?;
    }
    let max = match ret {
        kind::VOID => "0",
        kind::BOOL => "1",
        kind::U8 | kind::I8 => "UINT8_MAX",
        kind::U16 | kind::I16 => "UINT16_MAX",
        kind::U64 | kind::I64 | kind::F64 => "UINT64_MAX",
        kind::USIZE | kind::ISIZE | kind::CONST | kind::MUT | kind::HANDLE if pe64 => "UINT64_MAX",
        _ => "UINT32_MAX",
    };
    writeln!(c, "    winelib_cb_call(p, {max});")?;
    match ret {
        kind::VOID => (),
        kind::CONST | kind::MUT | kind::HANDLE => writeln!(c, "    return ({ty})(uintptr_t)p[3];")?,
        kind::F32 | kind::F64 => writeln!(c, "    {ty} result;\n    __builtin_memcpy(&result, &p[3], sizeof(result));\n    return result;")?,
        _ => writeln!(c, "    return ({ty})p[3];")?,
    }
    c.push_str("}\n");
    Ok(())
}

fn render(records: &[Descriptor], pe64: bool) -> Result<String> {
    let n = records.len();
    let mut c = String::new();
    if n > 1 {
        writeln!(c, "#define WINELIB_CB_ACK {:#x}ULL", wire::ACK)?;
    }
    c.push_str(include_str!("callbacks.h.in"));
    let mut rows = String::new();
    let mut entries = String::new();
    let mut checks = String::new();
    for (i, &info) in records.iter().enumerate() {
        let address = if info == Descriptor::ANCHOR {
            "0".into()
        } else {
            entry(&mut c, i, info, pe64)?;
            format!("(uintptr_t)winelib_cb_{i}")
        };
        let bytes = info.0.map(|b| b.to_string()).join(",");
        writeln!(rows, "        {{ {{ {bytes} }}, {address} }},")?;
        writeln!(entries, "        [{i}] = {address},")?;
        writeln!(checks, "    if (dispatch[{i}] != {address}) return 0;")?;
    }
    let [version, size, _, stride] = if pe64 {
        wire::header_64(n)
    } else {
        wire::header(n)
    };
    let entry_ty = if pe64 { "uint64_t" } else { "uint32_t" };
    let ptr_bytes = if pe64 { 8 } else { 4 };
    let arch_label = if pe64 { "PE64" } else { "PE32" };
    writeln!(
        c,
        r#"static const struct {{
    uint32_t version, bytes, count, stride;
    struct {{ uint8_t descriptor[{stride}]; {entry_ty} entry; }} rows[{n}];
    {entry_ty} dispatch[{n}];
}} winelib_cb_manifest = {{
    {version}u, {size}u, {n}u, {stride}u,
    {{
{rows}    }},
    {{
{entries}    }}
}};
_Static_assert(sizeof(void *) == {ptr_bytes} && sizeof(winelib_cb_manifest) == {size}, "invalid {arch_label} callback layout");
/* Read back the relocated vector. Comparing the two copies alone cannot
 * detect a permutation applied to both. Rust checks each corresponding row. */
static {entry_ty} winelib_cb_checked(void)
{{
    if (!winelib_cb_region(&winelib_cb_manifest, {size}, PAGE_READONLY)) return 0;
    /* Rust must not infer a longer readable extent from a corrupted header. */
    const volatile uint32_t *bytes = &winelib_cb_manifest.bytes;
    if (*bytes != sizeof(winelib_cb_manifest)) return 0;
    const volatile {entry_ty} *dispatch = winelib_cb_manifest.dispatch;
{checks}    for (unsigned i = 0; i < {n}; ++i) {{
        uintptr_t entry = dispatch[i];
        if (entry && !winelib_cb_region((const void *)entry, 1, PAGE_EXECUTE_READ)) return 0;
    }}
    return (uintptr_t)&winelib_cb_manifest;
}}
#define WINELIB_CALLBACKS winelib_cb_checked()"#
    )?;
    Ok(c)
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests {
    use super::*;

    // Exercise a real linker, including its alignment, flags and relocations,
    // without needing Wine or a PE cross-compiler for the malformed ELF cases.
    #[repr(C)]
    struct Adapter(&'static Descriptor, Descriptor, Option<fn()>);
    #[unsafe(link_section = "winelib_cb")]
    static ANCHOR: Descriptor = Descriptor::ANCHOR;
    #[unsafe(link_section = "winelib_ad")]
    static EMPTY: Adapter = Adapter(&ANCHOR, Descriptor::ANCHOR, None);

    #[test]
    fn linked_sections_must_be_present_bounded_and_correctly_mapped() {
        std::hint::black_box(&EMPTY);
        let mut elf = fs::read(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(
            discover(&elf, CallbackSection::Pe32).unwrap(),
            [Descriptor::ANCHOR]
        );
        let shoff = wide(&elf, 40) as usize;
        let strings = section(&elf, &elf[shoff + 64 * half(&elf, 62)..]).unwrap();
        let find = |name: &[u8]| {
            (0..half(&elf, 60))
                .map(|i| shoff + i * 64)
                .find(|&at| strings[word(&elf, at) as usize..].starts_with(name))
                .unwrap()
        };
        let info = find(b"winelib_cb\0");
        let routes = find(b"winelib_ad\0");
        let va = wide(&elf, info + 16);
        let load = loads(&elf)
            .unwrap()
            .find(|ph| (wide(ph, 16)..wide(ph, 16) + wide(ph, 32)).contains(&va))
            .unwrap();
        let ph = load.as_ptr().addr() - elf.as_ptr().addr();
        let mut reject = |at: usize, bytes: &[u8]| {
            let old = elf[at..at + bytes.len()].to_owned();
            elf[at..at + bytes.len()].copy_from_slice(bytes);
            assert!(
                discover(&elf, CallbackSection::Pe32).is_err(),
                "accepted mutation at {at:#x}"
            );
            elf[at..at + bytes.len()].copy_from_slice(&old);
        };
        reject(32, &u64::MAX.to_le_bytes()); // program table overflow
        reject(40, &u64::MAX.to_le_bytes()); // section table overflow
        reject(62, &u16::MAX.to_le_bytes()); // missing string table
        reject(info, &[0; 4]);
        reject(routes, &[0; 4]);
        reject(info + 8, &[3]); // writable metadata
        reject(routes + 8, &[2]); // no relocation writes
        reject(info + 16, &u64::MAX.to_le_bytes());
        reject(info + 24, &u64::MAX.to_le_bytes());
        reject(info + 32, &[47]);
        reject(routes + 32, &[63]);
        reject(info + 48, &[1]);
        reject(ph + 4, &[6]); // writable LOAD despite read-only section flags
        reject(ph + 4, &[5]); // executable data
        reject(ph + 32, &u64::MAX.to_le_bytes());
        reject(ph + 40, &[0; 8]);
        reject(ph + 40, &u64::MAX.to_le_bytes());
        reject(ph + 48, &3u64.to_le_bytes());
    }

    #[test]
    fn check_every_descriptor_and_match_adapters_without_assuming_order() {
        let mut record = [0; wire::SIZE];
        record[..4].copy_from_slice(&wire::VERSION.to_le_bytes());
        record[5] = 1;
        record[8] = kind::HANDLE;
        record[32] = 7;
        record[40] = 8;
        let data = [record, Descriptor::ANCHOR.0].concat();
        let stride = wire::SIZE + 16;
        let mut routes = vec![0; stride * 2];
        routes[stride + 8..stride + 8 + wire::SIZE].copy_from_slice(&record);
        assert_eq!(
            decode(&data, &routes).unwrap(),
            [Descriptor(record), Descriptor::ANCHOR]
        );
        assert!(decode(&[], &[]).is_err());
        assert!(decode(&data[..wire::SIZE], &routes[stride..]).is_err());
        assert!(decode(&data, &routes[..stride]).is_err());
        // One trailing byte must not disappear when splitting complete records.
        assert!(decode(&[data.as_slice(), &[0]].concat(), &routes).is_err());
        assert!(decode(&data, &[routes.as_slice(), &[0]].concat()).is_err());
        assert!(decode(&[record, record].concat(), &routes).is_err());
        assert!(decode(&data, &vec![0; 2 * stride]).is_err());
        for (index, bad) in [
            (3, 0xff),
            (4, 0xff),
            (5, 25),
            (6, 1),
            (8, 0),
            (8, 0xff),
            (9, 1),
            (32, 0),
            (40, 0),
        ] {
            let mut invalid = record;
            invalid[index] = bad;
            assert!(!Descriptor(invalid).valid(), "accepted byte {index}={bad}");
        }
    }
}

#[cfg(test)]
mod macho_tests {
    use super::*;

    fn put_u32(buf: &mut [u8], at: usize, value: u32) {
        buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(buf: &mut [u8], at: usize, value: u64) {
        buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn put_name(buf: &mut [u8], at: usize, name: &[u8]) {
        buf[at..at + 16].fill(0);
        buf[at..at + name.len()].copy_from_slice(name);
    }

    fn sample_macho(kind_sec: CallbackSection) -> (Vec<u8>, Descriptor) {
        let (cb_name, ad_name) = kind_sec.macho_names();
        let mut record = [0u8; wire::SIZE];
        record[..4].copy_from_slice(&wire::VERSION.to_le_bytes());
        record[5] = 1;
        record[8] = kind::HANDLE;
        record[32] = 7;
        record[40] = 8;

        let mut macho = vec![0u8; 0x3000];
        // mach_header_64 (32 bytes)
        put_u32(&mut macho, 0, 0xfeed_facf);
        put_u32(&mut macho, 4, 0x0100_0007); // CPU_TYPE_X86_64
        put_u32(&mut macho, 12, 6); // MH_DYLIB
        put_u32(&mut macho, 16, 2); // ncmds
        put_u32(&mut macho, 20, 304); // sizeofcmds = 2 * (72 + 80)

        // LC_SEGMENT_64 #0: __DATA_CONST at offset 32 (72 + 80 = 152 bytes)
        put_u32(&mut macho, 32, 0x19);
        put_u32(&mut macho, 36, 152);
        put_name(&mut macho, 40, b"__DATA_CONST");
        put_u64(&mut macho, 56, 0x1000); // vmaddr
        put_u64(&mut macho, 64, 0x1000); // vmsize
        put_u64(&mut macho, 72, 0x1000); // fileoff
        put_u64(&mut macho, 80, 0x1000); // filesize
        put_u32(&mut macho, 88, 3); // maxprot
        put_u32(&mut macho, 92, 3); // initprot (RW before dyld reloc)
        put_u32(&mut macho, 96, 1); // nsects
        put_u32(&mut macho, 100, 0x10); // SG_READ_ONLY

        // section_64 #0: callback descriptors at offset 104
        put_name(&mut macho, 104, cb_name);
        put_name(&mut macho, 120, b"__DATA_CONST");
        put_u64(&mut macho, 136, 0x1000); // addr
        put_u64(&mut macho, 144, (wire::SIZE * 2) as u64); // size
        put_u32(&mut macho, 152, 0x1000); // offset
        put_u32(&mut macho, 156, 3); // log2 align = 8 bytes

        // LC_SEGMENT_64 #1: __DATA at offset 184 (152 bytes)
        put_u32(&mut macho, 184, 0x19);
        put_u32(&mut macho, 188, 152);
        put_name(&mut macho, 192, b"__DATA");
        put_u64(&mut macho, 208, 0x2000); // vmaddr
        put_u64(&mut macho, 216, 0x1000); // vmsize
        put_u64(&mut macho, 224, 0x2000); // fileoff
        put_u64(&mut macho, 232, 0x1000); // filesize
        put_u32(&mut macho, 240, 3); // maxprot
        put_u32(&mut macho, 244, 3); // initprot (RW)
        put_u32(&mut macho, 248, 1); // nsects
        put_u32(&mut macho, 252, 0); // flags

        // section_64 #1: callback adapters at offset 256
        put_name(&mut macho, 256, ad_name);
        put_name(&mut macho, 272, b"__DATA");
        put_u64(&mut macho, 288, 0x2000); // addr
        put_u64(&mut macho, 296, ((wire::SIZE + 16) * 2) as u64); // size
        put_u32(&mut macho, 304, 0x2000); // offset
        put_u32(&mut macho, 308, 3); // log2 align = 8 bytes

        // Payload for callback descriptors
        macho[0x1000..0x1000 + wire::SIZE].copy_from_slice(&record);
        macho[0x1000 + wire::SIZE..0x1000 + 2 * wire::SIZE].copy_from_slice(&Descriptor::ANCHOR.0);

        // Payload for callback adapters (pointer + descriptor + pointer)
        let stride = wire::SIZE + 16;
        macho[0x2000 + 8..0x2000 + 8 + wire::SIZE].copy_from_slice(&record);
        macho[0x2000 + stride + 8..0x2000 + stride + 8 + wire::SIZE]
            .copy_from_slice(&Descriptor::ANCHOR.0);

        (macho, Descriptor(record))
    }

    #[test]
    fn discovers_valid_macho_and_rejects_malformed_segments() {
        for kind_sec in [
            CallbackSection::Pe32,
            CallbackSection::Pe64,
            CallbackSection::Aarch64,
        ] {
            let (mut macho, rec) = sample_macho(kind_sec);
            assert_eq!(
                discover(&macho, kind_sec).unwrap(),
                [rec, Descriptor::ANCHOR]
            );
            let other = match kind_sec {
                CallbackSection::Pe32 => CallbackSection::Pe64,
                CallbackSection::Pe64 => CallbackSection::Pe32,
                CallbackSection::Aarch64 => CallbackSection::Pe64,
            };
            assert!(discover(&macho, other).is_err());

            // MH_EXECUTE and strictly read-only __DATA_CONST (initprot=1, flags=0) are valid.
            put_u32(&mut macho, 12, 2);
            put_u32(&mut macho, 92, 1);
            put_u32(&mut macho, 100, 0);
            assert_eq!(
                discover(&macho, kind_sec).unwrap(),
                [rec, Descriptor::ANCHOR]
            );
        }

        let (base, _) = sample_macho(CallbackSection::Pe32);
        let reject = |mutate: &dyn Fn(&mut Vec<u8>)| {
            let mut bad = base.clone();
            mutate(&mut bad);
            assert!(discover(&bad, CallbackSection::Pe32).is_err());
        };

        reject(&|b| b.truncate(31));
        reject(&|b| put_u32(b, 4, 0x0000_0007)); // non-x86_64 cputype
        reject(&|b| put_u32(b, 12, 1)); // MH_OBJECT
        reject(&|b| put_u32(b, 20, 0x1000_0000)); // sizeofcmds out of range
        reject(&|b| put_u32(b, 36, 150)); // cmdsize not multiple of 4
        reject(&|b| put_u32(b, 96, 2)); // nsects mismatch with cmdsize
        reject(&|b| put_u64(b, 80, 0x2000)); // filesize > vmsize
        reject(&|b| put_u32(b, 100, 0)); // writable __DATA_CONST without SG_READ_ONLY
        reject(&|b| put_u32(b, 92, 5)); // executable __DATA_CONST
        reject(&|b| put_name(b, 40, b"__TEXT")); // wrong segment name
        reject(&|b| put_u32(b, 244, 1)); // read-only __DATA
        reject(&|b| put_u32(b, 244, 7)); // executable __DATA
        reject(&|b| put_u32(b, 156, 2)); // align != 3
        reject(&|b| put_u64(b, 136, 0x1004)); // unaligned addr
        reject(&|b| put_u32(b, 152, 0x1004)); // unaligned offset
        reject(&|b| put_u64(b, 136, 0x2000)); // addr past segment vm_end
        reject(&|b| put_u32(b, 152, 0x2000)); // offset past segment file_end
        reject(&|b| put_name(b, 104, b"__other")); // missing __winelib_cb
        reject(&|b| put_name(b, 256, b"__other")); // missing __winelib_ad
    }

    #[test]
    fn renders_pe64_and_pe32_callback_manifests() {
        let mut handle_rec = [0u8; wire::SIZE];
        handle_rec[..4].copy_from_slice(&wire::VERSION.to_le_bytes());
        handle_rec[4] = kind::HANDLE;
        handle_rec[5] = 2;
        handle_rec[8] = kind::ISIZE;
        handle_rec[9] = kind::CONST;
        handle_rec[32] = 7;
        handle_rec[40] = 8;
        let records = [Descriptor(handle_rec), Descriptor::ANCHOR];

        let pe32 = render(&records, false).unwrap();
        let [v32, size32, count32, stride32] = wire::header(2);
        assert!(pe32.contains(&format!("{v32}u, {size32}u, {count32}u, {stride32}u")));
        assert!(pe32.contains(&format!("{:#x}ULL", wire::packet(0, 2))));
        assert!(pe32.contains("uint32_t entry;"));
        assert!(pe32.contains("uint32_t dispatch[2];"));
        assert!(pe32.contains(&format!(
            "sizeof(void *) == 4 && sizeof(winelib_cb_manifest) == {size32}"
        )));
        assert!(pe32.contains("static uint32_t winelib_cb_checked(void)"));
        assert!(pe32.contains("p[4] = (uint32_t)a0;"));
        assert!(pe32.contains("p[5] = (uintptr_t)a1;"));
        assert!(pe32.contains("winelib_cb_call(p, UINT32_MAX);"));

        let pe64 = render(&records, true).unwrap();
        let [v64, size64, count64, stride64] = wire::header_64(2);
        assert_eq!(size64, 16 + (48 + 16) * 2);
        assert!(pe64.contains(&format!("{v64}u, {size64}u, {count64}u, {stride64}u")));
        assert!(pe64.contains(&format!("{:#x}ULL", wire::packet_64(0, 2))));
        assert!(pe64.contains("uint64_t entry;"));
        assert!(pe64.contains("uint64_t dispatch[2];"));
        assert!(pe64.contains(&format!(
            "sizeof(void *) == 8 && sizeof(winelib_cb_manifest) == {size64}"
        )));
        assert!(pe64.contains("static uint64_t winelib_cb_checked(void)"));
        assert!(pe64.contains("const volatile uint64_t *dispatch = winelib_cb_manifest.dispatch;"));
        assert!(pe64.contains("p[4] = (uintptr_t)a0;"));
        assert!(pe64.contains("p[5] = (uintptr_t)a1;"));
        assert!(pe64.contains("winelib_cb_call(p, UINT64_MAX);"));
    }
}
