//! Discover linked callbacks without loading the application or running its
//! constructors. Only the staged ELF determines entry order and ordinals.
use crate::{
    image::{half, loads, range, wide, word},
    Result,
};
use std::{collections::BTreeSet, fmt::Write, fs, path::Path};

#[path = "../../winelib/src/wow64/callback_format.rs"]
mod wire;
use wire::{__CallbackDescriptor as Descriptor, kind};

pub(crate) fn generate(so: &Path, stage: &Path) -> Result<()> {
    let elf = fs::read(so)?;
    let records = discover(&elf).map_err(|e| format!("{}: WoW64 callbacks: {e}", so.display()))?;
    fs::write(stage.join("callbacks.h"), render(&records)?)?;
    Ok(())
}

fn section<'a>(data: &'a [u8], sh: &[u8]) -> Result<&'a [u8]> {
    range(data, wide(sh, 24), wide(sh, 32))
}

fn discover(elf: &[u8]) -> Result<Vec<Descriptor>> {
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
        let (slot, flags) = match name {
            b"winelib_callbacks" => (&mut descriptors, 2),
            b"winelib_adapters" => (&mut adapters, 3),
            _ => continue,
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
    let data = descriptors.ok_or("missing winelib_callbacks section")?;
    let routes = adapters.ok_or("missing winelib_adapters section")?;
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

fn entry(c: &mut String, index: usize, info: Descriptor) -> Result<()> {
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
    writeln!(
        c,
        ")\n{{\n    uint64_t p[{}] = {{ {:#x}ULL, {:#x}ULL, (uintptr_t)winelib_cb_{index}, 0 }};",
        n + 4,
        wire::packet(index, n),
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

fn render(records: &[Descriptor]) -> Result<String> {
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
            entry(&mut c, i, info)?;
            format!("(uintptr_t)winelib_cb_{i}")
        };
        let bytes = info.0.map(|b| b.to_string()).join(",");
        writeln!(rows, "        {{ {{ {bytes} }}, {address} }},")?;
        writeln!(entries, "        [{i}] = {address},")?;
        writeln!(checks, "    if (dispatch[{i}] != {address}) return 0;")?;
    }
    let [version, size, _, stride] = wire::header(n);
    writeln!(
        c,
        r#"static const struct {{
    uint32_t version, bytes, count, stride;
    struct {{ uint8_t descriptor[{stride}]; uint32_t entry; }} rows[{n}];
    uint32_t dispatch[{n}];
}} winelib_cb_manifest = {{
    {version}u, {size}u, {n}u, {stride}u,
    {{
{rows}    }},
    {{
{entries}    }}
}};
_Static_assert(sizeof(void *) == 4 && sizeof(winelib_cb_manifest) == {size}, "invalid PE32 callback layout");
/* Read back the relocated vector. Comparing the two copies alone cannot
 * detect a permutation applied to both. Rust checks each corresponding row. */
static uint32_t winelib_cb_checked(void)
{{
    if (!winelib_cb_region(&winelib_cb_manifest, {size}, PAGE_READONLY)) return 0;
    /* Rust must not infer a longer readable extent from a corrupted header. */
    const volatile uint32_t *bytes = &winelib_cb_manifest.bytes;
    if (*bytes != sizeof(winelib_cb_manifest)) return 0;
    const volatile uint32_t *dispatch = winelib_cb_manifest.dispatch;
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
    #[unsafe(link_section = "winelib_callbacks")]
    static ANCHOR: Descriptor = Descriptor::ANCHOR;
    #[unsafe(link_section = "winelib_adapters")]
    static EMPTY: Adapter = Adapter(&ANCHOR, Descriptor::ANCHOR, None);

    #[test]
    fn linked_sections_must_be_present_bounded_and_correctly_mapped() {
        std::hint::black_box(&EMPTY);
        let mut elf = fs::read(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(discover(&elf).unwrap(), [Descriptor::ANCHOR]);
        let shoff = wide(&elf, 40) as usize;
        let strings = section(&elf, &elf[shoff + 64 * half(&elf, 62)..]).unwrap();
        let find = |name: &[u8]| {
            (0..half(&elf, 60))
                .map(|i| shoff + i * 64)
                .find(|&at| strings[word(&elf, at) as usize..].starts_with(name))
                .unwrap()
        };
        let info = find(b"winelib_callbacks\0");
        let routes = find(b"winelib_adapters\0");
        let va = wide(&elf, info + 16);
        let load = loads(&elf)
            .unwrap()
            .find(|ph| (wide(ph, 16)..wide(ph, 16) + wide(ph, 32)).contains(&va))
            .unwrap();
        let ph = load.as_ptr().addr() - elf.as_ptr().addr();
        let mut reject = |at: usize, bytes: &[u8]| {
            let old = elf[at..at + bytes.len()].to_owned();
            elf[at..at + bytes.len()].copy_from_slice(bytes);
            assert!(discover(&elf).is_err(), "accepted mutation at {at:#x}");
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
