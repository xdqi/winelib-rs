//! Version policy and COFF lookup for the paired bridge's optional PE64 probe.
//! No fallback to fixed offsets, debug data or instruction patterns.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    Legacy,
    SplitUi,
    Integrated,
}

impl Plan {
    pub fn detect(version: &str, ui_export: bool) -> Option<Self> {
        let version = version.strip_suffix(" (Staging)").unwrap_or(version);
        // Limit private calls to known release lines. In particular, a new
        // major or a custom suffix is not evidence of the integrated order.
        let plan = match version {
            "12.0-rc1" | "12.0-rc2" | "12.0-rc3" | "12.0" => Self::Integrated,
            _ => {
                let (major, minor) = version.split_once('.')?;
                match (major, decimal(minor)?) {
                    ("10", 0..=20) | ("11", 0..=16) => Self::Legacy,
                    ("11", 17) => Self::SplitUi,
                    ("11", 18..=23) => Self::Integrated,
                    _ => return None,
                }
            }
        };
        // The UI export appeared one release BEFORE actctx_init moved.
        (ui_export == (plan != Self::Legacy)).then_some(plan)
    }

    pub fn check_ui(self, status: u32, bytes: u32) -> bool {
        match self {
            // Old RtlLcidToLocaleName explicitly rejects LOCALE_CUSTOM_UI_DEFAULT.
            Self::Legacy => status == 0xc0000001 && bytes == 0,
            _ => status == 0 && bytes > 0,
        }
    }
}

fn decimal(field: &str) -> Option<u8> {
    if !field.bytes().all(|b| b.is_ascii_digit()) || (field.len() > 1 && field.starts_with('0')) {
        return None;
    }
    field.parse().ok()
}

#[derive(Debug, PartialEq, Eq)]
pub struct Initializers {
    pub actctx: Option<u64>,
    pub locale: u64,
}

fn word(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?) as usize)
}
fn dword(b: &[u8], i: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize)
}

/// Only for the trusted runtime under test. Use the loaded base, not ImageBase.
/// Validate all required symbols and both independent PE exports before any call.
pub fn resolve(
    bytes: &[u8],
    plan: Plan,
    base: u64,
    exports: [u64; 2],
    code: std::ops::Range<u64>,
) -> Option<Initializers> {
    const NAMES: [&[u8]; 4] = [
        b"NtQuerySystemTime",
        b"RtlLcidToLocaleName",
        b"locale_init",
        b"actctx_init",
    ];
    let required = if plan == Plan::Integrated { 3 } else { 4 };
    let pe = dword(bytes, 60)?;
    if !bytes.starts_with(b"MZ")
        || bytes.get(pe..pe + 4)? != b"PE\0\0"
        || word(bytes, pe + 4)? != 0x8664
        || word(bytes, pe + 22)? & 0x2000 == 0
        || word(bytes, pe + 20)? < 60
        || word(bytes, pe + 24)? != 0x20b
    {
        return None;
    }
    let image_size = dword(bytes, pe + 24 + 56)?;
    let sections = pe + 24 + word(bytes, pe + 20)?;
    let count = word(bytes, pe + 6)?;
    let table = dword(bytes, pe + 12)?;
    let n = dword(bytes, pe + 16)?;
    if n == 0 || sections + 40 * count > table {
        return None;
    }
    let end = table + 18 * n;
    let strings = bytes.get(end..end + dword(bytes, end)?)?;
    let mut result = [0; 4];
    let mut i = 0;
    while i < n {
        let entry = &bytes[table + 18 * i..table + 18 * (i + 1)];
        i += 1 + entry[17] as usize;
        if i > n {
            return None;
        }
        // All requested names are longer than the inline eight-byte field.
        if dword(entry, 0)? != 0 {
            continue;
        }
        let offset = dword(entry, 4)?;
        if offset < 4 {
            return None;
        }
        let name = strings.get(offset..)?;
        let Some(slot) = NAMES[..required]
            .iter()
            .position(|s| name.starts_with(s) && name.get(s.len()) == Some(&0))
        else {
            continue;
        };
        let section = word(entry, 12)?;
        if section == 0
            || section > count
            || word(entry, 14)? != 0x20
            || entry[16] != 2
            || result[slot] != 0
        {
            return None;
        }
        let header = sections + 40 * (section - 1);
        let delta = dword(entry, 8)?;
        let rva = dword(bytes, header + 12)? + delta;
        let address = base.checked_add(rva as u64)?;
        // Require readable, executable, non-writable code backed by the file.
        if dword(bytes, header + 36)? & 0xe0000020 != 0x60000020
            || delta >= dword(bytes, header + 8)?
            || delta >= dword(bytes, header + 16)?
            || dword(bytes, header + 20)? + delta >= table
            || rva >= image_size
            || !code.contains(&address)
            || result.contains(&address)
        {
            return None;
        }
        result[slot] = address;
    }
    if result[..required].contains(&0) || result[..2] != exports {
        return None;
    }
    Some(Initializers {
        actctx: (required == 4).then_some(result[3]),
        locale: result[2],
    })
}
