//! Shared by the final-ELF reader and the target runtime. All fields are
//! little-endian. Neither link order nor the ordinal survives a rebuild.

pub(super) const VERSION: u32 = u32::from_le_bytes(*b"WCB\x01");
#[allow(dead_code)]
pub(super) const VERSION_64: u32 = u32::from_le_bytes(*b"WCB\x02");
pub(super) const ACK: u64 = 0x5743_4241_0000_0000;
pub(super) const LIMIT: usize = 4096; // including the empty-table anchor
pub(super) const ARGS: usize = 24;
pub(super) const SIZE: usize = 48;

// Header, ordered records (descriptor and PE address), then the independently
// indexed PE dispatch vector. Check both before exposing even one address.
#[allow(dead_code)]
pub(super) fn header(count: usize) -> [u32; 4] {
    [
        VERSION,
        (16 + (SIZE + 8) * count) as u32,
        count as u32,
        SIZE as u32,
    ]
}

#[allow(dead_code)]
pub(super) fn header_64(count: usize) -> [u32; 4] {
    [
        VERSION_64,
        (16 + (SIZE + 16) * count) as u32,
        count as u32,
        SIZE as u32,
    ]
}

#[allow(dead_code)]
pub(super) fn packet(index: usize, argc: usize) -> u64 {
    (u64::from(VERSION) << 32) | ((index as u64) << 16) | argc as u64
}

#[allow(dead_code)]
pub(super) fn packet_64(index: usize, argc: usize) -> u64 {
    (u64::from(VERSION_64) << 32) | ((index as u64) << 16) | argc as u64
}

pub(super) mod kind {
    pub const VOID: u8 = 0;
    pub const U8: u8 = 1;
    pub const I8: u8 = 2;
    pub const U16: u8 = 3;
    pub const I16: u8 = 4;
    pub const U32: u8 = 5;
    pub const I32: u8 = 6;
    pub const U64: u8 = 7;
    pub const I64: u8 = 8;
    pub const USIZE: u8 = 9;
    pub const ISIZE: u8 = 10;
    pub const CONST: u8 = 11;
    pub const MUT: u8 = 12;
    pub const HANDLE: u8 = 13;
    pub const BOOL: u8 = 14;
    pub const F32: u8 = 15;
    pub const F64: u8 = 16;
}

/// Pointer-free ELF record: version, result, arity, two reserved bytes,
/// argument kinds, qualified identity and declared signature fingerprint.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct __CallbackDescriptor(pub(super) [u8; SIZE]);

impl __CallbackDescriptor {
    pub(super) const ANCHOR: Self = Self([0; SIZE]);

    pub(super) fn id(self) -> u64 {
        u64::from_le_bytes(self.0[32..40].try_into().unwrap())
    }

    pub(super) fn valid(self) -> bool {
        let n = self.0[5] as usize;
        self == Self::ANCHOR
            || (self.0[..4] == VERSION.to_le_bytes()
                && self.0[4] <= kind::F64
                && n <= ARGS
                && self.0[6..8] == [0, 0]
                && self.0[8..8 + n].iter().all(|v| (1..=kind::F64).contains(v))
                && self.0[8 + n..32].iter().all(|&v| v == 0)
                && self.id() != 0
                && self.0[40..] != [0; 8])
    }
}
