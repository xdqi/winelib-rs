//! Static paired-bridge callback identities, adapters and process-wide PE entries.
//! The caller of `dispatch` owns the current thread's live stack pair. Nothing
//! in the published table points into that pair or a registration frame.
use super::Handle;
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
use super::{ConstPtr32, Handle32, Ptr32};
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
use crate::abi_at;
use crate::{fatal, Abi};
use core::{ffi::c_void, marker::PhantomData, ops::RangeInclusive, ptr};
use std::sync::OnceLock;

#[path = "callback_format.rs"]
mod wire;
#[doc(hidden)]
pub use wire::__CallbackDescriptor;
use wire::{__CallbackDescriptor as Descriptor, kind};

/// A signature-specific PE32 code address, not a callable Rust function.
/// A guest may write any bits into this slot, including zero.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Callback32<F>(u32, PhantomData<fn(F) -> F>);

impl<F> Callback32<F> {
    /// Preserve a guest code address. Does not validate or register the entry.
    pub const fn from_addr(address: u32) -> Self {
        Self(address, PhantomData)
    }

    /// The stored PE32 code address, not an ELF function pointer.
    pub const fn addr(self) -> u32 {
        self.0
    }

    /// Whether the slot contains zero. Nonzero does not establish callability.
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
}

impl<F> Default for Callback32<F> {
    fn default() -> Self {
        Self::from_addr(0)
    }
}

/// A signature-specific PE64 code address, not a callable Rust function.
/// A guest may write any bits into this slot, including zero.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Callback64<F>(u64, PhantomData<fn(F) -> F>);

impl<F> Callback64<F> {
    /// Preserve a PE64 code address. Does not validate or register the entry.
    pub const fn from_addr(address: u64) -> Self {
        Self(address, PhantomData)
    }

    /// The stored PE64 code address, not an ELF/Mach-O function pointer.
    pub const fn addr(self) -> u64 {
        self.0
    }

    /// Whether the slot contains zero. Nonzero does not establish callability.
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
}

impl<F> Default for Callback64<F> {
    fn default() -> Self {
        Self::from_addr(0)
    }
}

/// A linked `#[winelib::callback]` function. Invariant in the complete native
/// signature; the function itself is invoked only by its typed adapter.
#[derive(Copy, Clone)]
pub struct Token<F>(&'static __CallbackAdapter, PhantomData<fn(F) -> F>);

impl<F> Token<F> {
    /// # Safety
    /// `F` must be the exact signature of the annotated function.
    #[doc(hidden)]
    pub const unsafe fn __new(adapter: &'static __CallbackAdapter) -> Self {
        Self(adapter, PhantomData)
    }

    fn resolve_addr(self, field: &str, expect_pe64: bool) -> u64 {
        let entry = TABLE.get().and_then(|t| {
            if t.is_pe64 != expect_pe64 {
                return None;
            }
            let i = self.0.index_in(t.cb_start, t.cb_stop)?;
            t.entries.get(i)
        });
        match entry {
            Some(e) if e.info == self.0.expected && e.address != 0 => e.address,
            _ => fatal(format_args!("{field}: no matching callback entry")),
        }
    }
}

impl<F> Abi<Callback32<F>> for Token<F> {
    fn convert(self, field: &str) -> Callback32<F> {
        let address = self.resolve_addr(field, false);
        let Ok(address) = u32::try_from(address) else {
            fatal(format_args!(
                "{field}: callback entry {address:#x} exceeds u32"
            ));
        };
        Callback32::from_addr(address)
    }
}

impl<F> Abi<Callback32<F>> for Option<Token<F>> {
    fn convert(self, field: &str) -> Callback32<F> {
        self.map_or_else(Callback32::default, |t| t.convert(field))
    }
}

impl<F> Abi<Callback64<F>> for Token<F> {
    fn convert(self, field: &str) -> Callback64<F> {
        Callback64::from_addr(self.resolve_addr(field, true))
    }
}

impl<F> Abi<Callback64<F>> for Option<Token<F>> {
    fn convert(self, field: &str) -> Callback64<F> {
        self.map_or_else(Callback64::default, |t| t.convert(field))
    }
}

mod sealed {
    #[cfg(any(
        winelib_target = "wow64",
        winelib_target = "dual",
        all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
    ))]
    pub trait Word {}
    pub trait Word64 {}
}

/// One PE32 argument or result in the generated adapter. Carry raw, zero-padded
/// bits on the wire. Sign extension, including LPARAM, happens on decode.
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
#[doc(hidden)]
pub trait __CallbackWord: Sized + sealed::Word {
    const KIND: u8;
    fn decode(bits: u64) -> Option<Self>;
    fn encode(self, field: &str) -> u64;
}

/// One PE64 argument or result in the generated adapter (full 64-bit pointers,
/// handles, `usize`, and `isize`).
#[doc(hidden)]
pub trait __CallbackWord64: Sized + sealed::Word64 {
    const KIND: u8;
    fn decode(bits: u64) -> Option<Self>;
    fn encode(self, field: &str) -> u64;
}

macro_rules! word_for {
    ($sealed:ident, $trait:ident, $ty:ty, $code:ident, |$bits:ident| $decode:expr, |$value:ident, $field:ident| $encode:expr) => {
        impl sealed::$sealed for $ty {}
        impl $trait for $ty {
            const KIND: u8 = kind::$code;
            fn decode($bits: u64) -> Option<Self> {
                $decode
            }
            fn encode(self, $field: &str) -> u64 {
                let $value = self;
                $encode
            }
        }
    };
}

macro_rules! fixed_words {
    ($sealed:ident, $trait:ident) => {
        macro_rules! integer {
            ($ty:ty, $code:ident, $unsigned:ty) => {
                word_for!(
                    $sealed,
                    $trait,
                    $ty,
                    $code,
                    |bits| Some(<$unsigned>::try_from(bits).ok()? as Self),
                    |v, _field| v as $unsigned as u64
                );
            };
        }
        integer!(u8, U8, u8);
        integer!(i8, I8, u8);
        integer!(u16, U16, u16);
        integer!(i16, I16, u16);
        integer!(u32, U32, u32);
        integer!(i32, I32, u32);
        word_for!($sealed, $trait, u64, U64, |b| Some(b), |v, _f| v);
        word_for!($sealed, $trait, i64, I64, |b| Some(b as i64), |v, _f| v
            as u64);
        word_for!(
            $sealed,
            $trait,
            bool,
            BOOL,
            |b| (b <= 1).then_some(b != 0),
            |v, _f| u64::from(v)
        );
        word_for!(
            $sealed,
            $trait,
            f32,
            F32,
            |b| Some(f32::from_bits(<u32 as $trait>::decode(b)?)),
            |v, _f| u64::from(v.to_bits())
        );
        word_for!(
            $sealed,
            $trait,
            f64,
            F64,
            |b| Some(f64::from_bits(b)),
            |v, _f| v.to_bits()
        );
        word_for!($sealed, $trait, (), VOID, |_b| None, |_v, _f| 0);
    };
}

#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
mod word32 {
    use super::*;

    fixed_words!(Word, __CallbackWord);

    word_for!(
        Word,
        __CallbackWord,
        usize,
        USIZE,
        |b| Some(<u32 as __CallbackWord>::decode(b)? as usize),
        |v, f| u64::from(abi_at::<u32, _>(v, f))
    );
    word_for!(
        Word,
        __CallbackWord,
        isize,
        ISIZE,
        |b| Some(<i32 as __CallbackWord>::decode(b)? as isize),
        |v, f| abi_at::<i32, _>(v, f) as u32 as u64
    );
    word_for!(
        Word,
        __CallbackWord,
        Handle,
        HANDLE,
        |b| Some(Handle(<usize as __CallbackWord>::decode(b)?)),
        |v, f| u64::from(abi_at::<Handle32, _>(v, f).0)
    );

    impl<T> sealed::Word for *mut T {}
    impl<T> __CallbackWord for *mut T {
        const KIND: u8 = kind::MUT;
        fn decode(bits: u64) -> Option<Self> {
            Some(ptr::with_exposed_provenance_mut(
                <usize as __CallbackWord>::decode(bits)?,
            ))
        }
        fn encode(self, field: &str) -> u64 {
            u64::from(abi_at::<Ptr32<T>, _>(self, field).addr())
        }
    }
    impl<T> sealed::Word for *const T {}
    impl<T> __CallbackWord for *const T {
        const KIND: u8 = kind::CONST;
        fn decode(bits: u64) -> Option<Self> {
            Some(ptr::with_exposed_provenance(
                <usize as __CallbackWord>::decode(bits)?,
            ))
        }
        fn encode(self, field: &str) -> u64 {
            u64::from(abi_at::<ConstPtr32<T>, _>(self, field).addr())
        }
    }
}

mod word64 {
    use super::*;

    fixed_words!(Word64, __CallbackWord64);

    word_for!(
        Word64,
        __CallbackWord64,
        usize,
        USIZE,
        |b| Some(b as usize),
        |v, _f| v as u64
    );
    word_for!(
        Word64,
        __CallbackWord64,
        isize,
        ISIZE,
        |b| Some(b as isize),
        |v, _f| v as u64
    );
    word_for!(
        Word64,
        __CallbackWord64,
        Handle,
        HANDLE,
        |b| Some(Handle(b as usize)),
        |v, _f| v.0 as u64
    );

    impl<T> sealed::Word64 for *mut T {}
    impl<T> __CallbackWord64 for *mut T {
        const KIND: u8 = kind::MUT;
        fn decode(bits: u64) -> Option<Self> {
            Some(ptr::with_exposed_provenance_mut(bits as usize))
        }
        fn encode(self, _field: &str) -> u64 {
            self.addr() as u64
        }
    }
    impl<T> sealed::Word64 for *const T {}
    impl<T> __CallbackWord64 for *const T {
        const KIND: u8 = kind::CONST;
        fn decode(bits: u64) -> Option<Self> {
            Some(ptr::with_exposed_provenance(bits as usize))
        }
        fn encode(self, _field: &str) -> u64 {
            self.addr() as u64
        }
    }
}

// A pairing key, not authentication. Reject collisions instead of resolving
// them by function address (which may be folded) or by callback signature.
const fn key(text: &str) -> [u8; 8] {
    let mut hash = 0xcbf29ce484222325u64;
    let mut i = 0;
    while i < text.len() {
        hash = (hash ^ text.as_bytes()[i] as u64).wrapping_mul(0x100000001b3);
        i += 1;
    }
    hash.to_le_bytes()
}

impl Descriptor {
    #[doc(hidden)]
    pub const fn new(name: &str, signature: &str, result: u8, args: &[u8]) -> Self {
        assert!(
            args.len() <= wire::ARGS,
            "too many WoW64 callback parameters"
        );
        let mut record = [0; wire::SIZE];
        record
            .first_chunk_mut::<4>()
            .unwrap()
            .copy_from_slice(&wire::VERSION.to_le_bytes());
        record[4] = result;
        record[5] = args.len() as u8;
        let mut i = 0;
        while i < args.len() {
            assert!(args[i] != kind::VOID, "empty WoW64 callback parameter");
            record[8 + i] = args[i];
            i += 1;
        }
        let id = key(name);
        let signature = key(signature);
        i = 0;
        while i < 8 {
            record[32 + i] = id[i];
            record[40 + i] = signature[i];
            i += 1;
        }
        Self(record)
    }
}

// None is an identity-only probe. Some(&[]) is a real zero-argument call.
type Invoke = unsafe fn(&Descriptor, Option<&[u64]>) -> Option<u64>;

#[doc(hidden)]
#[repr(C)]
pub struct __CallbackAdapter {
    info: &'static Descriptor,
    expected: Descriptor,
    invoke: Option<Invoke>,
}
const _: () = assert!(size_of::<__CallbackAdapter>() == wire::SIZE + 16);

impl __CallbackAdapter {
    /// # Safety
    /// `invoke` must implement the ABI described by the linked `info` record.
    pub const unsafe fn new(
        info: &'static Descriptor,
        expected: Descriptor,
        invoke: Invoke,
    ) -> Self {
        Self {
            info,
            expected,
            invoke: Some(invoke),
        }
    }

    fn matches(&self, info: &Descriptor, address: u64) -> bool {
        if self.expected != *info {
            return false;
        }
        match self.invoke {
            None => address == 0,
            // SAFETY: all compiled adapters accept an identity-only probe.
            Some(run) => address != 0 && unsafe { run(info, None) } == Some(0),
        }
    }

    fn index_in(&self, cb_start: usize, cb_stop: usize) -> Option<usize> {
        let addr = ptr::from_ref(self.info).addr();
        if addr < cb_start || addr >= cb_stop {
            return None;
        }
        let offset = addr - cb_start;
        offset
            .is_multiple_of(wire::SIZE)
            .then_some(offset / wire::SIZE)
    }
}

#[derive(Clone, Copy)]
struct Section {
    cb_start: *const u8,
    cb_stop: *const u8,
    ad_start: *const u8,
    ad_stop: *const u8,
}

// Both sections must exist even for a program with no callbacks. Keep section
// names short (<= 16 bytes, valid C identifiers) and linker boundary symbols
// local to this image in the presence of other DSOs.
macro_rules! callback_section {
    (
        $mod_name:ident,
        cb_elf = $cb_elf:literal,
        ad_elf = $ad_elf:literal,
        cb_macho = $cb_macho:literal,
        ad_macho = $ad_macho:literal,
        cb_macho_start = $cb_macho_start:literal,
        cb_macho_stop = $cb_macho_stop:literal,
        ad_macho_start = $ad_macho_start:literal,
        ad_macho_stop = $ad_macho_stop:literal,
        cb_start = $cb_start:ident,
        cb_stop = $cb_stop:ident,
        ad_start = $ad_start:ident,
        ad_stop = $ad_stop:ident,
        hidden_cb = $hidden_cb:literal,
        hidden_ad = $hidden_ad:literal
    ) => {
        mod $mod_name {
            use super::{__CallbackAdapter, Descriptor, Section};

            #[used]
            #[cfg_attr(target_os = "macos", unsafe(link_section = $cb_macho))]
            #[cfg_attr(not(target_os = "macos"), unsafe(link_section = $cb_elf))]
            static ANCHOR: Descriptor = Descriptor::ANCHOR;
            #[used]
            #[cfg_attr(target_os = "macos", unsafe(link_section = $ad_macho))]
            #[cfg_attr(not(target_os = "macos"), unsafe(link_section = $ad_elf))]
            static EMPTY: __CallbackAdapter = __CallbackAdapter {
                info: &ANCHOR,
                expected: Descriptor::ANCHOR,
                invoke: None,
            };
            #[cfg(target_os = "macos")]
            unsafe extern "C" {
                #[link_name = $cb_macho_start]
                static $cb_start: u8;
                #[link_name = $cb_macho_stop]
                static $cb_stop: u8;
                #[link_name = $ad_macho_start]
                static $ad_start: u8;
                #[link_name = $ad_macho_stop]
                static $ad_stop: u8;
            }
            #[cfg(not(target_os = "macos"))]
            unsafe extern "C" {
                static $cb_start: u8;
                static $cb_stop: u8;
                static $ad_start: u8;
                static $ad_stop: u8;
            }
            #[cfg(not(target_os = "macos"))]
            core::arch::global_asm!($hidden_cb, $hidden_ad);

            pub(super) fn section() -> Section {
                Section {
                    cb_start: &raw const $cb_start,
                    cb_stop: &raw const $cb_stop,
                    ad_start: &raw const $ad_start,
                    ad_stop: &raw const $ad_stop,
                }
            }
        }
    };
}

#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
callback_section!(
    sec_pe32,
    cb_elf = "winelib_cb",
    ad_elf = "winelib_ad",
    cb_macho = "__DATA_CONST,__winelib_cb",
    ad_macho = "__DATA,__winelib_ad",
    cb_macho_start = "\x01section$start$__DATA_CONST$__winelib_cb",
    cb_macho_stop = "\x01section$end$__DATA_CONST$__winelib_cb",
    ad_macho_start = "\x01section$start$__DATA$__winelib_ad",
    ad_macho_stop = "\x01section$end$__DATA$__winelib_ad",
    cb_start = __start_winelib_cb,
    cb_stop = __stop_winelib_cb,
    ad_start = __start_winelib_ad,
    ad_stop = __stop_winelib_ad,
    hidden_cb = ".hidden __start_winelib_cb, __stop_winelib_cb",
    hidden_ad = ".hidden __start_winelib_ad, __stop_winelib_ad"
);

#[cfg(any(
    all(
        winelib_target = "x86_64",
        any(target_os = "macos", target_arch = "aarch64")
    ),
    all(target_os = "macos", winelib_target = "dual"),
    all(target_arch = "aarch64", winelib_target = "dual")
))]
callback_section!(
    sec_pe64,
    cb_elf = "winelib_cb64",
    ad_elf = "winelib_ad64",
    cb_macho = "__DATA_CONST,__winelib_cb64",
    ad_macho = "__DATA,__winelib_ad64",
    cb_macho_start = "\x01section$start$__DATA_CONST$__winelib_cb64",
    cb_macho_stop = "\x01section$end$__DATA_CONST$__winelib_cb64",
    ad_macho_start = "\x01section$start$__DATA$__winelib_ad64",
    ad_macho_stop = "\x01section$end$__DATA$__winelib_ad64",
    cb_start = __start_winelib_cb64,
    cb_stop = __stop_winelib_cb64,
    ad_start = __start_winelib_ad64,
    ad_stop = __stop_winelib_ad64,
    hidden_cb = ".hidden __start_winelib_cb64, __stop_winelib_cb64",
    hidden_ad = ".hidden __start_winelib_ad64, __stop_winelib_ad64"
);

#[cfg(all(
    target_arch = "aarch64",
    any(winelib_target = "aarch64", winelib_target = "dual")
))]
callback_section!(
    sec_aarch64,
    cb_elf = "winelib_cba64",
    ad_elf = "winelib_ada64",
    cb_macho = "__DATA_CONST,__winelib_cba64",
    ad_macho = "__DATA,__winelib_ada64",
    cb_macho_start = "\x01section$start$__DATA_CONST$__winelib_cba64",
    cb_macho_stop = "\x01section$end$__DATA_CONST$__winelib_cba64",
    ad_macho_start = "\x01section$start$__DATA$__winelib_ada64",
    ad_macho_stop = "\x01section$end$__DATA$__winelib_ada64",
    cb_start = __start_winelib_cba64,
    cb_stop = __stop_winelib_cba64,
    ad_start = __start_winelib_ada64,
    ad_stop = __stop_winelib_ada64,
    hidden_cb = ".hidden __start_winelib_cba64, __stop_winelib_cba64",
    hidden_ad = ".hidden __start_winelib_ada64, __stop_winelib_ada64"
);

struct Entry {
    info: Descriptor,
    address: u64,
    adapter: Option<&'static __CallbackAdapter>,
}
struct Table {
    cb_start: usize,
    cb_stop: usize,
    is_pe64: bool,
    entries: Vec<Entry>,
}
static TABLE: OnceLock<Table> = OnceLock::new();

fn count(sec: Section) -> Option<usize> {
    let bytes = sec.cb_stop.addr().checked_sub(sec.cb_start.addr())?;
    let adapters = sec.ad_stop.addr().checked_sub(sec.ad_start.addr())?;
    let n = bytes / wire::SIZE;
    (n > 0
        && n <= wire::LIMIT
        && sec.cb_start.cast::<Descriptor>().is_aligned()
        && sec.ad_start.cast::<__CallbackAdapter>().is_aligned()
        && n * wire::SIZE == bytes
        && n * size_of::<__CallbackAdapter>() == adapters)
        .then_some(n)
}

// SAFETY: the linker concatenates retained records of the indicated aligned
// types, and `count` checked both extents. Read individual statics, not an
// invented Rust slice spanning multiple allocations.
unsafe fn linked<T>(start: *const u8, i: usize) -> &'static T {
    unsafe { &*ptr::with_exposed_provenance(start.addr() + i * size_of::<T>()) }
}

fn bind_adapters(sec: Section, mut entries: Vec<Entry>, n: usize) -> Option<Vec<Entry>> {
    if !entries.iter().any(|e| e.info == Descriptor::ANCHOR) {
        return None;
    }
    let cb_start = sec.cb_start.addr();
    let cb_stop = sec.cb_stop.addr();
    // A bijection, not a parallel-order assumption. The duplicate record is
    // part of the adapter so a stale descriptor or misdirected relocation fails.
    for i in 0..n {
        let a = unsafe { linked::<__CallbackAdapter>(sec.ad_start, i) };
        let e = entries.get_mut(a.index_in(cb_start, cb_stop)?)?;
        if e.adapter.is_some() || !a.matches(&e.info, e.address) {
            return None;
        }
        e.adapter = Some(a);
    }
    Some(entries)
}

fn validate_rows(
    manifest: &[u8],
    n: usize,
    guest: RangeInclusive<usize>,
    is_pe64: bool,
    info_at: impl Fn(usize) -> Descriptor,
) -> Option<Vec<Entry>> {
    let mut entries = Vec::<Entry>::new();
    entries.try_reserve_exact(n).ok()?;
    let width = if is_pe64 { 8 } else { 4 };
    let row_width = wire::SIZE + width;
    let (rows, addresses) = manifest.split_at_checked(n * row_width)?;
    if addresses.len() != n * width {
        return None;
    }
    for (i, row) in rows.chunks_exact(row_width).enumerate() {
        let info = info_at(i);
        let address_row = addresses.get(width * i..width * (i + 1))?;
        let bytes = &row[wire::SIZE..];
        let address = if is_pe64 {
            u64::from_le_bytes(bytes.try_into().ok()?)
        } else {
            u64::from(u32::from_le_bytes(bytes.try_into().ok()?))
        };
        if !info.valid()
            || info.0 != row[..wire::SIZE]
            || bytes != address_row
            || (address != 0 && !guest.contains(&usize::try_from(address).ok()?))
            || (info == Descriptor::ANCHOR) != (address == 0)
            || entries
                .iter()
                .any(|e| e.info.id() == info.id() || e.address == address)
        {
            return None;
        }
        entries.push(Entry {
            info,
            address,
            adapter: None,
        });
    }
    Some(entries)
}

unsafe fn init_with(
    sec: Section,
    is_pe64: bool,
    address: u64,
    lowest: usize,
    highest: usize,
) -> bool {
    let Some(n) = count(sec) else { return false };
    let (align, expected) = if is_pe64 {
        (8, wire::header_64(n))
    } else {
        (4, wire::header(n))
    };
    let guest = lowest..=highest;
    let Ok(start) = usize::try_from(address) else {
        return false;
    };
    if TABLE.get().is_some()
        || address == 0
        || !address.is_multiple_of(align)
        || !guest.contains(&start)
        || start
            .checked_add(expected[1] as usize - 1)
            .is_none_or(|end| end > highest)
    {
        return false;
    }
    let base = ptr::with_exposed_provenance::<u8>(start);
    if unsafe { base.cast::<[u32; 4]>().read() } != expected {
        return false;
    }
    let data = unsafe { core::slice::from_raw_parts(base.add(16), expected[1] as usize - 16) };
    // count checked the linked section extent and alignment before reading rows.
    validate_rows(data, n, guest, is_pe64, |i| unsafe {
        *linked::<Descriptor>(sec.cb_start, i)
    })
    .and_then(|entries| bind_adapters(sec, entries, n))
    .is_some_and(|entries| {
        TABLE
            .set(Table {
                cb_start: sec.cb_start.addr(),
                cb_stop: sec.cb_stop.addr(),
                is_pe64,
                entries,
            })
            .is_ok()
    })
}

/// SAFETY: the paired PE supplies its checked, read-only static manifest.
/// Validate the exact size against this ELF before reading the tail. Startup
/// has not published the process instance yet; use the queried limits directly.
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
pub(super) unsafe fn init(address: u32, lowest: usize, highest: usize) -> bool {
    unsafe {
        init_with(
            sec_pe32::section(),
            false,
            u64::from(address),
            lowest,
            highest,
        )
    }
}

/// SAFETY: the paired PE64 (`x86_64` / ARM64EC) bridge supplies its checked,
/// read-only static manifest.
#[cfg(any(
    all(
        winelib_target = "x86_64",
        any(target_os = "macos", target_arch = "aarch64")
    ),
    all(target_os = "macos", winelib_target = "dual"),
    all(target_arch = "aarch64", winelib_target = "dual")
))]
pub(super) unsafe fn init_pe64(address: u64, lowest: usize, highest: usize) -> bool {
    unsafe { init_with(sec_pe64::section(), true, address, lowest, highest) }
}

/// SAFETY: the paired pure ARM64 (`aarch64`) PE64 bridge supplies its checked,
/// read-only static manifest.
#[cfg(all(
    target_arch = "aarch64",
    any(winelib_target = "aarch64", winelib_target = "dual")
))]
pub(super) unsafe fn init_aarch64(address: u64, lowest: usize, highest: usize) -> bool {
    unsafe { init_with(sec_aarch64::section(), true, address, lowest, highest) }
}

/// SAFETY: the current Wine thread has resumed its live app stack. `data`
/// points to the matching entry's writable, synchronous PE packet.
pub(super) unsafe fn dispatch(data: *mut c_void) -> i32 {
    const INVALID: i32 = 0xc000000d_u32 as i32;
    let Some(instance) = super::INSTANCE.get() else {
        return INVALID;
    };
    let words = data.cast::<u64>();
    let in_range = |count: usize| {
        words.addr() >= instance.lowest
            && words
                .addr()
                .checked_add(count * size_of::<u64>() - 1)
                .is_some_and(|last| last <= instance.highest)
    };
    if !in_range(4) {
        return INVALID;
    }
    let tag = unsafe { words.read_unaligned() };
    let index = (tag as u32 >> 16) as usize;
    let Some(table) = TABLE.get() else {
        return INVALID;
    };
    let Some(entry) = table.entries.get(index) else {
        return INVALID;
    };
    let Some(run) = entry.adapter.and_then(|a| a.invoke) else {
        return INVALID;
    };
    let n = entry.info.0[5] as usize;
    let expected_packet = if table.is_pe64 {
        wire::packet_64(index, n)
    } else {
        wire::packet(index, n)
    };
    if tag != expected_packet
        || !in_range(n + 4)
        || unsafe { words.add(1).read_unaligned() } != entry.info.id()
        || unsafe { words.add(2).read_unaligned() } != entry.address
        || unsafe { words.add(3).read_unaligned() } != 0
    {
        return INVALID;
    }
    let mut args = [0; wire::ARGS];
    for (i, arg) in args[..n].iter_mut().enumerate() {
        *arg = unsafe { words.add(4 + i).read_unaligned() };
    }
    let result = match std::panic::catch_unwind(|| unsafe { run(&entry.info, Some(&args[..n])) }) {
        Ok(Some(bits)) => bits,
        Ok(None) => return INVALID,
        Err(_) => fatal(format_args!("paired callback {index} panicked")),
    };
    let ack = if table.is_pe64 {
        wire::ACK ^ entry.address
    } else {
        wire::ACK | entry.address
    };
    unsafe {
        words.add(3).write_unaligned(result);
        words.add(2).write_unaligned(ack);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    static CALLS: AtomicUsize = AtomicUsize::new(0);

    fn descriptor(name: &str) -> Descriptor {
        let descriptor = Descriptor::new(name, "fn()", kind::U32, &[]);
        assert!(descriptor.valid());
        descriptor
    }

    fn check_rows(
        rows: &[(Descriptor, u64)],
        guest: RangeInclusive<usize>,
        width: usize,
    ) -> Option<Vec<u64>> {
        let mut bytes = Vec::new();
        for (info, address) in rows {
            bytes.extend_from_slice(&info.0);
            bytes.extend_from_slice(&address.to_le_bytes()[..width]);
        }
        for (_, address) in rows {
            bytes.extend_from_slice(&address.to_le_bytes()[..width]);
        }
        validate_rows(&bytes, rows.len(), guest, width == 8, |i| rows[i].0)
            .map(|entries| entries.iter().map(|e| e.address).collect())
    }

    #[winelib_macros::pe64_callback]
    fn first() -> u32 {
        CALLS.fetch_add(1, Relaxed);
        42
    }
    #[winelib_macros::pe64_callback]
    fn second() -> u32 {
        CALLS.fetch_add(1, Relaxed);
        42
    }

    #[test]
    fn swapped_invoke_relocations_fail_before_the_body_runs() {
        let a = first.0;
        let b = second.0;
        for (own, other) in [(a, b), (b, a)] {
            assert!(own.matches(own.info, 1));
            let wrong = __CallbackAdapter {
                info: own.info,
                expected: own.expected,
                invoke: other.invoke,
            };
            assert!(!wrong.matches(own.info, 1));
            assert_eq!(unsafe { wrong.invoke.unwrap()(own.info, Some(&[])) }, None);
        }
        assert_eq!(CALLS.load(Relaxed), 0);
        assert_eq!(unsafe { a.invoke.unwrap()(a.info, Some(&[])) }, Some(42));
        assert_eq!(CALLS.load(Relaxed), 1);
    }

    #[test]
    fn index_in_rejects_foreign_section_descriptors() {
        let adapter = first.0;
        let start = ptr::from_ref(adapter.info).addr();
        let stop = start + wire::SIZE;
        assert_eq!(adapter.index_in(start, stop), Some(0));
        assert_eq!(adapter.index_in(stop, stop + wire::SIZE), None);
        assert_eq!(
            adapter.index_in(start.saturating_sub(wire::SIZE), start),
            None
        );
    }

    #[test]
    fn callback64_preserves_full_64bit_addresses() {
        let null = Callback64::<fn(u32) -> u32>::default();
        assert!(null.is_null());
        assert_eq!(null.addr(), 0);

        let high = 0x1234_5678_9abc_def0_u64;
        let cb = Callback64::<fn(u32) -> u32>::from_addr(high);
        assert!(!cb.is_null());
        assert_eq!(cb.addr(), high);
    }

    #[test]
    fn pe64_callback_word_round_trips_above_4gib() {
        let u_val = 0x1_2345_6789_abcd_usize;
        assert_eq!(
            <usize as __CallbackWord64>::decode(<usize as __CallbackWord64>::encode(u_val, "u")),
            Some(u_val)
        );
        assert_eq!(
            <usize as __CallbackWord64>::decode(<usize as __CallbackWord64>::encode(
                usize::MAX,
                "u_max"
            )),
            Some(usize::MAX)
        );

        let i_val = -0x1_2345_6789_abcd_isize;
        assert_eq!(
            <isize as __CallbackWord64>::decode(<isize as __CallbackWord64>::encode(i_val, "i")),
            Some(i_val)
        );
        assert_eq!(
            <isize as __CallbackWord64>::decode(<isize as __CallbackWord64>::encode(
                isize::MIN,
                "i_min"
            )),
            Some(isize::MIN)
        );
        assert_eq!(
            <isize as __CallbackWord64>::decode(<isize as __CallbackWord64>::encode(
                isize::MAX,
                "i_max"
            )),
            Some(isize::MAX)
        );

        let handle = Handle(0x1_fedc_ba98_7654);
        assert_eq!(
            <Handle as __CallbackWord64>::decode(<Handle as __CallbackWord64>::encode(handle, "h")),
            Some(handle)
        );

        let high_addr = 0x7fff_1234_5678_u64;
        let raw_const = ptr::with_exposed_provenance::<u64>(high_addr as usize);
        let raw_mut = ptr::with_exposed_provenance_mut::<u64>(high_addr as usize);
        assert_eq!(
            <*const u64 as __CallbackWord64>::decode(<*const u64 as __CallbackWord64>::encode(
                raw_const, "cp"
            ))
            .unwrap()
            .addr(),
            high_addr as usize
        );
        assert_eq!(
            <*mut u64 as __CallbackWord64>::decode(<*mut u64 as __CallbackWord64>::encode(
                raw_mut, "mp"
            ))
            .unwrap()
            .addr(),
            high_addr as usize
        );

        #[winelib_macros::pe64_callback]
        unsafe fn wide_echo(u: usize, i: isize, ro: *const u64, rw: *mut u64) -> *mut u64 {
            unsafe {
                *rw = (*ro).wrapping_add(u as u64).wrapping_add(i as u64);
            }
            rw
        }

        let input: u64 = 100;
        let mut output: u64 = 0;
        let ro_ptr: *const u64 = &input;
        let rw_ptr: *mut u64 = &mut output;
        let words = [
            <usize as __CallbackWord64>::encode(u_val, "u"),
            <isize as __CallbackWord64>::encode(i_val, "i"),
            <*const u64 as __CallbackWord64>::encode(ro_ptr, "ro"),
            <*mut u64 as __CallbackWord64>::encode(rw_ptr, "rw"),
        ];
        let adapter = wide_echo.0;
        let ret = unsafe { adapter.invoke.unwrap()(adapter.info, Some(&words)) };
        assert_eq!(ret, Some(rw_ptr.addr() as u64));
        assert_eq!(output, 100);
    }

    #[test]
    fn pe32_rows_validate_bounds_and_reject_bad_entries() {
        let a = descriptor("pe32_a");
        let b = descriptor("pe32_b");
        let guest = 0x1000..=0xffff_fffeusize;
        assert_eq!(
            check_rows(
                &[(a, 0x1000), (b, 0xffff_fffe), (Descriptor::ANCHOR, 0)],
                guest.clone(),
                4
            ),
            Some(vec![0x1000, 0xffff_fffe, 0])
        );
        assert!(check_rows(&[(a, 0xfff)], guest.clone(), 4).is_none());
        assert!(check_rows(&[(a, 0xffff_ffff)], guest.clone(), 4).is_none());
        assert!(check_rows(&[(Descriptor::ANCHOR, 0x1000)], guest.clone(), 4).is_none());
        assert!(check_rows(&[(a, 0)], 0..=0x7fff, 4).is_none());
        assert!(check_rows(&[(a, 0x1000), (a, 0x2000)], 0..=usize::MAX, 4).is_none());
        assert!(check_rows(&[(a, 0x1000), (b, 0x1000)], 0..=usize::MAX, 4).is_none());
        let bad = Descriptor::new("pe32_bad", "fn()", kind::F64 + 1, &[]);
        assert!(check_rows(&[(bad, 0x1000)], 0..=usize::MAX, 4).is_none());
        assert_eq!(
            check_rows(&[(a, u32::MAX.into())], 0..=usize::MAX, 4),
            Some(vec![u32::MAX.into()])
        );
    }

    #[test]
    fn pe64_rows_validate_wide_addresses_and_bounds() {
        let a = descriptor("pe64_a");
        let wide = 0x1_2345_6789u64;
        let high = 0x7fff_ffff_ffffusize;
        let guest = 0x1000..=high;
        assert_eq!(check_rows(&[(a, wide)], guest.clone(), 8), Some(vec![wide]));
        assert_eq!(
            check_rows(&[(a, high as u64)], guest.clone(), 8),
            Some(vec![high as u64])
        );
        assert!(check_rows(&[(a, 0xfff)], guest.clone(), 8).is_none());
        assert!(check_rows(&[(a, high as u64 + 1)], guest.clone(), 8).is_none());
        assert!(check_rows(&[(a, wide)], 0x1000..=0xffff_ffff, 8).is_none());
        assert!(check_rows(&[(Descriptor::ANCHOR, wide)], guest.clone(), 8).is_none());
        assert!(check_rows(&[(a, 0)], 0..=high, 8).is_none());
    }

    #[test]
    fn rows_reject_manifest_and_descriptor_mismatches() {
        let a = descriptor("shape_a");
        let b = descriptor("shape_b");
        for width in [4usize, 8] {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&a.0);
            bytes.extend_from_slice(&0x1000u64.to_le_bytes()[..width]);
            let address = bytes[wire::SIZE..].to_vec();
            bytes.extend_from_slice(&address);
            let guest = 0x1000..=0x2000;
            assert!(validate_rows(&bytes, 1, guest.clone(), width == 8, |_| a).is_some());
            assert!(validate_rows(&bytes, 1, guest.clone(), width == 8, |_| b).is_none());
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert!(validate_rows(&trailing, 1, guest.clone(), width == 8, |_| a).is_none());
            let mut table_mismatch = bytes.clone();
            let index = table_mismatch.len() - width;
            table_mismatch[index] ^= 1;
            assert!(validate_rows(&table_mismatch, 1, guest, width == 8, |_| a).is_none());
        }
    }
}
