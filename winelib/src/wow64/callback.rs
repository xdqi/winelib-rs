//! Static WoW64 callback identities, adapters and process-wide PE32 entries.
//! The caller of `dispatch` owns the current thread's live stack pair. Nothing
//! in the published table points into that pair or a registration frame.
use super::Handle;
#[cfg(not(all(target_os = "macos", winelib_target = "x86_64")))]
use super::{ConstPtr32, Handle32, Ptr32};
#[cfg(not(all(target_os = "macos", winelib_target = "x86_64")))]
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

    fn resolve_addr(self, field: &str) -> u64 {
        let entry = self.0.index().and_then(|i| TABLE.get()?.get(i));
        match entry {
            Some(e) if e.info == self.0.expected && e.address != 0 => e.address,
            _ => fatal(format_args!("{field}: no matching WoW64 callback entry")),
        }
    }
}

impl<F> Abi<Callback32<F>> for Token<F> {
    fn convert(self, field: &str) -> Callback32<F> {
        let address = self.resolve_addr(field);
        let Ok(address) = u32::try_from(address) else {
            fatal(format_args!("{field}: callback entry {address:#x} exceeds u32"));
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
        Callback64::from_addr(self.resolve_addr(field))
    }
}

impl<F> Abi<Callback64<F>> for Option<Token<F>> {
    fn convert(self, field: &str) -> Callback64<F> {
        self.map_or_else(Callback64::default, |t| t.convert(field))
    }
}

mod sealed {
    pub trait Word {}
}

/// One argument or result in the generated adapter. Carry raw, zero-padded
/// bits on the wire. Sign extension, including LPARAM, happens on decode.
#[doc(hidden)]
pub trait __CallbackWord: Sized + sealed::Word {
    const KIND: u8;
    fn decode(bits: u64) -> Option<Self>;
    fn encode(self, field: &str) -> u64;
}

macro_rules! word {
    ($ty:ty, $code:ident, |$bits:ident| $decode:expr, |$value:ident, $field:ident| $encode:expr) => {
        impl sealed::Word for $ty {}
        impl __CallbackWord for $ty {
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

macro_rules! integer {
    ($ty:ty, $code:ident, $unsigned:ty) => {
        word!(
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
word!(u64, U64, |b| Some(b), |v, _f| v);
word!(i64, I64, |b| Some(b as i64), |v, _f| v as u64);
word!(bool, BOOL, |b| (b <= 1).then_some(b != 0), |v, _f| {
    u64::from(v)
});
word!(
    f32,
    F32,
    |b| Some(f32::from_bits(u32::decode(b)?)),
    |v, _f| u64::from(v.to_bits())
);
word!(f64, F64, |b| Some(f64::from_bits(b)), |v, _f| v.to_bits());
word!((), VOID, |_b| None, |_v, _f| 0);
#[cfg(all(target_os = "macos", winelib_target = "x86_64"))]
mod word64 {
    use super::*;

    word!(usize, USIZE, |b| Some(b as usize), |v, _f| v as u64);
    word!(isize, ISIZE, |b| Some(b as isize), |v, _f| v as u64);
    word!(
        Handle,
        HANDLE,
        |b| Some(Handle(b as usize)),
        |v, _f| v.0 as u64
    );

    impl<T> sealed::Word for *mut T {}
    impl<T> __CallbackWord for *mut T {
        const KIND: u8 = kind::MUT;
        fn decode(bits: u64) -> Option<Self> {
            Some(ptr::with_exposed_provenance_mut(bits as usize))
        }
        fn encode(self, _field: &str) -> u64 {
            self.addr() as u64
        }
    }
    impl<T> sealed::Word for *const T {}
    impl<T> __CallbackWord for *const T {
        const KIND: u8 = kind::CONST;
        fn decode(bits: u64) -> Option<Self> {
            Some(ptr::with_exposed_provenance(bits as usize))
        }
        fn encode(self, _field: &str) -> u64 {
            self.addr() as u64
        }
    }
}

#[cfg(not(all(target_os = "macos", winelib_target = "x86_64")))]
mod word32 {
    use super::*;

    word!(usize, USIZE, |b| Some(u32::decode(b)? as usize), |v, f| {
        u64::from(abi_at::<u32, _>(v, f))
    });
    word!(
        isize,
        ISIZE,
        |b| Some(i32::decode(b)? as isize),
        |v, f| abi_at::<i32, _>(v, f) as u32 as u64
    );
    word!(
        Handle,
        HANDLE,
        |b| Some(Handle(usize::decode(b)?)),
        |v, f| u64::from(abi_at::<Handle32, _>(v, f).0)
    );

    impl<T> sealed::Word for *mut T {}
    impl<T> __CallbackWord for *mut T {
        const KIND: u8 = kind::MUT;
        fn decode(bits: u64) -> Option<Self> {
            Some(ptr::with_exposed_provenance_mut(usize::decode(bits)?))
        }
        fn encode(self, field: &str) -> u64 {
            u64::from(abi_at::<Ptr32<T>, _>(self, field).addr())
        }
    }
    impl<T> sealed::Word for *const T {}
    impl<T> __CallbackWord for *const T {
        const KIND: u8 = kind::CONST;
        fn decode(bits: u64) -> Option<Self> {
            Some(ptr::with_exposed_provenance(usize::decode(bits)?))
        }
        fn encode(self, field: &str) -> u64 {
            u64::from(abi_at::<ConstPtr32<T>, _>(self, field).addr())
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

    fn index(&self) -> Option<usize> {
        let offset = ptr::from_ref(self.info)
            .addr()
            .checked_sub((&raw const __start_winelib_cb).addr())?;
        offset
            .is_multiple_of(wire::SIZE)
            .then_some(offset / wire::SIZE)
    }
}

// Both sections must exist even for a program with no callbacks. Keep section
// names short (<= 16 bytes, valid C identifiers) and linker boundary symbols
// local to this image in the presence of other DSOs.
#[used]
#[cfg_attr(target_os = "macos", unsafe(link_section = "__DATA_CONST,__winelib_cb"))]
#[cfg_attr(not(target_os = "macos"), unsafe(link_section = "winelib_cb"))]
static ANCHOR: Descriptor = Descriptor::ANCHOR;
#[used]
#[cfg_attr(target_os = "macos", unsafe(link_section = "__DATA,__winelib_ad"))]
#[cfg_attr(not(target_os = "macos"), unsafe(link_section = "winelib_ad"))]
static EMPTY: __CallbackAdapter = __CallbackAdapter {
    info: &ANCHOR,
    expected: Descriptor::ANCHOR,
    invoke: None,
};
#[cfg(target_os = "macos")]
unsafe extern "C" {
    #[link_name = "\x01section$start$__DATA_CONST$__winelib_cb"]
    static __start_winelib_cb: u8;
    #[link_name = "\x01section$end$__DATA_CONST$__winelib_cb"]
    static __stop_winelib_cb: u8;
    #[link_name = "\x01section$start$__DATA$__winelib_ad"]
    static __start_winelib_ad: u8;
    #[link_name = "\x01section$end$__DATA$__winelib_ad"]
    static __stop_winelib_ad: u8;
}
#[cfg(not(target_os = "macos"))]
unsafe extern "C" {
    static __start_winelib_cb: u8;
    static __stop_winelib_cb: u8;
    static __start_winelib_ad: u8;
    static __stop_winelib_ad: u8;
}
#[cfg(not(target_os = "macos"))]
core::arch::global_asm!(
    ".hidden __start_winelib_cb, __stop_winelib_cb",
    ".hidden __start_winelib_ad, __stop_winelib_ad",
);

struct Entry {
    info: Descriptor,
    address: u64,
    adapter: Option<&'static __CallbackAdapter>,
}
static TABLE: OnceLock<Vec<Entry>> = OnceLock::new();

fn count() -> Option<usize> {
    let bytes = (&raw const __stop_winelib_cb)
        .addr()
        .checked_sub((&raw const __start_winelib_cb).addr())?;
    let adapters = (&raw const __stop_winelib_ad)
        .addr()
        .checked_sub((&raw const __start_winelib_ad).addr())?;
    let n = bytes / wire::SIZE;
    (n > 0
        && n <= wire::LIMIT
        && (&raw const __start_winelib_cb)
            .cast::<Descriptor>()
            .is_aligned()
        && (&raw const __start_winelib_ad)
            .cast::<__CallbackAdapter>()
            .is_aligned()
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

fn bind_adapters(mut entries: Vec<Entry>, n: usize) -> Option<Vec<Entry>> {
    if !entries.iter().any(|e| e.info == Descriptor::ANCHOR) {
        return None;
    }
    // A bijection, not a parallel-order assumption. The duplicate record is
    // part of the adapter so a stale descriptor or misdirected relocation fails.
    for i in 0..n {
        let a = unsafe { linked::<__CallbackAdapter>(&raw const __start_winelib_ad, i) };
        let e = entries.get_mut(a.index()?)?;
        if e.adapter.is_some() || !a.matches(&e.info, e.address) {
            return None;
        }
        e.adapter = Some(a);
    }
    Some(entries)
}

#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
fn validate(manifest: &[u8], n: usize, guest: RangeInclusive<usize>) -> Option<Vec<Entry>> {
    let mut entries = Vec::<Entry>::new();
    entries.try_reserve_exact(n).ok()?;
    let (rows, addresses) = manifest.split_at_checked(n * (wire::SIZE + 4))?;
    if addresses.len() != n * 4 {
        return None;
    }
    let (rows, _) = rows.as_chunks::<{ wire::SIZE + 4 }>();
    for (i, row) in rows.iter().enumerate() {
        let info = unsafe { *linked::<Descriptor>(&raw const __start_winelib_cb, i) };
        let address = u64::from(u32::from_le_bytes(row[wire::SIZE..].try_into().ok()?));
        if !info.valid()
            || info.0 != row[..wire::SIZE]
            || row[wire::SIZE..] != addresses[4 * i..4 * i + 4]
            || (info == Descriptor::ANCHOR) != (address == 0)
            || (address != 0 && !guest.contains(&(address as usize)))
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
    bind_adapters(entries, n)
}

fn validate_pe64(manifest: &[u8], n: usize, guest: RangeInclusive<usize>) -> Option<Vec<Entry>> {
    let mut entries = Vec::<Entry>::new();
    entries.try_reserve_exact(n).ok()?;
    let (rows, addresses) = manifest.split_at_checked(n * (wire::SIZE + 8))?;
    if addresses.len() != n * 8 {
        return None;
    }
    let (rows, _) = rows.as_chunks::<{ wire::SIZE + 8 }>();
    for (i, row) in rows.iter().enumerate() {
        let info = unsafe { *linked::<Descriptor>(&raw const __start_winelib_cb, i) };
        let address = u64::from_le_bytes(row[wire::SIZE..].try_into().ok()?);
        if !info.valid()
            || info.0 != row[..wire::SIZE]
            || row[wire::SIZE..] != addresses[8 * i..8 * i + 8]
            || (info == Descriptor::ANCHOR) != (address == 0)
            || (address != 0 && !usize::try_from(address).is_ok_and(|a| guest.contains(&a)))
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
    bind_adapters(entries, n)
}

unsafe fn init_with(
    address: u64,
    align: u64,
    expected: [u32; 4],
    n: usize,
    lowest: usize,
    highest: usize,
    check: fn(&[u8], usize, RangeInclusive<usize>) -> Option<Vec<Entry>>,
) -> bool {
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
    check(data, n, guest).is_some_and(|entries| TABLE.set(entries).is_ok())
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
    let Some(n) = count() else { return false };
    unsafe {
        init_with(
            u64::from(address),
            4,
            wire::header(n),
            n,
            lowest,
            highest,
            validate,
        )
    }
}

/// SAFETY: the paired PE64 bridge supplies its checked, read-only static manifest.
/// Validate the exact size against this Mach-O before reading the tail.
pub(super) unsafe fn init_pe64(address: u64, lowest: usize, highest: usize) -> bool {
    let Some(n) = count() else { return false };
    unsafe {
        init_with(
            address,
            8,
            wire::header_64(n),
            n,
            lowest,
            highest,
            validate_pe64,
        )
    }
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
    let Some(entry) = TABLE.get().and_then(|v| v.get(index)) else {
        return INVALID;
    };
    let Some(run) = entry.adapter.and_then(|a| a.invoke) else {
        return INVALID;
    };
    let n = entry.info.0[5] as usize;
    let expected_packet = if cfg!(all(target_os = "macos", winelib_target = "x86_64")) {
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
        Err(_) => fatal(format_args!("WoW64 callback {index} panicked")),
    };
    let ack = if cfg!(all(target_os = "macos", winelib_target = "x86_64")) {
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

    #[winelib_macros::wow64_callback]
    fn first() -> u32 {
        CALLS.fetch_add(1, Relaxed);
        42
    }
    #[winelib_macros::wow64_callback]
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
    fn callback64_preserves_full_64bit_addresses() {
        let null = Callback64::<fn(u32) -> u32>::default();
        assert!(null.is_null());
        assert_eq!(null.addr(), 0);

        let high = 0x1234_5678_9abc_def0_u64;
        let cb = Callback64::<fn(u32) -> u32>::from_addr(high);
        assert!(!cb.is_null());
        assert_eq!(cb.addr(), high);
    }

    #[cfg(all(target_os = "macos", winelib_target = "x86_64"))]
    #[test]
    fn pe64_callback_word_round_trips_above_4gib() {
        let u_val = 0x1_2345_6789_abcd_usize;
        assert_eq!(usize::decode(usize::encode(u_val, "u")), Some(u_val));
        assert_eq!(
            usize::decode(usize::encode(usize::MAX, "u_max")),
            Some(usize::MAX)
        );

        let i_val = -0x1_2345_6789_abcd_isize;
        assert_eq!(isize::decode(isize::encode(i_val, "i")), Some(i_val));
        assert_eq!(
            isize::decode(isize::encode(isize::MIN, "i_min")),
            Some(isize::MIN)
        );
        assert_eq!(
            isize::decode(isize::encode(isize::MAX, "i_max")),
            Some(isize::MAX)
        );

        let handle = Handle(0x1_fedc_ba98_7654);
        assert_eq!(Handle::decode(Handle::encode(handle, "h")), Some(handle));

        let high_addr = 0x7fff_1234_5678_u64;
        let raw_const = ptr::with_exposed_provenance::<u64>(high_addr as usize);
        let raw_mut = ptr::with_exposed_provenance_mut::<u64>(high_addr as usize);
        assert_eq!(
            <*const u64 as __CallbackWord>::decode(raw_const.encode("cp"))
                .unwrap()
                .addr(),
            high_addr as usize
        );
        assert_eq!(
            <*mut u64 as __CallbackWord>::decode(raw_mut.encode("mp"))
                .unwrap()
                .addr(),
            high_addr as usize
        );

        #[winelib_macros::wow64_callback]
        unsafe fn wide_echo(
            u: usize,
            i: isize,
            ro: *const u64,
            rw: *mut u64,
        ) -> *mut u64 {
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
            usize::encode(u_val, "u"),
            isize::encode(i_val, "i"),
            ro_ptr.encode("ro"),
            rw_ptr.encode("rw"),
        ];
        let adapter = wide_echo.0;
        let ret = unsafe { adapter.invoke.unwrap()(adapter.info, Some(&words)) };
        assert_eq!(ret, Some(rw_ptr.addr() as u64));
        assert_eq!(output, 100);
    }
}
