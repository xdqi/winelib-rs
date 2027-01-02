//! Call 32-bit Windows code from a 64-bit Linux application.
//!
//! In a `wow64` or `dual` application, the generated
//! PE32 bridge calls the DLL synchronously on the invoking Wine thread. A
//! callback can re-enter Rust on that thread before the original call returns.
//! Rust still has 64-bit pointers. The bridge does not walk or relocate data.
//!
//! # Preparing a buffer
//!
//! Prefer the binding module's `mem` alias: here it selects low storage,
//! whereas native bindings select [`crate::native`]. In the default `mixed`
//! policy, ordinary Rust memory may be above the guest's address limit.
//!
//! Use [`new`] for one record, [`wstr`] for read-only UTF-16, and a vector
//! for writable or counted data. Allocate every pointee separately. The
//! [`Wow64Allocator`] uses `allocator-api2` on stable Rust. Initial allocation
//! is fallible; infallible container growth can still abort. `low31` and
//! `low32` also constrain the application image, active stacks and new Rust
//! global allocations in Wine scopes, not arbitrary foreign memory.
//!
//! # What goes in a PE32 record?
//!
//! - A direct call accepts a Rust raw pointer. A pointer **field** occupies
//!   four bytes: [`Ptr32`] for writable data or [`ConstPtr32`] for read-only
//!   data. For `T **` the outer pointer points to a four-byte slot.
//! - A [`Handle`] is an opaque token, stored as [`Handle32`]. A handle is not
//!   a buffer, even if its numeric value looks like an address.
//! - A [`Token`] from `#[winelib::callback]` resolves to a [`Callback32`] code
//!   address. Keep callback state alive until unregistration and the end of
//!   all in-flight invocations, not just until registration returns. Delivery
//!   requires a live Winelib application or [worker](crate::thread) thread.
//!   A DLL-created thread lacks the required stack pair.
//!
//! Use [`crate::abi!`] for generated record literals. For a raw pointer,
//! [`Ptr32::try_from_ptr`] checks the numeric range for one element or accepts
//! null. For an **already valid** slice, [`ConstPtr32::try_from_slice`] checks
//! the whole range. Never construct a slice to validate an unknown address or
//! truncate a pointer first. Neither check proves a mapping or lifetime.
// Keep the WoW64 example out of targets that compile this module only for its
// PE64 callback types, where the WoW64 guest items are not exported.
#![cfg_attr(
    any(
        winelib_target = "wow64",
        winelib_target = "dual",
        all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
    ),
    doc = "\n```no_run\n# fn example() -> winelib::Result<()> {\nuse winelib::wow64::{self as mem, ConstPtr32};\n// Inside a running WoW64 application, after allocator initialization.\nlet owner = mem::vec![42_u32; 4]?;\nlet first = ConstPtr32::try_from_slice(&owner)?;\n// SAFETY: owner keeps four initialized values alive. No mutation,\n// reallocation, or foreign call can occur during this shared borrow.\nlet sum = unsafe { first.try_with_slice(4, |s| s.iter().sum::<u32>())? };\nassert_eq!(sum, 168);\n# Ok(())\n# }\n```\n"
)]
mod callback;
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
mod guest {
    fn guest_range() -> (usize, usize) {
        super::INSTANCE
            .get()
            .map_or((1, 0), |i| (i.lowest, i.highest))
    }
    include!("ptr32.rs");

    /// Borrow reachable bytes, otherwise keep a private copy through the call.
    #[doc(hidden)]
    pub fn __with_bytes<R>(src: &[u8], call: impl FnOnce(*const u8) -> R) -> Result<R> {
        if src.is_empty() {
            return Err(Error::InvalidLayout);
        }
        if ConstPtr32::try_from_slice(src).is_ok() {
            return Ok(call(src.as_ptr()));
        }
        let low = super::copy_slice(src)?;
        Ok(call(low.as_ptr()))
    }

    #[doc(hidden)]
    pub fn __with_optional_output<T: Copy, R>(
        dst: Option<&mut [T]>,
        call: impl FnOnce(*mut T) -> R,
    ) -> Result<R> {
        match dst {
            Some(s) => __with_output(s, call),
            None => Ok(call(core::ptr::null_mut())),
        }
    }

    // Only generated synchronous wrappers for initialized scalar elements use
    // this path. Preserve untouched bytes even on truncation or a failed call.
    #[doc(hidden)]
    pub fn __with_output<T: Copy, R>(dst: &mut [T], call: impl FnOnce(*mut T) -> R) -> Result<R> {
        if dst.is_empty() {
            return Err(Error::InvalidLayout);
        }
        if Ptr32::try_from_slice(dst).is_ok() {
            return Ok(call(dst.as_mut_ptr()));
        }
        let mut low = super::copy_slice(dst)?;
        let result = call(low.as_mut_ptr());
        dst.copy_from_slice(&low);
        Ok(result)
    }
}
mod reply;
mod transport;
use crate::{error as winelib_error, stack, thread, Error, MainResult, NtStatus, Result};
use stack::STATUS_UNSUCCESSFUL;
use std::{ffi::c_void, sync::OnceLock};

#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    target_arch = "aarch64",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
pub use crate::memory::wow64::*;
pub use callback::*;
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
pub use guest::{__with_bytes, __with_optional_output, __with_output, ConstPtr32, Ptr32};
#[doc(hidden)]
pub use reply::Wow64Reply as Reply;

/// An opaque pointer-shaped Windows token. Never use it for a borrowed buffer.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Handle(pub usize);
impl Handle {
    /// Test for zero, not for API-specific sentinels such as `INVALID_HANDLE_VALUE`.
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
    /// Construct the zero handle without acquiring any resource.
    pub const fn null() -> Self {
        Self(0)
    }
}
/// Four-byte storage for a [`Handle`] in a PE32 record. Does not own the resource.
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Handle32(pub u32);
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
impl Handle32 {
    /// Raw token bits, not a dereferenceable data address.
    pub const fn addr(self) -> u32 {
        self.0
    }
    /// Test for zero without interpreting other sentinel values.
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
}

#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
impl<T> Ptr32<T> {
    /// Construct a writable slot from checked PE32 data bits, not a handle.
    ///
    /// # Aborts
    ///
    /// Aborts for an invalid non-null slot. Use `try_from_ptr` for fallible
    /// preflight before narrowing an address.
    pub fn from_addr(address: u32) -> Self {
        crate::abi_at(
            std::ptr::with_exposed_provenance_mut::<T>(address as usize),
            "Ptr32::from_addr",
        )
    }
}
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
impl<T> ConstPtr32<T> {
    /// Construct a read-only slot from checked PE32 data bits, not a handle.
    ///
    /// # Aborts
    ///
    /// Aborts for an invalid non-null slot. Use `try_from_ptr` for fallible
    /// preflight before narrowing an address.
    pub fn from_addr(address: u32) -> Self {
        crate::abi_at(
            std::ptr::with_exposed_provenance::<T>(address as usize),
            "ConstPtr32::from_addr",
        )
    }
}

// Independent of the starting thread's stack and lifetime. Workers receive a
// job number only, never another set of dispatchers or an application entry.
struct Instance {
    version: u32,
    #[cfg(winelib_target = "dual")]
    backend: crate::Backend,
    tag: u32,
    control: u64,
    dispatchers: std::vec::Vec<u64>,
    lowest: usize,
    highest: usize,
}
static INSTANCE: OnceLock<Instance> = OnceLock::new();
const INVALID: i32 = 0xc000000d_u32 as i32;
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
const VERSION: u32 = 3;
#[cfg(any(
    all(
        winelib_target = "x86_64",
        any(target_os = "macos", target_arch = "aarch64")
    ),
    all(target_os = "macos", winelib_target = "dual"),
    all(
        target_arch = "aarch64",
        any(winelib_target = "aarch64", winelib_target = "dual")
    )
))]
const VERSION_PE64: u32 = 4;
#[cfg(any(
    all(
        winelib_target = "x86_64",
        any(target_os = "macos", target_arch = "aarch64")
    ),
    all(target_os = "macos", winelib_target = "dual"),
    all(
        target_arch = "aarch64",
        any(winelib_target = "aarch64", winelib_target = "dual")
    )
))]
const PE64_ARCH_X64: u32 = 0;
#[cfg(any(
    all(
        winelib_target = "x86_64",
        any(target_os = "macos", target_arch = "aarch64")
    ),
    all(target_os = "macos", winelib_target = "dual"),
    all(
        target_arch = "aarch64",
        any(winelib_target = "aarch64", winelib_target = "dual")
    )
))]
const PE64_ARCH_AARCH64: u32 = 2;
const CREATE: u32 = 0x574c_0003;

#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
#[repr(C)]
struct Startup {
    version: u32,
    tag: u32,
    count: u32,
    windows_tid: u32,
    exit_code: i32,
    control: u32,
    callbacks: u32,
    laa: u32,
}
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
const _: () = assert!(size_of::<Startup>() == 32);

#[cfg(any(
    all(
        winelib_target = "x86_64",
        any(target_os = "macos", target_arch = "aarch64")
    ),
    all(target_os = "macos", winelib_target = "dual"),
    all(
        target_arch = "aarch64",
        any(winelib_target = "aarch64", winelib_target = "dual")
    )
))]
#[repr(C)]
struct Startup64 {
    version: u32,
    tag: u32,
    count: u32,
    windows_tid: u32,
    exit_code: i32,
    reserved: u32,
    control: u64,
    callbacks: u64,
}
#[cfg(any(
    all(
        winelib_target = "x86_64",
        any(target_os = "macos", target_arch = "aarch64")
    ),
    all(target_os = "macos", winelib_target = "dual"),
    all(
        target_arch = "aarch64",
        any(winelib_target = "aarch64", winelib_target = "dual")
    )
))]
const _: () = assert!(size_of::<Startup64>() == 40);

// Unix ntdll always uses the native layout, including the emulation query.
#[repr(C)]
#[derive(Default)]
struct BasicInfo {
    reserved: [u32; 6],
    granularity: usize,
    lowest: usize,
    highest: usize,
    affinity: usize,
    processors: u8,
}
const _: () = assert!(size_of::<BasicInfo>() == 64);
struct Ntdll {
    query_system_info: unsafe extern "C" fn(u32, *mut BasicInfo, u32, *mut u32) -> i32,
    current_teb: unsafe extern "C" fn() -> *const u8,
    user_mode_callback:
        unsafe extern "C" fn(u32, *const c_void, u32, *mut *const c_void, *mut u32) -> i32,
}
static NTDLL: OnceLock<Ntdll> = OnceLock::new();

fn ntdll() -> Option<&'static Ntdll> {
    if let Some(nt) = NTDLL.get() {
        return Some(nt);
    }
    // SAFETY: resolve only against the already-loaded Wine Unix ntdll.so.
    let loaded = unsafe {
        let module = libc::dlopen(c"ntdll.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD);
        if module.is_null() {
            return None;
        }
        macro_rules! sym {
            ($name:expr, $ty:ty) => {{
                let addr = libc::dlsym(module, $name.as_ptr());
                if addr.is_null() {
                    return None;
                }
                std::mem::transmute::<*mut c_void, $ty>(addr)
            }};
        }
        Ntdll {
            query_system_info: sym!(
                c"NtQuerySystemInformation",
                unsafe extern "C" fn(u32, *mut BasicInfo, u32, *mut u32) -> i32
            ),
            current_teb: sym!(c"NtCurrentTeb", unsafe extern "C" fn() -> *const u8),
            user_mode_callback: sym!(
                c"KeUserModeCallback",
                unsafe extern "C" fn(u32, *const c_void, u32, *mut *const c_void, *mut u32) -> i32
            ),
        }
    };
    let _ = NTDLL.set(loaded);
    NTDLL.get()
}

fn check_tid(tid: u32) -> bool {
    let Some(nt) = ntdll() else {
        return false;
    };
    // ClientId.UniqueThread in the native 64-bit TEB (offset 0x48 on x86-64 and ARM64), not the OS TID.
    let teb = unsafe { (nt.current_teb)() };
    tid != 0 && !teb.is_null() && unsafe { teb.add(0x48).cast::<usize>().read() } == tid as usize
}
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
fn limits(laa: u32) -> Option<(usize, usize)> {
    let nt = ntdll()?;
    let mut info = BasicInfo::default();
    let status = unsafe {
        (nt.query_system_info)(
            62,
            &mut info,
            size_of::<BasicInfo>() as u32,
            std::ptr::null_mut(),
        )
    };
    if status != 0
        || info.lowest == 0
        || info.highest < info.lowest
        || info.highest > u32::MAX as usize
        || laa != u32::from(info.highest > i32::MAX as usize)
        || (crate::memory::policy() == Some("low31") && laa != 0)
        || (crate::memory::policy() == Some("low32") && laa != 1)
    {
        return None;
    }
    Some((info.lowest, info.highest))
}

#[cfg(any(
    all(
        winelib_target = "x86_64",
        any(target_os = "macos", target_arch = "aarch64")
    ),
    all(target_os = "macos", winelib_target = "dual"),
    all(
        target_arch = "aarch64",
        any(winelib_target = "aarch64", winelib_target = "dual")
    )
))]
fn limits_pe64() -> Option<(usize, usize)> {
    let nt = ntdll()?;
    let mut info = BasicInfo::default();
    let status = unsafe {
        (nt.query_system_info)(
            0,
            &mut info,
            size_of::<BasicInfo>() as u32,
            std::ptr::null_mut(),
        )
    };
    if status != 0 || info.lowest == 0 || info.highest < info.lowest {
        return None;
    }
    Some((info.lowest, info.highest))
}

/// # Safety
/// Called only by Wine with a live startup packet from the matching PE32 bridge.
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
#[doc(hidden)]
pub unsafe fn start<T: MainResult>(
    data: *mut c_void,
    tag: u32,
    count: u32,
    main: fn() -> T,
) -> i32 {
    if !thread::set_backend(crate::Backend::Wow64) {
        return INVALID;
    }
    unsafe { start_closure(data, tag, count, main) }
}

#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
pub(crate) unsafe fn start_closure<T: MainResult>(
    data: *mut c_void,
    tag: u32,
    count: u32,
    main: impl FnOnce() -> T,
) -> i32 {
    let args = data.cast::<Startup>();
    // Do not read even the fixed v3 header from an old, shorter packet.
    if args.is_null() || data.cast::<u32>().read_unaligned() != VERSION {
        return INVALID;
    }
    let h = args.read_unaligned();
    if h.tag != tag
        || h.count != count
        || count == 0
        || h.control == 0
        || !check_tid(h.windows_tid)
        || !thread::begin(h.windows_tid, create)
    {
        return INVALID;
    }
    let Some((lowest, highest)) = limits(h.laa) else {
        return INVALID;
    };
    if crate::memory::low_limit().is_some() && !crate::image::verify(highest) {
        return INVALID;
    }
    let table = args.add(1).cast::<u32>();
    let dispatchers: std::vec::Vec<_> = (0..count as usize)
        .map(|i| u64::from(table.add(i).read_unaligned()))
        .collect();
    if dispatchers
        .iter()
        .any(|&p| !(lowest..=highest).contains(&(p as usize)))
        || !(lowest..=highest).contains(&(h.control as usize))
        || !callback::init(h.callbacks, lowest, highest)
    {
        return INVALID;
    }
    if let Err(error) = crate::low::init(lowest, highest) {
        eprintln!("winelib: WoW64 allocation initialization: {error}");
        return STATUS_UNSUCCESSFUL;
    }
    if INSTANCE
        .set(Instance {
            version: VERSION,
            #[cfg(winelib_target = "dual")]
            backend: crate::Backend::Wow64,
            dispatchers,
            tag,
            control: h.control.into(),
            lowest,
            highest,
        })
        .is_err()
    {
        return INVALID;
    }
    let Some(code) = thread::application(main) else {
        return STATUS_UNSUCCESSFUL;
    };
    (&raw mut (*args).exit_code).write_unaligned(code);
    0
}

#[cfg(all(winelib_target = "dual", target_arch = "aarch64"))]
pub(crate) unsafe fn peek_pe64_is_aarch64(data: *mut c_void) -> Option<bool> {
    let args = data.cast::<Startup64>();
    if args.is_null() || data.cast::<u32>().read_unaligned() != VERSION_PE64 {
        return None;
    }
    match args.read_unaligned().reserved {
        PE64_ARCH_X64 => Some(false),
        PE64_ARCH_AARCH64 => Some(true),
        _ => None,
    }
}

/// # Safety
/// Called only by Wine with a live startup packet from the matching PE64 bridge.
#[cfg(any(target_os = "macos", target_arch = "aarch64"))]
#[doc(hidden)]
pub unsafe fn start_pe64<T: MainResult>(
    data: *mut c_void,
    tag: u32,
    count: u32,
    main: fn() -> T,
) -> i32 {
    if !thread::set_backend(crate::Backend::Win64) {
        return INVALID;
    }
    unsafe { start_pe64_closure(data, tag, count, false, main) }
}

/// # Safety
/// Called only by Wine with a live startup packet from the matching pure ARM64 PE64 bridge.
#[cfg(target_arch = "aarch64")]
#[doc(hidden)]
pub unsafe fn start_aarch64<T: MainResult>(
    data: *mut c_void,
    tag: u32,
    count: u32,
    main: fn() -> T,
) -> i32 {
    if !thread::set_backend(crate::Backend::Aarch64) {
        return INVALID;
    }
    unsafe { start_pe64_closure(data, tag, count, true, main) }
}

#[cfg(any(
    all(
        winelib_target = "x86_64",
        any(target_os = "macos", target_arch = "aarch64")
    ),
    all(target_os = "macos", winelib_target = "dual"),
    all(
        target_arch = "aarch64",
        any(winelib_target = "aarch64", winelib_target = "dual")
    )
))]
pub(crate) unsafe fn start_pe64_closure<T: MainResult>(
    data: *mut c_void,
    tag: u32,
    count: u32,
    is_aarch64: bool,
    main: impl FnOnce() -> T,
) -> i32 {
    let args = data.cast::<Startup64>();
    if args.is_null() || data.cast::<u32>().read_unaligned() != VERSION_PE64 {
        return INVALID;
    }
    let h = args.read_unaligned();
    let expected_arch = if is_aarch64 {
        PE64_ARCH_AARCH64
    } else {
        PE64_ARCH_X64
    };
    if h.tag != tag
        || h.count != count
        || h.reserved != expected_arch
        || count == 0
        || h.control == 0
        || !check_tid(h.windows_tid)
        || !thread::begin(h.windows_tid, create)
    {
        return INVALID;
    }
    let Some((lowest, highest)) = limits_pe64() else {
        return INVALID;
    };
    let allocation_range = if let Some(limit) = crate::memory::low_limit() {
        if !crate::image::verify(limit) {
            return INVALID;
        }
        Some((0x10000, limit))
    } else if cfg!(target_arch = "aarch64") {
        Some((lowest, highest))
    } else {
        None
    };
    let table = args.add(1).cast::<u64>();
    let dispatchers: std::vec::Vec<_> = (0..count as usize)
        .map(|i| table.add(i).read_unaligned())
        .collect();
    let callback_ok = {
        #[cfg(all(target_arch = "aarch64", winelib_target = "dual"))]
        {
            if is_aarch64 {
                callback::init_aarch64(h.callbacks, lowest, highest)
            } else {
                callback::init_pe64(h.callbacks, lowest, highest)
            }
        }
        #[cfg(any(
            all(
                winelib_target = "x86_64",
                any(target_os = "macos", target_arch = "aarch64")
            ),
            all(target_os = "macos", winelib_target = "dual")
        ))]
        {
            !is_aarch64 && callback::init_pe64(h.callbacks, lowest, highest)
        }
        #[cfg(all(target_arch = "aarch64", winelib_target = "aarch64"))]
        {
            is_aarch64 && callback::init_aarch64(h.callbacks, lowest, highest)
        }
    };
    if dispatchers
        .iter()
        .any(|&p| !usize::try_from(p).is_ok_and(|a| (lowest..=highest).contains(&a)))
        || !usize::try_from(h.control).is_ok_and(|a| (lowest..=highest).contains(&a))
        || !callback_ok
    {
        return INVALID;
    }
    if let Some((base, limit)) = allocation_range {
        if let Err(error) = crate::low::init(base, limit) {
            eprintln!("winelib: PE64 allocation initialization: {error}");
            return STATUS_UNSUCCESSFUL;
        }
    }
    if INSTANCE
        .set(Instance {
            version: VERSION_PE64,
            #[cfg(winelib_target = "dual")]
            backend: {
                #[cfg(target_arch = "aarch64")]
                {
                    if is_aarch64 {
                        crate::Backend::Aarch64
                    } else {
                        crate::Backend::Win64
                    }
                }
                #[cfg(not(target_arch = "aarch64"))]
                {
                    let _ = is_aarch64;
                    crate::Backend::Win64
                }
            },
            dispatchers,
            tag,
            control: h.control,
            lowest,
            highest,
        })
        .is_err()
    {
        return INVALID;
    }
    let Some(code) = thread::application(main) else {
        return STATUS_UNSUCCESSFUL;
    };
    (&raw mut (*args).exit_code).write_unaligned(code);
    0
}

/// # Safety
/// Only the paired callback entry may supply this live, synchronous packet.
#[doc(hidden)]
pub unsafe extern "C" fn callback(data: *mut c_void) -> i32 {
    if data.is_null() || !check_tid(thread::current()) {
        return INVALID;
    }
    stack::on_app(|| callback::dispatch(data))
}

/// # Safety
/// Only the dedicated bridge worker slot may supply this packet.
#[doc(hidden)]
pub unsafe extern "C" fn worker(data: *mut c_void) -> i32 {
    let Some(instance) = INSTANCE.get() else {
        return INVALID;
    };
    if data.is_null() || data.cast::<u32>().read_unaligned() != instance.version {
        return INVALID;
    }
    let [_, tag, tid, id] = data.cast::<[u32; 4]>().read_unaligned();
    if instance.tag != tag || !check_tid(tid) || !thread::run_worker(id, tid) {
        return INVALID;
    }
    0
}

pub(crate) fn create(id: u32) -> bool {
    let mut words = [0, 0, id.into()];
    let result = unsafe { send(INSTANCE.get().unwrap().control, CREATE, &mut words) };
    match result {
        Ok(Reply { value: 0, .. }) => false,
        Ok(Reply { value: 1, .. }) => true,
        _ => crate::fatal(format_args!(
            "CreateThread: uncertain worker start: {result:?}"
        )),
    }
}

/// # Safety
/// The packet, dispatch slot and arguments must match the generated target ABI.
#[doc(hidden)]
pub unsafe fn exchange(slot: usize, tag: u32, words: &mut [u64]) -> Result<Reply> {
    let dispatch = INSTANCE
        .get()
        .and_then(|i| i.dispatchers.get(slot))
        .ok_or(Error::ProtocolMismatch)?;
    send(*dispatch, tag, words)
}
unsafe fn send(dispatch: u64, tag: u32, words: &mut [u64]) -> Result<Reply> {
    let Some(instance) = INSTANCE.get() else {
        return Err(Error::ProtocolMismatch);
    };
    let active = {
        #[cfg(winelib_target = "dual")]
        {
            thread::active() && thread::active_backend() == Some(instance.backend)
        }
        #[cfg(not(winelib_target = "dual"))]
        {
            let _ = instance;
            thread::active()
        }
    };
    if !active {
        return Err(Error::WrongThread(NtStatus(INVALID)));
    }
    if words.len() < 2 {
        return Err(Error::ProtocolMismatch);
    }
    words[0] = dispatch;
    words[1] = (u64::from(tag) << 32) | u64::from(thread::current());
    let reply: Reply = transport::invoke(words).map_err(|s| Error::Transport(NtStatus(s)))?;
    reply.checked(tag, false)
}
