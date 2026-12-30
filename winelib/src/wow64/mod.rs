//! ELF64 application calls on the invoking Wine thread, via the paired PE32 bridge.
mod callback;
mod guest {
    fn guest_range() -> (usize, usize) {
        super::INSTANCE
            .get()
            .map_or((1, 0), |i| (i.lowest, i.highest))
    }
    include!("ptr32.rs");
}
mod reply;
mod transport;
use crate::{error as winelib_error, stack, thread, Error, MainResult, NtStatus, Result};
use stack::STATUS_UNSUCCESSFUL;
use std::{ffi::c_void, sync::OnceLock};

pub use crate::memory::wow64::*;
pub use callback::*;
pub use guest::{ConstPtr32, Ptr32};
#[doc(hidden)]
pub use reply::Wow64Reply as Reply;

/// An opaque pointer-shaped Windows token. Never use it for a borrowed buffer.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Handle(pub usize);
impl Handle {
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
    pub const fn null() -> Self {
        Self(0)
    }
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Handle32(pub u32);
impl Handle32 {
    pub const fn addr(self) -> u32 {
        self.0
    }
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
}

impl<T> Ptr32<T> {
    /// Construct a writable slot from checked PE32 data bits, not a handle.
    pub fn from_addr(address: u32) -> Self {
        crate::abi_at(
            std::ptr::with_exposed_provenance_mut::<T>(address as usize),
            "Ptr32::from_addr",
        )
    }
}
impl<T> ConstPtr32<T> {
    /// Construct a read-only slot from checked PE32 data bits, not a handle.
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
    tag: u32,
    control: u32,
    dispatchers: std::vec::Vec<u32>,
    lowest: usize,
    highest: usize,
}
static INSTANCE: OnceLock<Instance> = OnceLock::new();
const INVALID: i32 = 0xc000000d_u32 as i32;
const VERSION: u32 = 3;
const CREATE: u32 = 0x574c_0003;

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
const _: () = assert!(size_of::<Startup>() == 32);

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
unsafe extern "C" {
    fn NtQuerySystemInformation(class: u32, info: *mut BasicInfo, len: u32, used: *mut u32) -> i32;
    fn NtCurrentTeb() -> *const u8;
}
fn check_tid(tid: u32) -> bool {
    // ClientId.UniqueThread in the native x86-64 TEB, not the Linux TID.
    let teb = unsafe { NtCurrentTeb() };
    tid != 0 && !teb.is_null() && unsafe { teb.add(0x48).cast::<usize>().read() } == tid as usize
}
fn limits(laa: u32) -> Option<(usize, usize)> {
    let mut info = BasicInfo::default();
    let status = unsafe {
        NtQuerySystemInformation(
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
        || (cfg!(winelib_memory = "low31") && laa != 0)
        || (cfg!(winelib_memory = "low32") && laa != 1)
    {
        return None;
    }
    Some((info.lowest, info.highest))
}

/// # Safety
/// Called only by Wine with a live startup packet from the matching PE32 bridge.
#[doc(hidden)]
pub unsafe fn start<T: MainResult>(
    data: *mut c_void,
    tag: u32,
    count: u32,
    main: fn() -> T,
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
        || !thread::begin(h.windows_tid)
    {
        return INVALID;
    }
    let Some((lowest, highest)) = limits(h.laa) else {
        return INVALID;
    };
    #[cfg(any(winelib_memory = "low31", winelib_memory = "low32"))]
    if !crate::image::verify(highest) {
        return INVALID;
    }
    let table = args.add(1).cast::<u32>();
    let dispatchers: std::vec::Vec<_> = (0..count as usize)
        .map(|i| table.add(i).read_unaligned())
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
/// Only the dedicated v3 PE32 worker slot may supply this packet.
#[doc(hidden)]
pub unsafe extern "C" fn worker(data: *mut c_void) -> i32 {
    if data.is_null() || data.cast::<u32>().read_unaligned() != VERSION {
        return INVALID;
    }
    let [_, tag, tid, id] = data.cast::<[u32; 4]>().read_unaligned();
    if INSTANCE.get().is_none_or(|i| i.tag != tag)
        || !check_tid(tid)
        || !thread::run_worker(id, tid)
    {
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
unsafe fn send(dispatch: u32, tag: u32, words: &mut [u64]) -> Result<Reply> {
    if !thread::active() {
        return Err(Error::WrongThread(NtStatus(INVALID)));
    }
    if words.len() < 2 {
        return Err(Error::ProtocolMismatch);
    }
    words[0] = dispatch.into();
    words[1] = (u64::from(tag) << 32) | u64::from(thread::current());
    let reply: Reply = transport::invoke(words).map_err(|s| Error::Transport(NtStatus(s)))?;
    reply.checked(tag, false)
}
