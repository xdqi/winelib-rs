//! Synchronous, thread-bound access to a paired PE32 bridge on new WoW64.
#[cfg(not(all(
    target_arch = "x86_64",
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64"
)))]
compile_error!("the WoW64 runtime requires x86_64-unknown-linux-gnu");

mod arena;
#[path = "ptr32.rs"]
mod guest;
mod lowmem;
mod reply;
mod sequence;
mod stack;
mod transport;
mod typed;

use crate::error as winelib_error;
pub use arena::{Arena, Block};
pub use guest::Ptr32;
pub use lowmem::ArenaOutcome;
#[doc(hidden)]
pub use reply::Wow64Reply as Reply;
pub use sequence::WowSlice;
use stack::STATUS_UNSUCCESSFUL;
use std::{ffi::c_void, fmt::Debug, marker::PhantomData};
pub use typed::WowBox;

unsafe extern "C" {
    fn gettid() -> i32;
}

/// Borrowed by `#[winelib::main(wow64)]` on the original Wine thread. The
/// dispatcher addresses and both stacks are valid only during that call.
///
/// ```compile_fail
/// fn send(wine: &winelib::Wow64) {
///     std::thread::scope(|s| { s.spawn(|| wine.current_thread_id()); });
/// }
/// ```
pub struct Wow64 {
    windows_tid: u32,
    dispatchers: Vec<u32>,
    _thread: PhantomData<*mut ()>,
}

impl Wow64 {
    /// Windows thread ID captured by the PE32 launcher, not the Linux TID.
    pub fn current_thread_id(&self) -> u32 {
        self.windows_tid
    }

    /// Reserve guest-addressable memory for this call. Owners and borrows may
    /// not escape; copied `Ptr32` values become invalid on release. Closure errors
    /// take precedence over cleanup failures. Use [`Self::try_with_arena`] if
    /// the closure also returns application errors.
    pub fn with_arena<T>(
        &self,
        bytes: u32,
        f: impl FnOnce(&Arena<'_>) -> crate::Result<T>,
    ) -> crate::Result<T> {
        self.try_with_arena(bytes, f)
    }

    /// Like [`Self::with_arena`], but the closure chooses its error type.
    /// Mapping and release errors convert to `E` via `From<winelib::Error>`.
    /// If the closure and release both fail, the closure's error is returned.
    /// Use [`Self::with_arena_outcome`] to keep both results instead.
    ///
    /// ```
    /// # enum AppError { Library(winelib::Error), EmptyInput }
    /// # impl From<winelib::Error> for AppError {
    /// #     fn from(error: winelib::Error) -> Self { Self::Library(error) }
    /// # }
    /// fn input_len(wine: &winelib::Wow64, text: &str) -> Result<usize, AppError> {
    ///     wine.try_with_arena(4096, |arena| {
    ///         let input = arena.wstr_z(text)?;
    ///         if input.is_empty() {
    ///             return Err(AppError::EmptyInput);
    ///         }
    ///         Ok(input.len())
    ///     })
    /// }
    /// ```
    pub fn try_with_arena<T, E: From<crate::Error>>(
        &self,
        bytes: u32,
        f: impl FnOnce(&Arena<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        lowmem::with_arena(bytes, false, f)
    }

    /// Like [`Self::try_with_arena`], but separate the closure's result from
    /// the attempt to release the mapping. `E` need not convert library errors.
    ///
    /// An outer `Err` means `f` never ran. If validation and release of the
    /// mapping both fail, it is [`crate::Error::InvalidMappingAndRelease`].
    /// Otherwise inspect **both** fields of the returned [`ArenaOutcome`]. A
    /// cleanup failure neither rolls back calls nor extends guest lifetimes.
    ///
    /// ```compile_fail
    /// use winelib::{ArenaOutcome, Error, Wow64, WowBox};
    /// fn escape(wine: &Wow64) -> winelib::Result<ArenaOutcome<WowBox<'static, u8>, Error>> {
    ///     wine.with_arena_outcome(4096, |arena| arena.alloc(1))
    /// }
    /// ```
    pub fn with_arena_outcome<T, E>(
        &self,
        bytes: u32,
        f: impl FnOnce(&Arena<'_>) -> Result<T, E>,
    ) -> crate::Result<ArenaOutcome<T, E>> {
        lowmem::with_arena_outcome(bytes, false, f)
    }

    #[doc(hidden)]
    pub fn dispatcher(&self, slot: usize) -> u64 {
        self.dispatchers[slot].into()
    }

    /// # Safety
    /// Only pass live packets from the matching generated binding and uphold
    /// the guest function's ABI, ownership and re-entry requirements.
    #[doc(hidden)]
    pub unsafe fn invoke(&self, words: &[u64]) -> Result<Reply, i32> {
        unsafe { transport::invoke(words) }
    }
}

#[doc(hidden)]
pub trait MainResult {
    fn exit_code(self) -> i32;
}
impl MainResult for () {
    fn exit_code(self) -> i32 {
        0
    }
}
impl MainResult for i32 {
    fn exit_code(self) -> i32 {
        self
    }
}
impl<T: MainResult, E: Debug> MainResult for Result<T, E> {
    fn exit_code(self) -> i32 {
        match self {
            Ok(value) => value.exit_code(),
            Err(error) => {
                eprintln!("WoW64 application error: {error:?}");
                1
            }
        }
    }
}

// Fixed-width fields only. The inline PE32 dispatcher addresses follow this
// header; check the header before touching that variable-length tail.
#[repr(C)]
struct Startup {
    version: u32,
    tag: u32,
    count: u32,
    windows_tid: u32,
    exit_code: i32,
}
const _: () = assert!(size_of::<Startup>() == 20);
const INVALID: i32 = 0xc000000d_u32 as i32;

/// # Safety
/// Called only by Wine with the live startup packet from the paired bridge.
#[doc(hidden)]
pub unsafe fn start<T: MainResult>(
    data: *mut c_void,
    tag: u32,
    count: u32,
    main: fn(&Wow64) -> T,
) -> i32 {
    let args = data.cast::<Startup>();
    if args.is_null() {
        return INVALID;
    }
    let header = unsafe { args.read_unaligned() };
    if header.version != 2 || header.tag != tag || header.count != count || header.windows_tid == 0
    {
        return INVALID;
    }
    let tid = unsafe { gettid() };
    stack::run(|| {
        debug_assert!(stack::contains(&[std::hint::black_box(1)]));
        let table = unsafe { args.add(1).cast::<u32>() };
        let dispatchers: Vec<_> = (0..count as usize)
            .map(|i| unsafe { table.add(i).read_unaligned() })
            .collect();
        if dispatchers.contains(&0) {
            return INVALID;
        }
        let wine = Wow64 {
            windows_tid: header.windows_tid,
            dispatchers,
            _thread: PhantomData,
        };
        let code = main(&wine).exit_code();
        if unsafe { gettid() } != tid {
            return STATUS_UNSUCCESSFUL;
        }
        unsafe { (&raw mut (*args).exit_code).write_unaligned(code) };
        0
    })
}

/// # Safety
/// Wine supplies a live pair of PE32 words (slot, packet address). The
/// dispatch function must match the table validated at startup.
#[doc(hidden)]
pub unsafe fn callback(data: *mut c_void, dispatch: unsafe fn(u32, *mut c_void) -> i32) -> i32 {
    if data.is_null() {
        return INVALID;
    }
    let [slot, address] = unsafe { data.cast::<[u32; 2]>().read_unaligned() };
    if address == 0 {
        return INVALID;
    }
    stack::on_app(|| unsafe {
        dispatch(
            slot,
            std::ptr::with_exposed_provenance_mut(address as usize),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_validates_the_header_before_reading_dispatchers() {
        fn run(packet: &mut [u32; 7]) -> i32 {
            unsafe {
                start(packet.as_mut_ptr().cast(), 42, 2, |wine| {
                    assert_eq!(wine.current_thread_id(), 123);
                    assert_eq!(wine.dispatcher(0), 0xffff_1234);
                    assert_eq!(wine.dispatcher(1), 0x4567);
                    Ok::<_, i32>(37)
                })
            }
        }
        let valid = [2, 42, 2, 123, 1, 0xffff_1234, 0x4567];
        for (index, wrong) in [(0, 1), (1, 41), (2, u32::MAX), (3, 0), (5, 0), (6, 0)] {
            let mut packet = valid;
            packet[index] = wrong;
            assert_eq!(run(&mut packet), INVALID);
            assert_eq!(packet[4], 1);
        }
        let mut packet = valid;
        assert_eq!(run(&mut packet), 0);
        assert_eq!(packet[4], 37);
    }

    #[test]
    fn callbacks_only_resume_an_active_app_on_this_thread() {
        unsafe fn dispatch(slot: u32, data: *mut c_void) -> i32 {
            assert!(stack::contains(&[std::hint::black_box(7)]));
            assert_eq!(slot, 3);
            assert_eq!(data.addr(), 0xf000_0001);
            23
        }
        fn reenter() -> i32 {
            let mut pair = [3u32, 0xf000_0001];
            unsafe { callback(pair.as_mut_ptr().cast(), dispatch) }
        }
        assert_eq!(reenter(), STATUS_UNSUCCESSFUL);
        let status = stack::run(|| {
            assert_eq!(reenter(), STATUS_UNSUCCESSFUL);
            stack::on_wine(|| {
                assert_eq!(
                    std::thread::spawn(reenter).join().unwrap(),
                    STATUS_UNSUCCESSFUL
                );
                reenter()
            })
        });
        assert_eq!(status, 23);
        assert_eq!(reenter(), STATUS_UNSUCCESSFUL);
    }
}
