#![doc = include_str!("lib.md")]
#![cfg_attr(
    all(winelib_nightly, not(winelib_allocator_ext)),
    feature(allocator_api)
)]
#![cfg_attr(winelib_allocator_ext, feature(allocator_ext))]

#[cfg(all(test, winelib_target = "dual"))]
extern crate self as winelib;
mod abi;
#[doc(hidden)]
pub mod dual;
/// Library and loader failures, distinct from the result of a Windows API call.
///
/// Propagate [`Result`] with `?` in the application entry point. A failing
/// dispatch may already have had side effects; consult [`Error::execution`]
/// rather than guessing from a status code.
///
/// ```
/// use winelib::{Error, Execution, NtStatus};
/// let status = NtStatus(0xc000000d_u32 as i32);
/// assert_eq!(Error::Rejected(status).execution(), Execution::NotExecuted);
/// assert_eq!(Error::Transport(status).execution(), Execution::Unknown);
/// ```
pub mod error;
#[cfg(winelib_target = "dual")]
mod image;
#[cfg(winelib_target = "dual")]
mod low;
/// ABI-specific storage helpers and optional low-address allocator diagnostics.
pub mod memory;
#[cfg(winelib_target = "dual")]
#[path = "wow64/stack.rs"]
mod stack;
pub mod thread;
#[cfg(winelib_target = "dual")]
pub mod wow64;

pub use abi::{abi, abi_at, Abi};
pub use dual::{launched_target, Backend, Launch};
pub use error::{Error, Execution, NtStatus, Result, Win32Error};
pub use memory::native;
pub use thread::startup_thread_id;
#[doc(hidden)]
pub use winelib_macros as __macros;
#[cfg(target_arch = "aarch64")]
pub use winelib_macros::aarch64_callback;
#[cfg(target_arch = "aarch64")]
pub use winelib_macros::arm_host_callback as native_callback;
#[cfg(not(any(target_arch = "aarch64", target_os = "macos")))]
pub use winelib_macros::native_callback;
#[cfg(any(target_arch = "aarch64", target_os = "macos"))]
pub use winelib_macros::pe64_callback;
#[cfg(target_os = "macos")]
pub use winelib_macros::pe64_callback as native_callback;
#[cfg(winelib_target = "dual")]
pub use winelib_macros::wow64_callback;
pub use winelib_macros::{
    abi, app_callback as callback, app_for_abi as for_abi, app_main as main, implement, test, w,
};
#[doc(hidden)]
pub mod testing;
#[cfg(winelib_target = "dual")]
pub use wow64::{ConstPtr32, Ptr32, Wow64Allocator, Wow64Box, Wow64Vec};

#[doc(hidden)]
pub const fn matches_selection(target: &str, memory: &str) -> bool {
    const fn same(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut i = 0;
        while i < a.len() {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }
    let target = target.as_bytes();
    let memory = memory.as_bytes();
    if cfg!(target_arch = "x86") {
        return same(target, b"i386") && same(memory, b"native");
    }
    let arm = cfg!(target_arch = "aarch64");
    let x64 = same(target, b"x86_64");
    let paired = same(target, b"wow64") || same(target, b"dual");
    let supported = x64 || paired || (arm && same(target, b"aarch64"));
    supported
        && (same(memory, b"low31")
            || same(memory, b"low32")
            || ((arm || paired) && same(memory, b"mixed"))
            || (!arm && x64 && same(memory, b"native")))
}

/// # Safety
/// Only generated entry points may install the application's build-time policy.
/// The global allocator, image placement and bridge must agree with it.
#[doc(hidden)]
pub unsafe fn __set_memory(memory: &str) -> bool {
    memory::install(memory)
}

// These cfgs belong to the application. A crate without a build script has
// neither the cfg declarations nor the environment variables.
#[doc(hidden)]
#[macro_export]
macro_rules! __marker {
    () => {
        #[allow(unexpected_cfgs)]
        const _: () = {
            #[cfg_attr(winelib_app_marker, unsafe(export_name = env!("WINELIB_APP_MARKER")))]
            #[cfg_attr(
                all(not(winelib_app_marker), target_arch = "x86"),
                unsafe(export_name = "__winelib_v3_i386_native")
            )]
            #[cfg_attr(
                all(not(winelib_app_marker), target_arch = "x86_64"),
                unsafe(export_name = "__winelib_v3_x86_64_native")
            )]
            #[cfg_attr(
                all(not(winelib_app_marker), target_arch = "aarch64"),
                unsafe(export_name = "__winelib_v3_x86_64_mixed")
            )]
            pub static WINELIB_MARKER: u8 = 1;
        };
    };
}

#[cfg(winelib_target = "dual")]
#[doc(hidden)]
pub use low::Global as LowGlobal;
#[doc(hidden)]
#[macro_export]
macro_rules! __allocator {
    () => {
        #[allow(unexpected_cfgs)]
        const _: () = {
            #[cfg(any(winelib_memory = "low31", winelib_memory = "low32"))]
            #[global_allocator]
            static WINELIB_ALLOC: $crate::LowGlobal = $crate::LowGlobal;
        };
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __winelib_keep {
    ($($tt:tt)*) => {
        $($tt)*
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __winelib_drop {
    ($($tt:tt)*) => {};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __winelib_select_win32 {
    (win32 => $win32:expr, win64 => $win64:expr $(,)?) => {
        $win32
    };
    (win64 => $win64:expr, win32 => $win32:expr $(,)?) => {
        $win32
    };
    (win32 => $win32:expr, win64 => $win64:expr, aarch64 => $aarch64:expr $(,)?) => {
        $win32
    };
    (win32 => $win32:expr, aarch64 => $aarch64:expr, win64 => $win64:expr $(,)?) => {
        $win32
    };
    (win64 => $win64:expr, win32 => $win32:expr, aarch64 => $aarch64:expr $(,)?) => {
        $win32
    };
    (win64 => $win64:expr, aarch64 => $aarch64:expr, win32 => $win32:expr $(,)?) => {
        $win32
    };
    (aarch64 => $aarch64:expr, win32 => $win32:expr, win64 => $win64:expr $(,)?) => {
        $win32
    };
    (aarch64 => $aarch64:expr, win64 => $win64:expr, win32 => $win32:expr $(,)?) => {
        $win32
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __winelib_select_win64 {
    (win32 => $win32:expr, win64 => $win64:expr $(,)?) => {
        $win64
    };
    (win64 => $win64:expr, win32 => $win32:expr $(,)?) => {
        $win64
    };
    (win32 => $win32:expr, win64 => $win64:expr, aarch64 => $aarch64:expr $(,)?) => {
        $win64
    };
    (win32 => $win32:expr, aarch64 => $aarch64:expr, win64 => $win64:expr $(,)?) => {
        $win64
    };
    (win64 => $win64:expr, win32 => $win32:expr, aarch64 => $aarch64:expr $(,)?) => {
        $win64
    };
    (win64 => $win64:expr, aarch64 => $aarch64:expr, win32 => $win32:expr $(,)?) => {
        $win64
    };
    (aarch64 => $aarch64:expr, win32 => $win32:expr, win64 => $win64:expr $(,)?) => {
        $win64
    };
    (aarch64 => $aarch64:expr, win64 => $win64:expr, win32 => $win32:expr $(,)?) => {
        $win64
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __winelib_select_aarch64 {
    (win32 => $win32:expr, win64 => $win64:expr, aarch64 => $aarch64:expr $(,)?) => {
        $aarch64
    };
    (win32 => $win32:expr, aarch64 => $aarch64:expr, win64 => $win64:expr $(,)?) => {
        $aarch64
    };
    (win64 => $win64:expr, win32 => $win32:expr, aarch64 => $aarch64:expr $(,)?) => {
        $aarch64
    };
    (win64 => $win64:expr, aarch64 => $aarch64:expr, win32 => $win32:expr $(,)?) => {
        $aarch64
    };
    (aarch64 => $aarch64:expr, win32 => $win32:expr, win64 => $win64:expr $(,)?) => {
        $aarch64
    };
    (aarch64 => $aarch64:expr, win64 => $win64:expr, win32 => $win32:expr $(,)?) => {
        $aarch64
    };
}

// Non-allocating diagnostics, including failures on the way back from a DLL.
#[doc(hidden)]
pub fn fatal(message: core::fmt::Arguments<'_>) -> ! {
    use core::fmt::{self, Write};
    struct Stderr;
    impl Write for Stderr {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            unsafe {
                libc::write(2, text.as_ptr().cast(), text.len());
            }
            Ok(())
        }
    }
    let _ = writeln!(Stderr, "winelib: {message}");
    std::process::abort()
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
impl<T: MainResult, E: core::fmt::Debug> MainResult for core::result::Result<T, E> {
    fn exit_code(self) -> i32 {
        match self {
            Ok(value) => value.exit_code(),
            Err(error) => {
                eprintln!("Winelib application error: {error:?}");
                1
            }
        }
    }
}
