#![doc = include_str!("lib.md")]
#![cfg_attr(
    all(winelib_nightly, not(winelib_allocator_ext)),
    feature(allocator_api)
)]
#![cfg_attr(winelib_allocator_ext, feature(allocator_ext))]

include!(concat!(env!("OUT_DIR"), "/marker.rs"));
#[cfg(all(
    test,
    any(
        winelib_target = "wow64",
        winelib_target = "dual",
        target_arch = "aarch64",
        all(target_os = "macos", winelib_target = "x86_64")
    )
))]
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
#[cfg(any(winelib_memory = "low31", winelib_memory = "low32"))]
mod image;
// Render both backends on docs.rs. Doctests link the actual selected runtime,
// so collect WoW64 examples only when the library also exports those items.
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    target_arch = "aarch64",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64"),
    winelib_memory = "low31",
    winelib_memory = "low32"
))]
mod low;
/// ABI-specific storage helpers and optional low-address allocator diagnostics.
pub mod memory;
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    target_arch = "aarch64",
    all(target_os = "macos", winelib_target = "x86_64"),
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64"),
    winelib_memory = "low31",
    winelib_memory = "low32"
))]
// The native low stack never switches back for individual calls, and only
// mixed and the standalone probes need the mmap-backed entry.
#[cfg_attr(
    not(any(
        all(
            winelib_memory = "mixed",
            any(winelib_target = "wow64", winelib_target = "dual")
        ),
        all(
            target_os = "macos",
            winelib_target = "x86_64",
            winelib_memory = "native"
        )
    )),
    allow(dead_code)
)]
#[path = "wow64/stack.rs"]
mod stack;
pub mod thread;
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    target_arch = "aarch64",
    all(target_os = "macos", winelib_target = "x86_64"),
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
pub mod wow64;
#[cfg(all(
    any(winelib_target = "wow64", winelib_target = "dual"),
    not(feature = "wow64")
))]
compile_error!("WINELIB_TARGET=wow64 and WINELIB_TARGET=dual require the winelib wow64 feature");

pub use abi::{abi, abi_at, Abi};
pub use dual::{launched_target, Backend, Launch};
pub use error::{Error, Execution, NtStatus, Result, Win32Error};
pub use memory::native;
pub use thread::startup_thread_id;
#[cfg(winelib_target = "aarch64")]
pub use winelib_macros::for_aarch64 as for_abi;
#[cfg(all(winelib_target = "dual", not(target_arch = "aarch64")))]
pub use winelib_macros::for_dual as for_abi;
#[cfg(all(winelib_target = "dual", target_arch = "aarch64"))]
pub use winelib_macros::for_dual_arm64 as for_abi;
#[cfg(winelib_pointer_width = "32")]
pub use winelib_macros::for_win32 as for_abi;
#[cfg(winelib_target = "x86_64")]
pub use winelib_macros::for_win64 as for_abi;
#[cfg(all(
    doc,
    not(doctest),
    feature = "wow64",
    target_arch = "x86_64",
    not(target_os = "macos"),
    winelib_target = "x86_64"
))]
pub use winelib_macros::wow64_callback;
#[cfg(winelib_target = "aarch64")]
pub use winelib_macros::{
    aarch64_callback, aarch64_callback as callback, aarch64_callback as native_callback,
    aarch64_main as main,
};
#[cfg(all(winelib_target = "dual", target_arch = "aarch64"))]
pub use winelib_macros::{
    aarch64_callback, dual_arm64_main as main, pe64_callback, pe64_callback as native_callback,
    wow64_callback,
};
pub use winelib_macros::{abi, implement, test, w};
#[doc(hidden)]
pub mod testing;
#[cfg(all(
    winelib_target = "dual",
    not(target_arch = "aarch64"),
    not(target_os = "macos")
))]
pub use winelib_macros::{dual_main as main, native_callback, wow64_callback};
#[cfg(all(
    winelib_target = "dual",
    not(target_arch = "aarch64"),
    target_os = "macos"
))]
pub use winelib_macros::{
    dual_main as main, pe64_callback, pe64_callback as native_callback, wow64_callback,
};
#[cfg(any(
    winelib_target = "i386",
    all(
        winelib_target = "x86_64",
        not(target_os = "macos"),
        not(target_arch = "aarch64")
    )
))]
pub use winelib_macros::{native_callback, native_callback as callback, native_main as main};
#[cfg(winelib_target = "wow64")]
pub use winelib_macros::{
    native_callback, wow64_callback, wow64_callback as callback, wow64_main as main,
};
#[cfg(all(
    winelib_target = "x86_64",
    any(target_os = "macos", target_arch = "aarch64")
))]
pub use winelib_macros::{
    pe64_callback, pe64_callback as callback, pe64_callback as native_callback, pe64_main as main,
};
#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
pub use wow64::{ConstPtr32, Ptr32, Wow64Allocator, Wow64Box, Wow64Vec};
#[cfg(all(
    target_arch = "aarch64",
    not(any(winelib_target = "wow64", winelib_target = "dual"))
))]
pub use wow64::{Wow64Allocator, Wow64Box, Wow64Vec};

/// Windows backend selected at build time: `x86_64`, `aarch64`, `i386`, `wow64` or `dual`.
/// Single-target modes fix the backend at build time; `dual` selects at launch.
pub const WINELIB_TARGET: &str = env!("WINELIB_BUILD_TARGET");
/// Memory policy selected at build time: `native`, `mixed`, `low31` or `low32`.
/// The low policies constrain placement, not the width of Rust pointers.
pub const WINELIB_MEMORY: &str = env!("WINELIB_BUILD_MEMORY");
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
    same(target.as_bytes(), WINELIB_TARGET.as_bytes())
        && same(memory.as_bytes(), WINELIB_MEMORY.as_bytes())
}

// Expand the allocator declaration only in the final crate. The target runtime,
// not the host proc macro or a cfg in a downstream crate, selects the definition.
#[cfg(any(winelib_memory = "low31", winelib_memory = "low32"))]
#[doc(hidden)]
pub use low::Global as LowGlobal;
#[cfg(any(winelib_memory = "low31", winelib_memory = "low32"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __allocator {
    () => {
        #[global_allocator]
        static __WINELIB_ALLOC: $crate::LowGlobal = $crate::LowGlobal;
    };
}
#[cfg(not(any(winelib_memory = "low31", winelib_memory = "low32")))]
#[doc(hidden)]
#[macro_export]
macro_rules! __allocator {
    () => {};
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
