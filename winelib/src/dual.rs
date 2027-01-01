//! Runtime backend selection for `WINELIB_TARGET=dual`.
//!
//! User code returns [`Launch`] from `#[winelib::main] fn main() -> winelib::Launch`
//! during the pre-Wine stage. The host then either exits directly or boots
//! Wine in the chosen backend and invokes the stored closure once.
#[cfg(winelib_target = "dual")]
use crate::thread;
use crate::MainResult;
#[cfg(winelib_target = "dual")]
use std::{
    ffi::c_void,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicU8, Ordering},
        Mutex,
    },
};

/// Windows execution backend chosen at runtime in `dual` mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Backend {
    /// 64-bit x86-64 Windows (`x86_64` native, or paired PE64 bridge on macOS
    /// and Linux ARM64).
    Win64,
    /// Paired 32-bit PE32 bridge over 64-bit Wine (`wow64`).
    Wow64,
    /// Paired 64-bit pure ARM64 PE64 bridge on Linux ARM64 (`aarch64`).
    #[cfg(target_arch = "aarch64")]
    Aarch64,
}

/// Decision returned by `#[winelib::main] fn main() -> winelib::Launch` in `dual` mode.
#[cfg_attr(not(winelib_target = "dual"), allow(dead_code))]
pub struct Launch(Action);

#[cfg_attr(not(winelib_target = "dual"), allow(dead_code))]
enum Action {
    Win64(Box<dyn FnOnce() -> i32 + 'static>),
    Wow64(Box<dyn FnOnce() -> i32 + 'static>),
    #[cfg(target_arch = "aarch64")]
    Aarch64(Box<dyn FnOnce() -> i32 + 'static>),
    Exit(i32),
}

impl Launch {
    /// Boot Wine in Win64 (`x86_64` / ARM64EC) mode and run `f` on the Win64 startup thread.
    pub fn win64<F, T>(f: F) -> Self
    where
        F: FnOnce() -> T + 'static,
        T: MainResult,
    {
        Self(Action::Win64(Box::new(move || f().exit_code())))
    }

    /// Boot Wine in WoW64 (`wow64` / PE32) mode and run `f` on the WoW64 startup thread.
    pub fn wow64<F, T>(f: F) -> Self
    where
        F: FnOnce() -> T + 'static,
        T: MainResult,
    {
        Self(Action::Wow64(Box::new(move || f().exit_code())))
    }

    /// Boot Wine in pure ARM64 (`aarch64` / PE64) mode and run `f` on the AArch64 startup thread.
    #[cfg(target_arch = "aarch64")]
    pub fn aarch64<F, T>(f: F) -> Self
    where
        F: FnOnce() -> T + 'static,
        T: MainResult,
    {
        Self(Action::Aarch64(Box::new(move || f().exit_code())))
    }

    /// Exit with `code` before loading `ntdll.so` or starting Wine.
    pub fn exit(code: i32) -> Self {
        Self(Action::Exit(code))
    }
}

#[cfg(winelib_target = "dual")]
const LAUNCHED_NONE: u8 = 0;
#[cfg(winelib_target = "dual")]
const LAUNCHED_WIN64: u8 = 1;
#[cfg(winelib_target = "dual")]
const LAUNCHED_WOW64: u8 = 2;
#[cfg(all(winelib_target = "dual", target_arch = "aarch64"))]
const LAUNCHED_AARCH64: u8 = 3;

#[cfg(winelib_target = "dual")]
static LAUNCHED: AtomicU8 = AtomicU8::new(LAUNCHED_NONE);

/// Returns the already-booted backend when a default-mode `dual` application
/// was started directly under Wine (bypassing `app/launch`), or `None` during
/// normal pre-Wine Linux selection.
pub fn launched_target() -> Option<Backend> {
    #[cfg(winelib_target = "dual")]
    {
        match LAUNCHED.load(Ordering::Acquire) {
            LAUNCHED_WIN64 => Some(Backend::Win64),
            LAUNCHED_WOW64 => Some(Backend::Wow64),
            #[cfg(target_arch = "aarch64")]
            LAUNCHED_AARCH64 => Some(Backend::Aarch64),
            _ => None,
        }
    }
    #[cfg(not(winelib_target = "dual"))]
    {
        None
    }
}

#[cfg(winelib_target = "dual")]
mod runtime {
    use super::*;

    const INVALID: i32 = 0xc000000d_u32 as i32;
    const SELECT_ERROR: i32 = -1;
    const SELECT_EXIT: i32 = 0;
    const SELECT_WIN64: i32 = 1;
    const SELECT_WOW64: i32 = 2;
    #[cfg(target_arch = "aarch64")]
    const SELECT_AARCH64: i32 = 3;

    #[cfg(target_os = "linux")]
    type Tid = libc::pid_t;
    #[cfg(target_os = "macos")]
    type Tid = u64;

    struct Pending {
        tid: Tid,
        backend: Backend,
        run: Box<dyn FnOnce() -> i32 + 'static>,
    }

    // SAFETY: `Pending` is only ever taken and executed after checking that
    // `current_tid() == pending.tid` on the single startup thread.
    unsafe impl Send for Pending {}

    static PENDING: Mutex<Option<Pending>> = Mutex::new(None);
    static SELECTED: AtomicU8 = AtomicU8::new(0);

    #[cfg(target_os = "linux")]
    fn current_tid() -> Tid {
        unsafe { libc::syscall(libc::SYS_gettid) as libc::pid_t }
    }

    #[cfg(target_os = "macos")]
    fn current_tid() -> Tid {
        let mut tid = 0u64;
        if unsafe { libc::pthread_threadid_np(0, &mut tid) } != 0 {
            crate::fatal(format_args!("cannot determine current thread ID"));
        }
        tid
    }

    /// # Safety
    /// Called once by the Linux host (`dual_host.c` or `launch.c`) on the
    /// startup thread before Wine starts. `code_out` must point to writable storage.
    #[doc(hidden)]
    pub unsafe fn select(main: fn() -> Launch, code_out: *mut i32) -> i32 {
        if code_out.is_null()
            || thread::active_backend().is_some()
            || SELECTED
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return SELECT_ERROR;
        }
        let outcome = catch_unwind(AssertUnwindSafe(main));
        let launch = match outcome {
            Ok(launch) => launch,
            Err(_) => {
                unsafe { *code_out = 1 };
                return SELECT_EXIT;
            }
        };
        match launch.0 {
            Action::Exit(code) => {
                unsafe { *code_out = code };
                SELECT_EXIT
            }
            Action::Win64(run) => {
                *PENDING.lock().unwrap() = Some(Pending {
                    tid: current_tid(),
                    backend: Backend::Win64,
                    run,
                });
                SELECT_WIN64
            }
            Action::Wow64(run) => {
                *PENDING.lock().unwrap() = Some(Pending {
                    tid: current_tid(),
                    backend: Backend::Wow64,
                    run,
                });
                SELECT_WOW64
            }
            #[cfg(target_arch = "aarch64")]
            Action::Aarch64(run) => {
                *PENDING.lock().unwrap() = Some(Pending {
                    tid: current_tid(),
                    backend: Backend::Aarch64,
                    run,
                });
                SELECT_AARCH64
            }
        }
    }

    /// # Safety
    /// Called only by Wine's native Win64 CRT entry on its startup thread.
    #[cfg(all(not(target_arch = "aarch64"), not(target_os = "macos")))]
    #[doc(hidden)]
    pub unsafe fn start_native(main: fn() -> Launch) -> i32 {
        let pending = PENDING.lock().unwrap().take();
        if let Some(entry) = pending {
            if entry.backend != Backend::Win64 || entry.tid != current_tid() {
                eprintln!("winelib: dual selection mismatch on Win64 startup");
                return 1;
            }
            if !thread::set_backend(Backend::Win64) {
                return 1;
            }
            return unsafe { thread::start_native_closure(entry.run) };
        }
        if SELECTED.load(Ordering::Acquire) != 0 || !thread::set_backend(Backend::Win64) {
            return 1;
        }
        unsafe {
            thread::start_native_closure(move || {
                LAUNCHED.store(LAUNCHED_WIN64, Ordering::Release);
                match main().0 {
                    Action::Win64(run) => run(),
                    Action::Exit(code) => code,
                    Action::Wow64(_) => {
                        eprintln!(
                            "winelib: dual application selected WoW64, but was launched directly under Win64"
                        );
                        1
                    }
                }
            })
        }
    }

    /// # Safety
    /// Called only by Wine with a live startup packet from a paired PE64 bridge
    /// (`Win64` / ARM64EC or pure `Aarch64`) in Linux ARM64 3-way `dual` mode.
    #[cfg(target_arch = "aarch64")]
    #[doc(hidden)]
    pub unsafe fn start_pe64(
        data: *mut c_void,
        win64_tag: u32,
        win64_count: u32,
        aarch64_tag: u32,
        aarch64_count: u32,
        main: fn() -> Launch,
    ) -> i32 {
        let Some(is_aarch64) = (unsafe { crate::wow64::peek_pe64_is_aarch64(data) }) else {
            return INVALID;
        };
        let (expected_backend, tag, count, launched_flag) = if is_aarch64 {
            (
                Backend::Aarch64,
                aarch64_tag,
                aarch64_count,
                LAUNCHED_AARCH64,
            )
        } else {
            (Backend::Win64, win64_tag, win64_count, LAUNCHED_WIN64)
        };
        let pending = PENDING.lock().unwrap().take();
        if let Some(entry) = pending {
            if entry.backend != expected_backend || entry.tid != current_tid() {
                eprintln!("winelib: dual selection mismatch on PE64 startup");
                return INVALID;
            }
            if !thread::set_backend(expected_backend) {
                return INVALID;
            }
            return unsafe {
                crate::wow64::start_pe64_closure(data, tag, count, is_aarch64, entry.run)
            };
        }
        if SELECTED.load(Ordering::Acquire) != 0 || !thread::set_backend(expected_backend) {
            return INVALID;
        }
        unsafe {
            crate::wow64::start_pe64_closure(data, tag, count, is_aarch64, move || {
                LAUNCHED.store(launched_flag, Ordering::Release);
                match (expected_backend, main().0) {
                    (Backend::Win64, Action::Win64(run))
                    | (Backend::Aarch64, Action::Aarch64(run)) => run(),
                    (_, Action::Exit(code)) => code,
                    _ => {
                        eprintln!(
                            "winelib: dual application selected a different backend than the launched PE64 image"
                        );
                        1
                    }
                }
            })
        }
    }

    /// # Safety
    /// Called only by Wine with a live startup packet from the paired PE64
    /// bridge (`x86_64`) in macOS `dual` mode.
    #[cfg(all(
        winelib_target = "dual",
        target_os = "macos",
        not(target_arch = "aarch64")
    ))]
    #[doc(hidden)]
    pub unsafe fn start_pe64(
        data: *mut c_void,
        win64_tag: u32,
        win64_count: u32,
        main: fn() -> Launch,
    ) -> i32 {
        let pending = PENDING.lock().unwrap().take();
        if let Some(entry) = pending {
            if entry.backend != Backend::Win64 {
                eprintln!("winelib: dual selection mismatch on PE64 startup");
                return INVALID;
            }
            if !thread::set_backend(Backend::Win64) {
                return INVALID;
            }
            return unsafe {
                crate::wow64::start_pe64_closure(data, win64_tag, win64_count, false, entry.run)
            };
        }
        if SELECTED.load(Ordering::Acquire) != 0 || !thread::set_backend(Backend::Win64) {
            return INVALID;
        }
        unsafe {
            crate::wow64::start_pe64_closure(data, win64_tag, win64_count, false, move || {
                LAUNCHED.store(LAUNCHED_WIN64, Ordering::Release);
                match main().0 {
                    Action::Win64(run) => run(),
                    Action::Exit(code) => code,
                    Action::Wow64(_) => {
                        eprintln!(
                            "winelib: dual application selected WoW64, but was launched directly under Win64"
                        );
                        1
                    }
                }
            })
        }
    }

    /// # Safety
    /// Called only by Wine with a live startup packet from the paired PE32 bridge.
    #[doc(hidden)]
    pub unsafe fn start_wow64(
        data: *mut c_void,
        tag: u32,
        count: u32,
        main: fn() -> Launch,
    ) -> i32 {
        let pending = PENDING.lock().unwrap().take();
        if let Some(entry) = pending {
            let tid_mismatch = if cfg!(target_os = "macos") {
                false
            } else {
                entry.tid != current_tid()
            };
            if entry.backend != Backend::Wow64 || tid_mismatch {
                eprintln!("winelib: dual selection mismatch on WoW64 startup");
                return INVALID;
            }
            if !thread::set_backend(Backend::Wow64) {
                return INVALID;
            }
            return unsafe { crate::wow64::start_closure(data, tag, count, entry.run) };
        }
        if SELECTED.load(Ordering::Acquire) != 0 || !thread::set_backend(Backend::Wow64) {
            return INVALID;
        }
        unsafe {
            crate::wow64::start_closure(data, tag, count, move || {
                LAUNCHED.store(LAUNCHED_WOW64, Ordering::Release);
                match main().0 {
                    Action::Wow64(run) => run(),
                    Action::Exit(code) => code,
                    Action::Win64(_) => {
                        eprintln!(
                            "winelib: dual application selected Win64, but was launched directly under WoW64"
                        );
                        1
                    }
                    #[cfg(target_arch = "aarch64")]
                    Action::Aarch64(_) => {
                        eprintln!(
                            "winelib: dual application selected AArch64, but was launched directly under WoW64"
                        );
                        1
                    }
                }
            })
        }
    }
}

#[cfg(all(
    winelib_target = "dual",
    not(target_arch = "aarch64"),
    not(target_os = "macos")
))]
#[doc(hidden)]
pub use runtime::{select, start_native, start_wow64};
#[cfg(all(
    winelib_target = "dual",
    any(target_arch = "aarch64", target_os = "macos")
))]
#[doc(hidden)]
pub use runtime::{select, start_pe64, start_wow64};
