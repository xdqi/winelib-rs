//! Run Rust jobs on Wine-created threads.
//!
//! Use [`try_spawn`] when a worker needs Windows APIs. Each worker has its
//! own Windows thread ID, last error and application stack. An ordinary
//! [`std::thread::spawn`] worker can process Rust data, but cannot call the
//! generated application bindings. Do not start workers under the loader lock
//! (for example in `DllMain`), or wait on a worker that needs the waiting thread.
//!
//! ```no_run
//! # fn example() -> winelib::Result<()> {
//! // Inside #[winelib::main]. The startup ID stays the same on a worker.
//! let original = winelib::startup_thread_id();
//! let worker = winelib::thread::try_spawn(winelib::startup_thread_id)?;
//! assert_eq!(worker.join().expect("worker panicked"), original);
//! # Ok(())
//! # }
//! ```
//!
//! Joining waits for TLS destruction, not just a signaled Windows handle.
//! This needs Linux 6.9 or later with `pidfd_open(PIDFD_THREAD)` allowed.
//! Application shutdown waits for detached Wine workers too.
#[cfg(winelib_target = "dual")]
use crate::Backend;
use crate::{fatal, Error, MainResult};
#[cfg(target_os = "macos")]
use core::ffi::c_void;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "macos")]
use std::sync::atomic::AtomicBool;
#[cfg(winelib_target = "dual")]
use std::sync::atomic::AtomicU8;
use std::{
    cell::Cell,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Condvar, Mutex,
    },
};

thread_local! {
    static TID: Cell<u32> = const { Cell::new(0) };
}
static STARTUP: AtomicU32 = AtomicU32::new(0);
#[cfg(winelib_target = "dual")]
static BACKEND: AtomicU8 = AtomicU8::new(0);

#[cfg(winelib_target = "dual")]
pub(crate) fn set_backend(backend: Backend) -> bool {
    let value = match backend {
        Backend::Win64 => 1,
        Backend::Wow64 => 2,
        #[cfg(target_arch = "aarch64")]
        Backend::Aarch64 => 3,
    };
    BACKEND
        .compare_exchange(0, value, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

#[cfg(winelib_target = "dual")]
pub(crate) fn active_backend() -> Option<Backend> {
    match BACKEND.load(Ordering::Acquire) {
        1 => Some(Backend::Win64),
        2 => Some(Backend::Wow64),
        #[cfg(target_arch = "aarch64")]
        3 => Some(Backend::Aarch64),
        _ => None,
    }
}

/// Windows thread ID of the original application entry, not the current caller.
pub fn startup_thread_id() -> u32 {
    STARTUP.load(Ordering::Acquire)
}

pub(crate) fn current() -> u32 {
    TID.try_with(Cell::get).unwrap_or(0)
}

#[doc(hidden)]
pub fn active() -> bool {
    let attached = current() != 0;
    #[cfg(all(
        winelib_memory = "native",
        not(all(target_os = "macos", winelib_target = "x86_64"))
    ))]
    {
        attached
    }
    #[cfg(all(
        winelib_target = "dual",
        winelib_memory = "mixed",
        not(target_arch = "aarch64"),
        not(target_os = "macos")
    ))]
    {
        attached
            && (active_backend() == Some(Backend::Win64)
                || crate::stack::contains(&[std::hint::black_box(0)]))
    }
    #[cfg(all(
        any(
            not(winelib_memory = "native"),
            all(target_os = "macos", winelib_target = "x86_64")
        ),
        not(all(
            winelib_target = "dual",
            winelib_memory = "mixed",
            not(target_arch = "aarch64"),
            not(target_os = "macos")
        ))
    ))]
    {
        attached && crate::stack::contains(&[std::hint::black_box(0)])
    }
}

#[doc(hidden)]
pub fn active_native() -> bool {
    #[cfg(winelib_target = "dual")]
    {
        active() && active_backend() == Some(Backend::Win64)
    }
    #[cfg(not(winelib_target = "dual"))]
    {
        active()
    }
}

#[doc(hidden)]
pub fn active_wow64() -> bool {
    #[cfg(winelib_target = "dual")]
    {
        active() && active_backend() == Some(Backend::Wow64)
    }
    #[cfg(not(winelib_target = "dual"))]
    {
        active()
    }
}

#[doc(hidden)]
pub fn active_aarch64() -> bool {
    #[cfg(all(winelib_target = "dual", target_arch = "aarch64"))]
    {
        active() && active_backend() == Some(Backend::Aarch64)
    }
    #[cfg(not(all(winelib_target = "dual", target_arch = "aarch64")))]
    {
        active()
    }
}

#[doc(hidden)]
pub fn require() {
    if !active() {
        fatal(format_args!(
            "no live application stack on this Wine thread"
        ));
    }
}

#[doc(hidden)]
pub fn require_native() {
    require();
    #[cfg(winelib_target = "dual")]
    if active_backend() != Some(Backend::Win64) {
        fatal(format_args!(
            "Win64 binding called while running in another backend"
        ));
    }
}

#[doc(hidden)]
pub fn require_wow64() {
    require();
    #[cfg(winelib_target = "dual")]
    if active_backend() != Some(Backend::Wow64) {
        fatal(format_args!(
            "WoW64 binding called while running in another backend"
        ));
    }
}

#[doc(hidden)]
pub fn require_aarch64() {
    require();
    #[cfg(all(winelib_target = "dual", target_arch = "aarch64"))]
    if active_backend() != Some(Backend::Aarch64) {
        fatal(format_args!(
            "AArch64 binding called while running in another backend"
        ));
    }
}

pub(crate) fn begin(tid: u32) -> bool {
    tid != 0
        && STARTUP
            .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
}

fn scope(tid: u32, f: impl FnOnce()) -> bool {
    if tid == 0 || current() != 0 {
        return false;
    }
    let run = || {
        TID.set(tid);
        f();
        TID.set(0);
        0
    };
    #[cfg(all(
        winelib_target = "dual",
        winelib_memory = "mixed",
        not(target_arch = "aarch64"),
        not(target_os = "macos")
    ))]
    {
        if active_backend() == Some(Backend::Win64) {
            run();
            return true;
        }
        crate::stack::run(run) == 0
    }
    #[cfg(all(
        winelib_target = "dual",
        winelib_memory = "mixed",
        target_arch = "aarch64"
    ))]
    {
        if matches!(active_backend(), Some(Backend::Win64 | Backend::Aarch64)) {
            let Ok(base) = crate::low::map(crate::stack::MAPPING) else {
                return false;
            };
            // SAFETY: a dedicated mapping, released only after switching back.
            unsafe {
                let status = crate::stack::run_on(base, run);
                crate::low::release(base);
                return status == 0;
            }
        }
        crate::stack::run(run) == 0
    }
    #[cfg(any(
        all(winelib_target = "wow64", winelib_memory = "mixed"),
        all(
            target_os = "macos",
            any(winelib_target = "x86_64", winelib_target = "dual"),
            any(winelib_memory = "native", winelib_memory = "mixed")
        )
    ))]
    return crate::stack::run(run) == 0;
    #[cfg(any(
        winelib_memory = "low31",
        winelib_memory = "low32",
        all(
            target_arch = "aarch64",
            winelib_memory = "mixed",
            any(winelib_target = "x86_64", winelib_target = "aarch64")
        )
    ))]
    {
        let Ok(base) = crate::low::map(crate::stack::MAPPING) else {
            return false;
        };
        // SAFETY: a dedicated mapping, released only after switching back.
        unsafe {
            let status = crate::stack::run_on(base, run);
            crate::low::release(base);
            status == 0
        }
    }
    #[cfg(all(
        winelib_memory = "native",
        not(all(target_os = "macos", winelib_target = "x86_64"))
    ))]
    {
        run();
        true
    }
}

pub(crate) fn application<T: MainResult>(main: impl FnOnce() -> T) -> Option<i32> {
    let mut exit = None;
    scope(startup_thread_id(), || {
        REGISTRY.lock().unwrap().accepting = true;
        exit = Some(catch_unwind(AssertUnwindSafe(|| main().exit_code())).unwrap_or(1));
        // Detached jobs still own live call stacks. Freeze creation first, but
        // keep the registry available to threads that have not entered yet.
        REGISTRY.lock().unwrap().accepting = false;
        loop {
            let next = REGISTRY.lock().unwrap().workers.last().cloned();
            let Some(worker) = next else {
                break;
            };
            worker.wait();
        }
        // Wine may terminate without running the host libc exit handlers.
        #[cfg(any(
            winelib_target = "wow64",
            winelib_target = "dual",
            target_arch = "aarch64",
            winelib_memory = "low31",
            winelib_memory = "low32"
        ))]
        crate::low::stats::report_memory_stats_if_enabled();
    })
    .then_some(exit)
    .flatten()
}

type Job = Box<dyn FnOnce() + Send + 'static>;
struct Registry {
    accepting: bool,
    serial: u32,
    workers: Vec<Arc<Worker>>,
}
static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    accepting: false,
    serial: 0,
    workers: Vec::new(),
});

struct Worker {
    id: u32,
    job: Mutex<Option<Job>>,
    exit: Mutex<Exit>,
    exit_watch: std::sync::OnceLock<ThreadExit>,
    ready: Condvar,
}

enum Exit {
    Starting,
    Entering,
    Running,
    Failed,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct ThreadExit(OwnedFd);

#[cfg(target_os = "linux")]
impl ThreadExit {
    // PIDFD_THREAD was added in Linux 6.9; it is O_EXCL in the Linux UAPI.
    const PIDFD_THREAD: libc::c_int = libc::O_EXCL;

    fn current() -> Option<Self> {
        // Linux 6.9+ PIDFD_THREAD. Open from the running task before user code.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::gettid(), Self::PIDFD_THREAD) };
        if fd < 0 {
            return None;
        }
        Some(Self(unsafe { OwnedFd::from_raw_fd(fd as i32) }))
    }

    fn exited(&self, timeout: i32) -> bool {
        let mut pfd = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let n = unsafe { libc::poll(&mut pfd, 1, timeout) };
            if n == 1 && pfd.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                return true;
            }
            if n == 0 {
                return false;
            }
            if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            fatal(format_args!("cannot synchronize with Wine worker exit"));
        }
    }
}

#[cfg(target_os = "macos")]
mod mach {
    use super::*;

    pub const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
    pub const MACH_MSG_TYPE_MAKE_SEND_ONCE: u32 = 21;
    pub const MACH_NOTIFY_DEAD_NAME: i32 = 72;
    pub const MACH_RCV_MSG: i32 = 0x0000_0002;
    pub const MACH_RCV_TIMEOUT: i32 = 0x0000_0100;
    pub const MACH_RCV_TIMED_OUT: i32 = 0x1000_4003;
    pub const MACH_RCV_INTERRUPTED: i32 = 0x1000_4005;

    #[allow(dead_code)]
    #[repr(C)]
    pub struct MachMsgHeader {
        pub bits: u32,
        pub size: u32,
        pub remote: u32,
        pub local: u32,
        pub voucher: u32,
        pub id: i32,
    }
    const _: () = assert!(size_of::<MachMsgHeader>() == 24);

    #[allow(dead_code)]
    #[repr(C, align(8))]
    pub struct DeadNameMsg {
        pub hdr: MachMsgHeader,
        pub ndr: [u8; 8],
        pub name: u32,
        pub _trailer: [u8; 92],
    }

    unsafe extern "C" {
        pub static mach_task_self_: u32;
        pub fn mach_thread_self() -> u32;
        pub fn mach_port_allocate(task: u32, right: u32, name: *mut u32) -> i32;
        pub fn mach_port_request_notification(
            task: u32,
            name: u32,
            msgid: i32,
            sync: u32,
            notify: u32,
            notify_poly: u32,
            previous: *mut u32,
        ) -> i32;
        pub fn mach_msg(
            msg: *mut c_void,
            option: i32,
            send_size: u32,
            rcv_size: u32,
            rcv_name: u32,
            timeout: u32,
            notify: u32,
        ) -> i32;
        pub fn mach_port_deallocate(task: u32, name: u32) -> i32;
        pub fn mach_port_destruct(task: u32, name: u32, srdelta: i32, guard: u64) -> i32;
    }
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct ThreadExit {
    notify_port: u32,
    thread_port: u32,
    dead: AtomicBool,
    // Serialize Mach receives across concurrent waiters (e.g., JoinHandle::join
    // vs shutdown) since MACH_NOTIFY_DEAD_NAME delivers a single send-once message.
    wait_lock: Mutex<()>,
}

#[cfg(target_os = "macos")]
impl ThreadExit {
    fn current() -> Option<Self> {
        let task = unsafe { mach::mach_task_self_ };
        let thread_port = unsafe { mach::mach_thread_self() };
        if thread_port == 0 {
            return None;
        }
        let mut notify_port = 0u32;
        let kr = unsafe {
            mach::mach_port_allocate(task, mach::MACH_PORT_RIGHT_RECEIVE, &mut notify_port)
        };
        if kr != 0 || notify_port == 0 {
            unsafe { mach::mach_port_deallocate(task, thread_port) };
            return None;
        }
        let mut prev = 0u32;
        let kr = unsafe {
            mach::mach_port_request_notification(
                task,
                thread_port,
                mach::MACH_NOTIFY_DEAD_NAME,
                0,
                notify_port,
                mach::MACH_MSG_TYPE_MAKE_SEND_ONCE,
                &mut prev,
            )
        };
        if prev != 0 {
            unsafe { mach::mach_port_deallocate(task, prev) };
        }
        if kr != 0 {
            unsafe {
                mach::mach_port_destruct(task, notify_port, 0, 0);
                mach::mach_port_deallocate(task, thread_port);
            }
            return None;
        }
        Some(Self {
            notify_port,
            thread_port,
            dead: AtomicBool::new(false),
            wait_lock: Mutex::new(()),
        })
    }

    fn exited(&self, timeout_ms: i32) -> bool {
        if self.dead.load(Ordering::Acquire) {
            return true;
        }
        let _guard = if timeout_ms == 0 {
            let Ok(guard) = self.wait_lock.try_lock() else {
                return false;
            };
            guard
        } else {
            self.wait_lock.lock().unwrap()
        };
        if self.dead.load(Ordering::Acquire) {
            return true;
        }
        let deadline = (timeout_ms > 0).then(|| {
            std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64)
        });
        let mut msg: mach::DeadNameMsg = unsafe { std::mem::zeroed() };
        loop {
            let (options, timeout) = if timeout_ms < 0 {
                (mach::MACH_RCV_MSG, 0u32)
            } else if timeout_ms == 0 {
                (mach::MACH_RCV_MSG | mach::MACH_RCV_TIMEOUT, 0u32)
            } else {
                let remaining = deadline
                    .unwrap()
                    .saturating_duration_since(std::time::Instant::now())
                    .as_millis()
                    .min(u128::from(u32::MAX)) as u32;
                (mach::MACH_RCV_MSG | mach::MACH_RCV_TIMEOUT, remaining)
            };
            let kr = unsafe {
                mach::mach_msg(
                    (&raw mut msg).cast(),
                    options,
                    0,
                    size_of::<mach::DeadNameMsg>() as u32,
                    self.notify_port,
                    timeout,
                    0,
                )
            };
            if kr == 0 {
                if msg.hdr.id == mach::MACH_NOTIFY_DEAD_NAME {
                    self.dead.store(true, Ordering::Release);
                    return true;
                }
                continue;
            }
            if kr == mach::MACH_RCV_TIMED_OUT {
                return false;
            }
            if kr == mach::MACH_RCV_INTERRUPTED {
                continue;
            }
            fatal(format_args!(
                "cannot synchronize with Wine worker exit (mach_msg={kr:#x})"
            ));
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for ThreadExit {
    fn drop(&mut self) {
        let task = unsafe { mach::mach_task_self_ };
        unsafe {
            mach::mach_port_destruct(task, self.notify_port, 0, 0);
            mach::mach_port_deallocate(task, self.thread_port);
        }
    }
}

impl Worker {
    fn publish(&self, exit: Exit) {
        let mut state = self.exit.lock().unwrap();
        // Never turn an already-executed job into a failed start, even if
        // stack cleanup reports a secondary error after dispatch retired.
        if matches!(*state, Exit::Starting | Exit::Entering) {
            *state = exit;
            self.ready.notify_all();
        }
    }
    fn forget(&self) {
        REGISTRY.lock().unwrap().workers.retain(|w| w.id != self.id);
    }
    fn started(&self) -> bool {
        let mut state = self.exit.lock().unwrap();
        while matches!(*state, Exit::Starting | Exit::Entering) {
            state = self.ready.wait(state).unwrap();
        }
        matches!(*state, Exit::Running)
    }
    fn wait(&self) {
        // Wine can signal the Windows handle before pthread TLS destructors.
        // Pin this specific OS thread (pidfd on Linux, Mach dead-name
        // notification on macOS). The state becomes immutable on publication;
        // keep no worker lock across waiting: another worker may still be
        // returning from spawn().
        if self.started() {
            self.exit_watch.get().unwrap().exited(-1);
        }
        self.forget();
    }
}

/// Entered only through the reserved thread entry, never a callback token.
pub(crate) fn run_worker(id: u32, tid: u32) -> bool {
    let worker = REGISTRY
        .lock()
        .unwrap()
        .workers
        .iter()
        .find(|w| w.id == id)
        .cloned();
    let Some(worker) = worker else {
        return false;
    };
    // Claim the entry once, but leave ownership of the job with the spawner
    // until setup succeeds. Even dropping captured values can run user code.
    {
        let mut state = worker.exit.lock().unwrap();
        if !matches!(*state, Exit::Starting) {
            return false;
        }
        *state = Exit::Entering;
    }
    let Some(exit_watch) = ThreadExit::current() else {
        worker.publish(Exit::Failed);
        return true;
    };
    if !scope(tid, || {
        let job = worker.job.lock().unwrap().take().unwrap();
        worker.exit_watch.set(exit_watch).unwrap();
        worker.publish(Exit::Running);
        job();
    }) {
        worker.publish(Exit::Failed);
    }
    true
}

/// One owned result. Dropping the handle detaches the job; application exit
/// still waits for detached Wine workers and their TLS destructors.
pub struct JoinHandle<T> {
    worker: Arc<Worker>,
    result: Arc<Mutex<Option<std::thread::Result<T>>>>,
}
impl<T> JoinHandle<T> {
    /// Wait for actual thread exit, including Rust TLS destruction.
    pub fn join(self) -> std::thread::Result<T> {
        self.worker.wait();
        self.result
            .lock()
            .unwrap()
            .take()
            .unwrap_or_else(|| Err(Box::new("Wine worker could not enter Rust")))
    }
}

/// Start an owned job on a new Windows thread in this process.
///
/// # Panics
///
/// Panics if [`try_spawn`] cannot start the worker. Prefer that function
/// when an error must be reported without unwinding or aborting.
pub fn spawn<F, T>(f: F) -> JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    try_spawn(f).expect("cannot start Wine worker")
}

/// Like [`spawn`], but wait for confirmation that the worker can enter Rust
/// and return a creation error instead of panicking. The job may already be
/// running when this returns. Use [`JoinHandle::join`] to wait for its result.
///
/// # Errors
///
/// Returns [`Error::WorkerUnavailable`] if called outside a live Wine scope,
/// during shutdown or if thread, stack or pidfd setup fails. On `Err` the
/// closure did not run.
pub fn try_spawn<F, T>(f: F) -> crate::Result<JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    if !active() {
        return Err(Error::WorkerUnavailable);
    }
    let result = Arc::new(Mutex::new(None));
    let output = result.clone();
    let job: Job = Box::new(move || {
        let value = catch_unwind(AssertUnwindSafe(f));
        *output.lock().unwrap() = Some(value);
    });
    let worker = {
        let mut registry = REGISTRY.lock().unwrap();
        if !registry.accepting {
            return Err(Error::WorkerUnavailable);
        }
        let id = registry
            .serial
            .checked_add(1)
            .ok_or(Error::WorkerUnavailable)?;
        registry.serial = id;
        let worker = Arc::new(Worker {
            id,
            job: Mutex::new(Some(job)),
            exit: Mutex::new(Exit::Starting),
            exit_watch: std::sync::OnceLock::new(),
            ready: Condvar::new(),
        });
        // Detached jobs have no joiner to release their exit watcher. Reap
        // completed jobs before adding more, without blocking or touching Wine
        // pthreads.
        registry
            .workers
            .retain(|w| !w.exit_watch.get().is_some_and(|e| e.exited(0)));
        registry.workers.push(worker.clone());
        worker
    };
    if !create(worker.id) {
        worker.publish(Exit::Failed);
        worker.forget();
        return Err(Error::WorkerUnavailable);
    }
    if !worker.started() {
        let unclaimed = worker.job.lock().unwrap().take();
        drop(unclaimed);
        worker.forget();
        return Err(Error::WorkerUnavailable);
    }
    Ok(JoinHandle { worker, result })
}

#[cfg(any(
    target_arch = "aarch64",
    winelib_target = "wow64",
    all(
        target_os = "macos",
        any(winelib_target = "x86_64", winelib_target = "dual")
    )
))]
use crate::wow64::create;
#[cfg(not(any(
    target_arch = "aarch64",
    winelib_target = "wow64",
    winelib_target = "dual",
    all(target_os = "macos", winelib_target = "x86_64")
)))]
use native::create;
#[cfg(all(
    winelib_target = "dual",
    not(target_arch = "aarch64"),
    not(target_os = "macos")
))]
fn create(id: u32) -> bool {
    match active_backend() {
        Some(Backend::Win64) => native::create(id),
        Some(Backend::Wow64) => crate::wow64::create(id),
        None => false,
    }
}
#[cfg(not(any(
    target_arch = "aarch64",
    winelib_target = "wow64",
    all(
        target_os = "macos",
        any(winelib_target = "x86_64", winelib_target = "dual")
    )
)))]
pub use native::start_native;
#[cfg(all(
    winelib_target = "dual",
    not(target_arch = "aarch64"),
    not(target_os = "macos")
))]
pub(crate) use native::start_native_closure;

#[cfg(not(any(
    target_arch = "aarch64",
    winelib_target = "wow64",
    all(
        target_os = "macos",
        any(winelib_target = "x86_64", winelib_target = "dual")
    )
)))]
mod native {
    use super::*;
    macro_rules! imports {
        ($abi:literal) => {
            unsafe extern $abi {
                #[link_name="__winelib_kernel32$GetCurrentThreadId"] fn tid() -> u32;
                #[link_name="__winelib_kernel32$GetLastError"] fn last_error() -> u32;
                #[link_name="__winelib_kernel32$SetLastError"] fn set_error(code:u32);
                #[link_name="__winelib_kernel32$CreateThread"]
                fn create_thread(attrs:usize, stack:usize, entry:unsafe extern $abi fn(*const Start)->u32, arg:*const Start, flags:u32, tid:usize) -> usize;
                #[link_name="__winelib_kernel32$CreateEventW"]
                fn create_event(attrs: usize, manual: i32, initial: i32, name: usize) -> usize;
                #[link_name="__winelib_kernel32$SetEvent"] fn set_event(handle: usize) -> i32;
                #[link_name="__winelib_kernel32$WaitForMultipleObjects"]
                fn wait_any(n:u32, handles:*const usize, all:i32, millis:u32) -> u32;
                #[link_name="__winelib_kernel32$CloseHandle"] fn close(handle:usize) -> i32;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    imports!("win64");
    #[cfg(target_arch = "x86")]
    imports!("stdcall");

    #[repr(C)]
    struct Start {
        entered: usize,
        id: u32,
    }

    #[winelib_macros::callback]
    unsafe fn entry(data: *const Start) -> u32 {
        // Copy before signaling: the creator can then release the frame.
        let Start { entered, id } = unsafe { data.read() };
        if unsafe { set_event(entered) } == 0 {
            return 1;
        }
        u32::from(!run_worker(id, unsafe { tid() }))
    }

    pub(super) fn create(id: u32) -> bool {
        unsafe {
            let saved = last_error();
            let entered = create_event(0, 1, 0, 0);
            let mut started = false;
            if entered != 0 {
                let start = Start { entered, id };
                let handle = create_thread(0, 0, entry, &start, 0, 0);
                if handle != 0 {
                    // DLL_THREAD_ATTACH can end the thread before entry. Put
                    // the event first in case both objects are signaled.
                    started = match wait_any(2, [entered, handle].as_ptr(), 0, u32::MAX) {
                        0 => true,
                        1 => false,
                        _ => fatal(format_args!("uncertain Wine worker entry")),
                    };
                    close(handle);
                }
                close(entered);
            }
            set_error(saved);
            started
        }
    }
    /// # Safety
    /// Only from Wine's application CRT entry on its live startup thread.
    #[doc(hidden)]
    pub unsafe fn start_native<T: MainResult>(main: fn() -> T) -> i32 {
        unsafe { start_native_closure(main) }
    }

    pub(crate) unsafe fn start_native_closure<T: MainResult>(main: impl FnOnce() -> T) -> i32 {
        if !begin(unsafe { tid() }) {
            return 1;
        }
        #[cfg(any(winelib_memory = "low31", winelib_memory = "low32"))]
        {
            let limit = if cfg!(winelib_memory = "low31") {
                i32::MAX as usize
            } else {
                u32::MAX as usize
            };
            if !crate::image::verify(limit) || crate::low::init(0x10000, limit).is_err() {
                eprintln!("winelib: native constrained image or allocator initialization failed");
                return 1;
            }
        }
        application(main).unwrap_or(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    struct OnDrop(mpsc::Sender<std::thread::ThreadId>);
    impl Drop for OnDrop {
        fn drop(&mut self) {
            self.0.send(std::thread::current().id()).unwrap();
        }
    }

    #[test]
    fn failed_entry_neither_runs_nor_drops_the_job_on_an_unprepared_stack() {
        let (tx, rx) = mpsc::channel();
        let value = OnDrop(tx);
        let worker = Arc::new(Worker {
            id: 1,
            job: Mutex::new(Some(Box::new(move || {
                drop(value);
                panic!("invalid thread entry ran the job");
            }))),
            exit: Mutex::new(Exit::Starting),
            exit_watch: std::sync::OnceLock::new(),
            ready: Condvar::new(),
        });
        REGISTRY.lock().unwrap().workers.push(worker.clone());
        // Supply an invalid Windows TID at the private boundary. The normal
        // PE32 path checks its TEB before it can reach this entry.
        std::thread::spawn(|| {
            assert!(run_worker(1, 0));
            assert!(!run_worker(1, 0));
        })
        .join()
        .unwrap();
        assert!(!worker.started());
        assert!(rx.try_recv().is_err());
        worker.forget();
        drop(worker);
        assert_eq!(rx.recv().unwrap(), std::thread::current().id());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn thread_exit_waits_for_tls_destructors_and_supports_repeat_checks() {
        struct TlsFlag(Arc<AtomicBool>);
        impl Drop for TlsFlag {
            fn drop(&mut self) {
                std::thread::sleep(std::time::Duration::from_millis(20));
                self.0.store(true, Ordering::Release);
            }
        }
        thread_local! {
            static FLAG: std::cell::RefCell<Option<TlsFlag>> =
                const { std::cell::RefCell::new(None) };
        }

        let dtor_done = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let (go_tx, go_rx) = mpsc::channel();

        let dtor_thread = dtor_done.clone();
        let handle = std::thread::spawn(move || {
            FLAG.with(|slot| *slot.borrow_mut() = Some(TlsFlag(dtor_thread)));
            let watcher = ThreadExit::current().expect("ThreadExit::current");
            tx.send(watcher).unwrap();
            go_rx.recv().unwrap();
        });

        let watcher = rx.recv().unwrap();
        assert!(!watcher.exited(0));
        go_tx.send(()).unwrap();

        assert!(watcher.exited(-1));
        assert!(dtor_done.load(Ordering::Acquire));
        assert!(watcher.exited(0));
        assert!(watcher.exited(-1));
        handle.join().unwrap();
    }
}
