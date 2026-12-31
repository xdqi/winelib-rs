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
#[cfg(winelib_target = "dual")]
use std::sync::atomic::AtomicU8;
use std::{
    cell::Cell,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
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
    #[cfg(winelib_memory = "native")]
    {
        attached
    }
    #[cfg(all(winelib_target = "dual", winelib_memory = "mixed"))]
    {
        attached
            && (active_backend() == Some(Backend::Win64)
                || crate::stack::contains(&[std::hint::black_box(0)]))
    }
    #[cfg(all(
        not(winelib_memory = "native"),
        not(all(winelib_target = "dual", winelib_memory = "mixed"))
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
            "Win64 binding called while running in WoW64 mode"
        ));
    }
}

#[doc(hidden)]
pub fn require_wow64() {
    require();
    #[cfg(winelib_target = "dual")]
    if active_backend() != Some(Backend::Wow64) {
        fatal(format_args!(
            "WoW64 binding called while running in Win64 mode"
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
    #[cfg(all(winelib_target = "dual", winelib_memory = "mixed"))]
    {
        if active_backend() == Some(Backend::Win64) {
            run();
            return true;
        }
        crate::stack::run(run) == 0
    }
    #[cfg(all(not(winelib_target = "dual"), winelib_memory = "mixed"))]
    return crate::stack::run(run) == 0;
    #[cfg(any(winelib_memory = "low31", winelib_memory = "low32"))]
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
    #[cfg(winelib_memory = "native")]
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
    fd: std::sync::OnceLock<OwnedFd>,
    ready: Condvar,
}

enum Exit {
    Starting,
    Entering,
    Running,
    Failed,
}

// PIDFD_THREAD was added in Linux 6.9; it is O_EXCL in the Linux UAPI.
const PIDFD_THREAD: libc::c_int = libc::O_EXCL;
fn exited(fd: &OwnedFd, timeout: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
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
        // A thread pidfd pins this specific Linux task (no TID-reuse race).
        // The state becomes immutable on publication; keep no worker lock
        // across poll: another worker may still be returning from spawn().
        if self.started() {
            exited(self.fd.get().unwrap(), -1);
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
    // Linux 6.9+ PIDFD_THREAD. Open from the running task before user code.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::gettid(), PIDFD_THREAD) };
    if fd < 0 {
        worker.publish(Exit::Failed);
        return true;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    if !scope(tid, || {
        let job = worker.job.lock().unwrap().take().unwrap();
        worker.fd.set(fd).unwrap();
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
            fd: std::sync::OnceLock::new(),
            ready: Condvar::new(),
        });
        // Detached jobs have no joiner to release their pidfd. Reap completed
        // jobs before adding more, without blocking or touching Wine pthreads.
        registry
            .workers
            .retain(|w| !w.fd.get().is_some_and(|fd| exited(fd, 0)));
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

#[cfg(winelib_target = "wow64")]
use crate::wow64::create;
#[cfg(not(any(winelib_target = "wow64", winelib_target = "dual")))]
use native::create;
#[cfg(winelib_target = "dual")]
fn create(id: u32) -> bool {
    match active_backend() {
        Some(Backend::Win64) => native::create(id),
        Some(Backend::Wow64) => crate::wow64::create(id),
        None => false,
    }
}
#[cfg(not(winelib_target = "wow64"))]
pub use native::start_native;
#[cfg(winelib_target = "dual")]
pub(crate) use native::start_native_closure;

#[cfg(not(winelib_target = "wow64"))]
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
            fd: std::sync::OnceLock::new(),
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
}
