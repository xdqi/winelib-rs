//! Included in the paired system-only application, not a standalone test.
use crate::win::{self, mem};
use std::{
    cell::RefCell,
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        mpsc,
    },
    time::Duration,
};

// The linker wraps only references in the test ELF. Report uncertain release
// after the actual unmap, once armed by the worker. Count any retries too.
static RELEASES: AtomicUsize = AtomicUsize::new(0);
#[no_mangle]
unsafe extern "C" fn __wrap_munmap(base: *mut u8, len: usize) -> i32 {
    unsafe extern "C" {
        fn __real_munmap(base: *mut u8, len: usize) -> i32;
    }
    let status = unsafe { __real_munmap(base, len) };
    if len == (8 << 20) + 8192 && RELEASES.load(SeqCst) != 0 {
        RELEASES.fetch_add(1, SeqCst);
        return -1;
    }
    status
}

fn early_exit() {
    struct Capture(mpsc::Sender<u32>);
    impl Drop for Capture {
        fn drop(&mut self) {
            self.0.send(unsafe { win::GetCurrentThreadId() }).unwrap();
        }
    }
    let (tx, rx) = mpsc::channel();
    let capture = Capture(tx);
    unsafe { win::SetLastError(0x1234) };
    let result = winelib::thread::try_spawn(move || {
        drop(capture);
        panic!("invalid job entered");
    });
    assert_eq!(unsafe { win::GetLastError() }, 0x1234);
    assert!(matches!(result, Err(winelib::Error::WorkerUnavailable)));
    assert_eq!(rx.try_recv().unwrap(), winelib::startup_thread_id());
    assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected));
    println!("failed start returned ownership to creator");
}

struct LateDrop {
    ready: mpsc::Sender<()>,
    gate: mpsc::Receiver<()>,
    buffer: mem::Vec<u8>,
}
impl Drop for LateDrop {
    fn drop(&mut self) {
        assert!(!winelib::thread::active());
        self.ready.send(()).unwrap();
        self.gate.recv_timeout(Duration::from_secs(4)).unwrap();
        assert_eq!(self.buffer.pop(), Some(9));
        // Growth and direct release still work after this thread's dispatch
        // scope and guarded application stack are gone.
        self.buffer.try_reserve_exact(1 << 20).unwrap();
        assert!(u32::try_from(self.buffer.as_ptr().addr()).is_ok());
    }
}
thread_local! {
    static LATE: RefCell<Option<LateDrop>> = const { RefCell::new(None) };
}

#[winelib::callback]
unsafe fn forbidden(_: *mut std::ffi::c_void) -> u32 {
    eprintln!("invalid callback entered");
    0
}

#[winelib::callback]
fn oversized(_: winelib::wow64::Handle, _: u32, _: usize, _: isize) -> isize {
    eprintln!("oversized result body entered");
    i32::MAX as isize + 1
}

pub fn check() {
    // Adversarial invocations run in separate disposable processes. A high
    // Linux address must fail before lstrlenA can ever dereference it.
    if std::path::Path::new("/app/early").exists() {
        return early_exit();
    }
    let fail_release = std::path::Path::new("/app/cleanup").exists();
    if let Ok(case) = std::fs::read_to_string("/app/negative") {
        match case.as_str() {
            "foreign" => {
                let value = std::thread::spawn(|| Box::new(*b"foreign\0"))
                    .join()
                    .unwrap();
                assert!(value.as_ptr().addr() > u32::MAX as usize);
                assert!(winelib::ConstPtr32::try_from_ptr(value.as_ptr()).is_err());
                unsafe { win::lstrlenA(value.as_ptr()) };
            }
            "linux" => {
                std::thread::spawn(|| unsafe { win::GetCurrentThreadId() })
                    .join()
                    .unwrap();
            }
            "oversized" | "wide-argument" => unsafe {
                // Reject an oversized WPARAM before entry, or an oversized
                // LRESULT after exactly one invocation but before return.
                let wparam = if case == "wide-argument" {
                    1usize << 32
                } else {
                    0
                };
                win::CallWindowProcW(
                    Some(oversized),
                    winelib::wow64::Handle::null(),
                    0,
                    wparam,
                    0,
                );
            },
            "unattached" => unsafe {
                // A plain Windows thread does not have a resumable Rust stack.
                let h = win::CreateThread(
                    std::ptr::null_mut(),
                    0,
                    Some(forbidden),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                );
                assert!(!h.is_null());
                win::WaitForSingleObject(h, 3000);
            },
            _ => unreachable!(),
        }
        panic!("invalid call continued");
    }
    let (send_tid, tid) = mpsc::channel();
    let (finish, go) = mpsc::channel();
    let (ready, dropping) = mpsc::channel();
    let (permit, gate) = mpsc::channel();
    let buffer = mem::vec![9u8; 2 << 20].unwrap();
    let worker = winelib::thread::spawn(move || {
        LATE.replace(Some(LateDrop {
            ready,
            gate,
            buffer,
        }));
        send_tid.send(unsafe { win::GetCurrentThreadId() }).unwrap();
        go.recv().unwrap();
        if fail_release {
            RELEASES.store(1, SeqCst);
        }
        42
    });
    let id = tid.recv().unwrap();
    assert_ne!(id, winelib::startup_thread_id());
    // Open the handle before allowing the worker to exit. DLL_THREAD_DETACH
    // and the Windows wait can both finish while Rust TLS is still blocked.
    unsafe {
        let handle = win::OpenThread(0x100000, 0, id);
        assert!(!handle.is_null());
        finish.send(()).unwrap();
        assert_eq!(win::WaitForSingleObject(handle, 3000), 0);
        assert_ne!(win::CloseHandle(handle), 0);
    }
    dropping.recv_timeout(Duration::from_secs(3)).unwrap();
    let (done, joined) = mpsc::channel();
    let waiter = std::thread::spawn(move || {
        assert!(winelib::thread::try_spawn(|| panic!("unattached job")).is_err());
        done.send(worker.join().unwrap()).unwrap();
    });
    assert_eq!(
        joined.recv_timeout(Duration::from_millis(80)),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
    permit.send(()).unwrap();
    assert_eq!(joined.recv_timeout(Duration::from_secs(3)).unwrap(), 42);
    waiter.join().unwrap();
    if fail_release {
        assert_eq!(RELEASES.swap(0, SeqCst), 2);
        println!("joined after uncertain stack release");
        return;
    }

    // Keep more than a segment of small blocks live across a real TEB query.
    unsafe { win::SetLastError(0x7777) };
    let blocks: Vec<_> = (0..72)
        .map(|i| mem::vec![i as u8; 512 << 10].unwrap())
        .collect();
    assert_eq!(blocks[71][0], 71);
    drop(blocks);
    assert_eq!(unsafe { win::GetLastError() }, 0x7777);

    // Direct allocations from unattached threads must not need a pump on
    // the joining Wine thread. Exercise the same view table concurrently.
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                start.wait();
                for n in 1..=32 {
                    let mut block = mem::vec![0u8; (1 << 20) + n].unwrap();
                    assert_eq!(block[(1 << 20) + n - 1], 0);
                    block[0] = 7;
                    assert!(u32::try_from(block.as_ptr().addr()).is_ok());
                }
            });
        }
    });
    let mut small = mem::vec![3u8; 32].unwrap();
    let direct = mem::vec![0u8; 1 << 20].unwrap();
    let mut returned = std::thread::spawn(move || {
        drop(direct);
        let mut blocks = Vec::new();
        for i in 0u8..72 {
            blocks.push(mem::vec![i; 512 << 10].unwrap());
        }
        assert_eq!(blocks[71][32], 71);
        small.try_reserve_exact(1 << 20).unwrap();
        assert!(small.try_reserve_exact(1usize << 32).is_err());
        small
    })
    .join()
    .unwrap();
    assert!(u32::try_from(returned.as_ptr().addr()).is_ok());
    assert_eq!(returned.as_slice(), &[3u8; 32]);
    returned.shrink_to_fit();
    assert_eq!(returned.len(), 32);
    println!("Windows wait before Rust TLS exit; joined after low release");
    if std::path::Path::new("/app/i386-windows/late.exe").exists() {
        // The probe EXE opens this gate only after the outer Unix call returns.
        std::thread::spawn(move || {
            while !std::path::Path::new("/tmp/after-unix-entry").exists() {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!winelib::thread::active());
            returned.try_reserve_exact(2 << 20).unwrap();
            assert_eq!(returned.as_slice(), &[3u8; 32]);
            assert!(u32::try_from(returned.as_ptr().addr()).is_ok());
            drop(returned);
            drop(mem::new(123).unwrap());
            std::fs::write("/tmp/low-released", b"done").unwrap();
        });
    }
}
