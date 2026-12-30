#[forbid(dead_code)]
mod sample {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}
#[allow(dead_code)]
mod strict {
    include!(concat!(env!("OUT_DIR"), "/strict.rs"));
}

#[allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]
mod windows {
    include!(concat!(env!("OUT_DIR"), "/windows.rs"));
}

use core::ffi::c_void;
use sample::{mem, Row, Sample, Text};
use std::{
    cell::{Cell, RefCell},
    ops::Range,
    ptr,
    sync::{mpsc, Arc, Barrier},
    time::Duration,
};
use winelib::{Error, Win32Error};

const CREATOR: &str = r"Z:\app\sample_creator.dll";
const TLS: &str = r"Z:\app\sample_tls.dll";
const UNATTACHED: &str = r"Z:\app\sample_unattached.dll";
const ROUNDS: u32 = 8;
const LIMIT: usize = if cfg!(winelib_memory = "low31") {
    i32::MAX as usize
} else if cfg!(winelib_memory = "low32") {
    u32::MAX as usize
} else {
    usize::MAX
};

fn placed<T: ?Sized>(value: &T) {
    let start = ptr::from_ref(value).addr();
    let last = start.checked_add(std::mem::size_of_val(value) - 1).unwrap();
    assert!(last <= LIMIT, "{start:#x}..={last:#x} above {LIMIT:#x}");
}

fn module(path: &str) -> windows::HMODULE {
    let name = mem::wstr(path.rsplit('\\').next().unwrap()).unwrap();
    unsafe { windows::GetModuleHandleW(name.as_ptr()) }
}

// Prove each copy can actually unload. Do not keep a control reference alive
// while testing the last owner, or a spurious FreeLibrary would be invisible.
fn unload_control(path: &str) {
    assert!(module(path).is_null());
    let wide = mem::wstr(path).unwrap();
    unsafe {
        let handle = windows::LoadLibraryW(wide.as_ptr());
        assert!(!handle.is_null());
        assert_eq!(module(path), handle);
        assert_ne!(windows::FreeLibrary(handle), 0);
    }
    assert!(module(path).is_null());
}

fn load(path: &str) -> Arc<Sample> {
    let api = unsafe { Sample::load(path) }.unwrap();
    assert!(!module(path).is_null());
    assert_eq!(unsafe { api.scale_v1(14, 3) }, Some(42));
    Arc::new(api)
}

#[winelib::callback]
unsafe fn observe(cookie: *mut c_void, row: *const Row) -> i32 {
    unsafe {
        *cookie.cast::<u32>() += 1;
        (*row).tag as i32 + (*row).name.len as i32
    }
}

thread_local! {
    static RUST_TID: Cell<u32> = const { Cell::new(0) };
    static LATE: RefCell<Option<LateDrop>> = const { RefCell::new(None) };
}

// A constrained native application runs on its own guarded mapping, not the
// original stack reported by the Windows TEB. Check both independently.
fn app_stack(row: &Row, wine: &Range<usize>) -> Range<usize> {
    if LIMIT == usize::MAX {
        return wine.clone();
    }
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let regions: Vec<_> = maps
        .lines()
        .map(|line| {
            let mut fields = line.split_whitespace();
            let (lo, hi) = fields.next().unwrap().split_once('-').unwrap();
            let addr = |s| usize::from_str_radix(s, 16).unwrap();
            (addr(lo)..addr(hi), fields.next().unwrap())
        })
        .collect();
    let pages = regions
        .windows(3)
        .find(|p| p[1].0.contains(&ptr::from_ref(row).addr()))
        .unwrap();
    let stack = pages[1].0.clone();
    assert!(pages[1].1.starts_with("rw-"));
    assert!(pages[0].1.starts_with("---") && pages[0].0.end == stack.start);
    assert!(pages[2].1.starts_with("---") && pages[2].0.start == stack.end);
    assert!(stack.end - 1 <= LIMIT);
    stack
}

struct Thread {
    pid: u32,
    tid: u32,
    wine: Range<usize>,
    app: Range<usize>,
    tls: usize,
}

struct Shared<'a> {
    api: &'a Sample,
    rendezvous: &'a Barrier,
    thread: &'a Thread,
    slot: u32,
    outer: Cell<u32>,
    inner: Cell<u32>,
}

impl Shared<'_> {
    fn check<T>(&self, frame: &T) {
        assert!(self.thread.app.contains(&ptr::from_ref(frame).addr()));
        placed(&*std::hint::black_box(Box::new(self.thread.tid)));
        assert_eq!(RUST_TID.get(), self.thread.tid);
        assert_eq!(RUST_TID.with(|v| v.as_ptr().addr()), self.thread.tls);
        unsafe {
            assert_eq!(windows::GetCurrentProcessId(), self.thread.pid);
            assert_eq!(windows::GetCurrentThreadId(), self.thread.tid);
            // TlsGetValue clears last error on success, unlike the ID queries.
            assert_eq!(
                windows::TlsGetValue(self.slot),
                ptr::from_ref(self).cast_mut().cast()
            );
            assert_eq!(windows::GetLastError(), 0);
        }
    }
}

#[winelib::callback]
unsafe fn inner(cookie: *mut c_void, row: *const Row) -> i32 {
    let state = unsafe { &*cookie.cast::<Shared<'_>>() };
    state.inner.set(state.inner.get() + 1);
    unsafe {
        assert_eq!(windows::GetLastError(), 0x6666);
        // Both nested calls must be live at once, with distinct TEB values.
        windows::SetLastError(state.thread.tid);
        state.rendezvous.wait();
        assert_eq!(windows::GetLastError(), state.thread.tid);
        let frame = std::hint::black_box(1);
        state.check(&frame);
        windows::SetLastError(0x7777);
        if state.inner.get() == 1 {
            // Keep more than one 32 MiB segment of small blocks live. In low
            // modes request one byte beyond the full addressable range; native
            // uses a capacity overflow rather than relying on host memory pressure.
            let blocks: Vec<_> = (0..72)
                .map(|i| mem::vec![i as u8; 512 << 10].unwrap())
                .collect();
            assert_eq!(blocks[71][0], 71);
            for block in &blocks {
                placed(block.as_slice());
            }
            assert_eq!(windows::GetLastError(), 0x7777);
            drop(blocks);
            let bytes = LIMIT.saturating_add(2);
            assert!(Vec::<u8>::new().try_reserve_exact(bytes).is_err());
            assert_eq!(windows::GetLastError(), 0x7777);
        }
        let direct = mem::vec![1u8; 1 << 20].unwrap();
        placed(direct.as_slice());
        assert_eq!(windows::GetLastError(), 0x7777);
        drop(direct);
        assert_eq!(windows::GetLastError(), 0x7777);
        (*row).tag as i32 + (*row).name.len as i32
    }
}

#[winelib::callback]
unsafe fn nested(cookie: *mut c_void, row: *const Row) -> i32 {
    let state = unsafe { &*cookie.cast::<Shared<'_>>() };
    state.outer.set(state.outer.get() + 1);
    unsafe {
        assert_eq!(windows::GetLastError(), 0x6666);
        let frame = std::hint::black_box(2);
        state.check(&frame);
        windows::SetLastError(0x5555);
        assert_eq!(state.api.visit_v1(row, Some(inner), cookie), 13);
        assert_eq!(windows::GetLastError(), 0x8888);
        state.check(&frame);
        windows::SetLastError(0x7777);
        drop(mem::wstr("temporary").unwrap());
    }
    12
}

fn overlap(api: &Sample, rendezvous: &Barrier, slot: u32) -> Thread {
    let tag = 9;
    let name = b"abc";
    #[allow(clippy::needless_update)]
    let row = winelib::abi!(Row {
        tag,
        score: 1.5,
        name: Text {
            data: name.as_ptr(),
            len: name.len()
        },
        ..Default::default()
    });
    placed(name);
    placed(&row);
    let (mut low, mut high) = (0, 0);
    unsafe { windows::GetCurrentThreadStackLimits(&mut low, &mut high) };
    let wine = low as usize..high as usize;
    assert!(!wine.is_empty());
    let thread = Thread {
        pid: unsafe { windows::GetCurrentProcessId() },
        tid: unsafe { windows::GetCurrentThreadId() },
        app: app_stack(&row, &wine),
        wine,
        tls: RUST_TID.with(|v| v.as_ptr().addr()),
    };
    assert!(thread.app.contains(&ptr::from_ref(&row).addr()));
    assert_eq!(RUST_TID.replace(thread.tid), 0);
    let state = Shared {
        api,
        rendezvous,
        thread: &thread,
        slot,
        outer: Cell::new(0),
        inner: Cell::new(0),
    };
    // The provider is reentrant and retains neither pointer. The Arc held by
    // each caller pins the module through all callbacks and synchronous calls.
    let cookie = ptr::from_ref(&state).cast_mut().cast();
    unsafe {
        assert!(windows::TlsGetValue(slot).is_null());
        assert_eq!(windows::GetLastError(), 0);
        assert_ne!(windows::TlsSetValue(slot, cookie), 0);
        for n in 1..=ROUNDS {
            windows::SetLastError(0x5555);
            assert_eq!(api.visit_v1(&row, Some(nested), cookie), 13);
            assert_eq!(windows::GetLastError(), 0x8888);
            assert_eq!((state.outer.get(), state.inner.get()), (n, n));
            state.check(&row);
        }
        assert_ne!(windows::TlsSetValue(slot, ptr::null_mut()), 0);
    }
    RUST_TID.set(0);
    thread
}

fn creator_exit() {
    unload_control(CREATOR);
    let api = winelib::thread::spawn(|| load(CREATOR)).join().unwrap();
    assert!(!module(CREATOR).is_null());
    assert_eq!(unsafe { api.scale_v1(14, 3) }, Some(42));
    let slot = unsafe { windows::TlsAlloc() };
    assert_ne!(slot, u32::MAX);
    let gate = Arc::new(Barrier::new(2));
    let shared = api.clone();
    let other = gate.clone();
    let handle = winelib::thread::spawn(move || overlap(&shared, &other, slot));
    let a = overlap(&api, &gate, slot);
    let b = handle.join().unwrap();
    assert_eq!(a.pid, b.pid);
    assert_eq!(a.tid, winelib::startup_thread_id());
    assert_ne!(a.tid, b.tid);
    assert_ne!(a.tls, b.tls);
    assert!(a.wine.end <= b.wine.start || b.wine.end <= a.wine.start);
    assert!(a.app.end <= b.app.start || b.app.end <= a.app.start);
    assert_ne!(unsafe { windows::TlsFree(slot) }, 0);
    assert!(!module(CREATOR).is_null());
    unsafe { windows::SetLastError(0x2468) };
    drop(api);
    assert_eq!(unsafe { windows::GetLastError() }, 0x2468);
    assert!(module(CREATOR).is_null());
}

struct LateDrop {
    owner: Option<Arc<Sample>>,
    buffer: Vec<u8>,
    progress: mpsc::Sender<()>,
    gate: mpsc::Receiver<()>,
}

impl Drop for LateDrop {
    fn drop(&mut self) {
        assert!(!winelib::thread::active());
        self.progress.send(()).unwrap();
        self.gate.recv_timeout(Duration::from_secs(4)).unwrap();
        assert_eq!(self.buffer.pop(), Some(9));
        drop(std::mem::take(&mut self.buffer));
        drop(self.owner.take().unwrap());
        self.progress.send(()).unwrap();
    }
}

fn late_tls_drop() {
    unload_control(TLS);
    let (send_id, id) = mpsc::channel();
    let (permit, gate) = mpsc::channel();
    let (progress, dropped) = mpsc::channel();
    let worker = winelib::thread::spawn(move || {
        let owner = load(TLS);
        let buffer = vec![9u8; 2 << 20];
        placed(buffer.as_slice());
        send_id
            .send(unsafe { windows::GetCurrentThreadId() })
            .unwrap();
        gate.recv().unwrap();
        LATE.replace(Some(LateDrop {
            owner: Some(owner),
            buffer,
            progress,
            gate,
        }));
    });
    // Keep the real TLS destructor blocked beyond the Windows handle wait.
    unsafe {
        let handle = windows::OpenThread(0x100000, 0, id.recv().unwrap());
        assert!(!handle.is_null());
        permit.send(()).unwrap();
        assert_eq!(windows::WaitForSingleObject(handle, 3000), 0);
        assert_ne!(windows::CloseHandle(handle), 0);
    }
    dropped.recv_timeout(Duration::from_secs(3)).unwrap();
    let handle = module(TLS);
    assert!(!handle.is_null());
    let (report, waiter_state) = mpsc::sync_channel(0);
    let waiter = std::thread::spawn(move || {
        report.send(()).unwrap();
        worker.join().unwrap();
        dropped.try_recv().unwrap();
        report.send(()).unwrap();
    });
    waiter_state.recv().unwrap();
    assert_eq!(
        waiter_state.recv_timeout(Duration::from_millis(80)),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
    permit.send(()).unwrap();
    waiter_state.recv_timeout(Duration::from_secs(3)).unwrap();
    waiter.join().unwrap();
    assert_eq!(module(TLS), handle);
}

fn unattached_drop() {
    unload_control(UNATTACHED);
    let owner = load(UNATTACHED);
    let handle = module(UNATTACHED);
    std::thread::spawn(move || {
        assert!(!winelib::thread::active());
        assert!(winelib::thread::try_spawn(|| panic!("unattached job")).is_err());
        drop(owner);
    })
    .join()
    .unwrap();
    assert_eq!(module(UNATTACHED), handle);
}

#[winelib::main]
fn main() -> i32 {
    std::panic::catch_unwind(|| unsafe {
        let path = r"Z:\app\sample_provider.dll";
        assert!(module(path).is_null());
        windows::SetLastError(0x1234);
        assert!(matches!(
            strict::Strict::load(path),
            Err(Error::MissingExport {
                name: "scale_v2",
                code: Win32Error(127)
            })
        ));
        assert_eq!(windows::GetLastError(), 0x1234);
        assert!(module(path).is_null());
        windows::SetLastError(0x2345);
        assert!(matches!(
            Sample::load(r"Z:\app\not-present.dll"),
            Err(Error::Module(Win32Error(126)))
        ));
        assert_eq!(windows::GetLastError(), 0x2345);
        assert!(matches!(
            Sample::load("invalid\0path"),
            Err(Error::InvalidPath)
        ));
        let api = Sample::load(path).unwrap();
        assert_eq!(windows::GetLastError(), 0x2345);
        assert!(!module(path).is_null());
        assert!(api.has_scale_v1());
        assert!(!api.has_scale_v2());
        windows::SetLastError(0x3456);
        assert_eq!(windows::GetCurrentThreadId(), winelib::startup_thread_id());
        assert_eq!(windows::GetLastError(), 0x3456);
        assert_eq!(api.scale_v2(2, 3), None);
        assert_eq!(api.scale_v1(0, 3), Some(0));
        assert_eq!(windows::GetLastError(), 0x3456);
        assert_eq!(
            api.scale_v1(0x4000_0000_0000_0001, 3),
            Some(0xc000_0000_0000_0003u64 as i64)
        );
        #[allow(clippy::needless_update)]
        let row = Row {
            tag: 9,
            score: 1.5,
            name: Text {
                data: b"abc".as_ptr(),
                len: 3,
            },
            ..Row::default()
        };
        assert_eq!(api.visit_v1(&row, None, ptr::null_mut()), 17);
        assert_eq!(windows::GetLastError(), 0x3456);
        let mut calls = 0u32;
        assert_eq!(
            api.visit_v1(&row, Some(observe), (&raw mut calls).cast()),
            13
        );
        assert_eq!(calls, 1);
        assert_eq!(windows::GetLastError(), 0x1234_abcd);
        drop(api);
        assert!(module(path).is_null());
        let resident = Sample::load_resident(path).unwrap();
        assert_eq!(resident.scale_v1(14, 3), Some(42));
        drop(resident);
        assert!(!module(path).is_null());
        let other = r"Z:\app\sample_strict.dll";
        assert!(module(other).is_null());
        assert!(matches!(
            strict::Strict::load_resident(other),
            Err(Error::MissingExport {
                name: "scale_v2",
                code: Win32Error(127)
            })
        ));
        assert!(!module(other).is_null());
        creator_exit();
        late_tls_drop();
        unattached_drop();
        assert!(!module(TLS).is_null());
        println!(
            "dynamic DLL checks passed ({}-bit, {})",
            usize::BITS,
            winelib::WINELIB_MEMORY
        );
        0
    })
    .unwrap_or(1)
}
