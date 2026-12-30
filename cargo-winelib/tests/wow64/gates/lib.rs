//! Paired release controls. No borrowing or duplication of DLL ownership.
#[path = "../app.rs"]
mod app;
#[path = "../mixed/mod.rs"]
mod mixed;
mod transport;
use dll::Owner;
use std::{
    cell::{Cell, RefCell},
    ptr,
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Arc, Barrier, OnceLock,
    },
};
use transport::Fault;
use win::mem;
extern crate self as winelib;
pub use runtime::*;
use wow64::{Handle, Handle32};

// Intercept only this test executable's Unix callback slot. The original
// dispatcher still validates each packet and the PE stub handles its status.
pub mod wow64 {
    pub use runtime::wow64::*;
    use std::{cell::Cell, ffi::c_void};
    thread_local! {
        pub(super) static PACKET: Cell<*mut c_void> = const { Cell::new(std::ptr::null_mut()) };
        pub(super) static REJECTED: Cell<i32> = const { Cell::new(0) };
    }
    pub unsafe extern "C" fn callback(data: *mut c_void) -> i32 {
        let original = PACKET.replace(data);
        let status = unsafe { runtime::wow64::callback(data) };
        PACKET.set(original);
        let rejected = REJECTED.replace(0);
        if rejected != 0 {
            return rejected;
        }
        status
    }
}

#[winelib::callback]
fn panic_hook() {
    panic!("panic in void callback");
}

#[winelib::callback]
fn wrong_direction() {
    // A real, valid callback is suspended in the adapter. Attempt a second
    // delivery from the app stack instead of its suspended Wine stack.
    assert_eq!(ENTRIES.replace(1), 0, "invalid callback reentered");
    eprintln!("direction driver entered");
    let status = unsafe { runtime::wow64::callback(wow64::PACKET.get()) };
    assert_eq!(status as u32, 0xc0000001);
    wow64::REJECTED.set(status);
}

const PATH: &str = r"Z:\app\i386-windows\probe.dll";
fn load() -> Owner {
    unsafe { Owner::load(PATH).unwrap() }
}
fn loaded(name: &str) -> bool {
    let name = mem::wstr(name).unwrap();
    !unsafe { win::GetModuleHandleW(name.as_ptr()) }.is_null()
}

struct Late(Option<Owner>);
static LATE_DROPS: AtomicUsize = AtomicUsize::new(0);
impl Drop for Late {
    fn drop(&mut self) {
        assert!(!thread::active());
        drop(self.0.take());
        LATE_DROPS.fetch_add(1, SeqCst);
    }
}
thread_local! {
    static TLS: RefCell<Late> = const { RefCell::new(Late(None)) };
    static ENTRIES: Cell<usize> = const { Cell::new(0) };
    static SHARED: RefCell<Option<Arc<Owner>>> = const { RefCell::new(None) };
}
static GATE: OnceLock<Barrier> = OnceLock::new();

#[winelib::callback]
fn check_handle(token: Handle, data: *const u8) -> Handle {
    assert_eq!(token.0, u32::MAX as usize);
    assert!(ConstPtr32::<u8>::try_from_ptr(ptr::without_provenance(token.0)).is_err());
    assert_eq!(unsafe { *data }, 39);
    Handle(usize::MAX)
}

#[winelib::callback]
fn invalid_data() -> *const u8 {
    eprintln!("data body entered");
    ptr::without_provenance(u32::MAX as usize)
}

#[winelib::callback]
fn nested() {
    assert_eq!(unsafe { win::GetLastError() }, 0x6666);
    ENTRIES.set(ENTRIES.get() + 1);
    eprintln!("void body entered");
    if let Some(gate) = GATE.get() {
        gate.wait();
        gate.wait();
        SHARED.with_borrow(|slot| unsafe { assert_eq!(slot.as_ref().unwrap().zero(), Some(0)) });
    }
    unsafe { win::SetLastError(0x7777) };
    // Simultaneously live allocations exceed the initial segment, not just
    // total bytes allocated over time. The DLL reads the real result on return.
    let blocks: Vec<_> = (0..72)
        .map(|i| mem::vec![i as u8; 512 << 10].unwrap())
        .collect();
    assert_eq!(blocks[71][0], 71);
    drop(blocks);
    drop(mem::vec![0u8; 1 << 20].unwrap());
    assert!(mem::vec![0u8; 1usize << 32].is_err());
}

fn overlap() {
    fn traits<T: Send + Sync + 'static>() {}
    traits::<Owner>();
    let retired = load();
    retired.close().unwrap();
    let (_, close, old) = transport::last();
    assert!(!loaded("probe.dll"));
    let owner = Arc::new(thread::spawn(load).join().unwrap());
    assert!(loaded("probe.dll"));
    unsafe { win::SetLastError(0xabc) };
    let start = transport::last().0;
    assert_eq!(unsafe { owner.missing() }, None);
    assert_eq!(transport::last().0, start);
    assert_eq!(unsafe { owner.zero() }, Some(0));
    let (count, zero, id) = transport::last();
    assert_eq!(count, start + 1);
    assert_ne!(id, old);
    assert_eq!(unsafe { win::GetLastError() }, 0xabc);
    transport::reject(zero, old, false);
    transport::reject(close, id, true);
    let gate = GATE.get_or_init(|| Barrier::new(2));
    let other = owner.clone();
    let pid = unsafe { win::GetCurrentProcessId() };
    let marker = 1u8;
    let other_stack = ptr::addr_of!(marker).addr();
    let job = thread::spawn(move || unsafe {
        let local = 2u8;
        assert_ne!(ptr::addr_of!(local).addr(), other_stack);
        assert_eq!(win::GetCurrentProcessId(), pid);
        assert_ne!(win::GetCurrentThreadId(), winelib::startup_thread_id());
        SHARED.replace(Some(other.clone()));
        win::SetLastError(0x5555);
        other.run_hook(nested);
        assert_eq!(win::GetLastError(), 0x8888);
        assert_eq!(ENTRIES.get(), 1);
        SHARED.replace(None);
    });
    // The worker has entered the DLL and is blocked in its callback. A real
    // close packet must be rejected here, not wait on the suspended worker.
    gate.wait();
    transport::reject(close, id, false);
    assert_eq!(unsafe { owner.zero() }, Some(0));
    assert_eq!(ENTRIES.get(), 0);
    gate.wait();
    job.join().unwrap();
    std::hint::black_box(&marker);
    pointers(&owner);
    app::run(&owner);
    if std::path::Path::new("/app/i386-windows/onlyk.dll").exists() {
        mixed::check(&owner);
    }
    Arc::into_inner(owner).unwrap().close().unwrap();
    assert!(!loaded("probe.dll"));
    transport::reject(close, id, false);
}

fn pointers(owner: &Owner) {
    let a = mem::new(17u8).unwrap();
    let b = mem::new(39u8).unwrap();
    let mut pair = mem::new(abi!(dll::Pair {
        token: Handle(usize::MAX),
        bytes: [ptr::from_ref(&*a), ptr::from_ref(&*b)],
        hooks: [Some(check_handle), None],
    }))
    .unwrap();
    let saved = pair.hooks[0].addr();
    assert_ne!(saved, 0);
    assert_eq!(pair.token, Handle32(u32::MAX));
    pair.token = abi(Handle(u32::MAX as usize));
    assert_eq!(pair.token, Handle32(u32::MAX));
    let mut out = mem::new(ConstPtr32::null()).unwrap();
    assert_eq!(unsafe { owner.check_pair(&mut *pair, &mut *out) }, 42);
    assert_eq!(out.as_ptr(), ptr::from_ref(&*b));
    assert_eq!(unsafe { out.try_with_ref(|x| *x).unwrap() }, 39);
    assert!(pair.hooks[0].is_null());
    assert_eq!(pair.hooks[1].addr(), saved);
    // Find the actual inclusive emulation ceiling numerically. Never read
    // from a synthetic address, including when the validation under test fails.
    let check = |p| ConstPtr32::<u8>::try_from_ptr(ptr::without_provenance(p));
    let mut top = 0x10000usize;
    for bit in (0..32).rev() {
        let next = top + (1usize << bit);
        if check(next).is_ok() {
            top = next;
        }
    }
    let last = check(top).unwrap();
    assert!(check(top + 1).is_err());
    assert!(ConstPtr32::<[u8; 2]>::try_from_ptr(ptr::without_provenance(top)).is_err());
    assert!(unsafe { last.try_with_slice::<()>(2, |_| panic!("crossing read")) }.is_err());
    assert!(
        unsafe { ConstPtr32::<u8>::null().try_with_ref::<()>(|_| panic!("null read")) }.is_err()
    );
    if std::path::Path::new("/app/laa").exists() {
        assert!(top > i32::MAX as usize);
        assert!(b.as_ref() == &39 && out.addr() > i32::MAX as u32);
    } else {
        assert!(top <= i32::MAX as usize && check(0xb1000000).is_err());
    }
    println!("last guest byte {top:#x}");
}

fn ownership() {
    assert!(matches!(
        unsafe { Owner::load("Z:\\app\\absent.dll") },
        Err(Error::Module(Win32Error(126)))
    ));
    assert!(matches!(
        unsafe { Owner::load("kernel32.dll") },
        Err(Error::MissingExport {
            code: Win32Error(127),
            ..
        })
    ));
    let x = load();
    std::thread::spawn(move || drop(x)).join().unwrap();
    assert!(loaded("probe.dll"));
    thread::spawn(|| {
        let x = unsafe { Owner::load(r"Z:\app\i386-windows\late.dll").unwrap() };
        TLS.with_borrow_mut(|v| v.0 = Some(x));
    })
    .join()
    .unwrap();
    assert_eq!(LATE_DROPS.load(SeqCst), 1);
    assert!(loaded("late.dll"));
    let x = unsafe { Owner::load_resident(r"Z:\app\i386-windows\resident.dll").unwrap() };
    x.close().unwrap();
    assert!(loaded("resident.dll"));
}

#[winelib::main]
fn main() {
    if let Ok(case) = std::fs::read_to_string("/app/negative") {
        let owner = load();
        match case.as_str() {
            "linux" => std::thread::spawn(move || unsafe { owner.zero() })
                .join()
                .unwrap()
                .unwrap(),
            "bad-stack" | "panic" => unsafe {
                win::SetLastError(0x5555);
                owner.run_hook(if case == "bad-stack" {
                    wrong_direction
                } else {
                    panic_hook
                });
                0
            },
            "bad-data" => unsafe {
                owner.return_data(invalid_data);
                0
            },
            "single" => {
                let _: ConstPtr32<u8> = abi(ptr::without_provenance::<u8>(u32::MAX as usize));
                0
            }
            "record" => {
                let _ = abi!(dll::Pair {
                    token: Handle(usize::MAX),
                    bytes: [ptr::without_provenance(u32::MAX as usize), ptr::null()],
                    hooks: [None; 2]
                });
                0
            }
            "lost" | "malformed" => unsafe {
                win::SetLastError(0x5555);
                transport::arm(if case == "lost" {
                    Fault::Lost
                } else {
                    Fault::Malformed
                });
                owner.run_hook(nested);
                0
            },
            _ => unreachable!(),
        };
        panic!("invalid call continued");
    }
    overlap();
    ownership();
    println!("owner lifecycle and PE32 writes passed");
}
