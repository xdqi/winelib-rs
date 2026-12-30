//! Exercise the real allocation paths with a bounded Linux VM substitute.
//! Only the separate paired tests use Wine's view table and live TEBs.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

static MAPS: AtomicUsize = AtomicUsize::new(0);
static RELEASES: AtomicUsize = AtomicUsize::new(0);
static FAIL: AtomicBool = AtomicBool::new(false);
static FAIL_RELEASE: AtomicBool = AtomicBool::new(false);
static VIEWS: std::sync::Mutex<Vec<(usize, usize)>> = std::sync::Mutex::new(Vec::new());

unsafe extern "C" fn teb() -> *mut u8 {
    ptr::null_mut()
}

unsafe extern "C" fn reserve(
    process: isize,
    base: *mut *mut u8,
    mask: usize,
    bytes: *mut usize,
    flags: u32,
    protect: u32,
) -> i32 {
    assert_eq!(
        (process, mask, flags, protect),
        (-1, 0x7fff_ffff, 0x103000, 4)
    );
    assert!(unsafe { *base }.is_null());
    if FAIL.load(SeqCst) {
        return -1;
    }
    if let Some(vm) = VM.get() {
        // A nested refill must neither re-enter the VM nor deadlock.
        assert!(matches!(vm.map(4096), Err(Error::AllocationFailed)));
    }
    let size = unsafe { *bytes }.next_multiple_of(4096);
    let total = size + vm::GRANULARITY;
    let raw = unsafe {
        libc::mmap(
            ptr::null_mut(),
            total,
            3,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_32BIT,
            -1,
            0,
        )
    };
    if raw == libc::MAP_FAILED {
        return -1;
    }
    let offset = raw.align_offset(vm::GRANULARITY);
    let region = unsafe { raw.cast::<u8>().add(offset) };
    unsafe {
        if offset != 0 {
            libc::munmap(raw, offset);
        }
        libc::munmap(region.add(size).cast(), total - offset - size);
        *base = region;
        *bytes = size;
    }
    VIEWS.lock().unwrap().push((region.addr(), size));
    MAPS.fetch_add(1, SeqCst);
    0
}
unsafe extern "C" fn free(process: isize, base: *mut *mut u8, size: *mut usize, flags: u32) -> i32 {
    assert_eq!((process, unsafe { *size }, flags), (-1, 0, 0x8000));
    RELEASES.fetch_add(1, SeqCst);
    if FAIL_RELEASE.swap(false, SeqCst) {
        return -1;
    }
    let mut views = VIEWS.lock().unwrap();
    let region = unsafe { *base };
    let i = views.iter().position(|v| v.0 == region.addr()).unwrap();
    let (_, bytes) = views.swap_remove(i);
    unsafe { libc::munmap(region.cast(), bytes) }
}

#[test]
fn resident_heap_transfer_refill_growth_and_uncertain_release() {
    install(Vm {
        lowest: vm::GRANULARITY,
        limit: 0x7fff_ffff,
        alloc: reserve,
        free,
        teb,
    })
    .unwrap();
    assert_eq!(MAPS.load(SeqCst), 1);
    let small = Layout::from_size_align(64, 64).unwrap();
    let first = allocate(small, true);
    assert!(!first.is_null() && first.addr().is_multiple_of(64));
    unsafe {
        assert!(std::slice::from_raw_parts(first, 64)
            .iter()
            .all(|v| *v == 0));
        first.write_bytes(71, 64);
    }
    let addr = first.expose_provenance();
    let grown = std::thread::spawn(move || unsafe {
        let first = ptr::with_exposed_provenance_mut::<u8>(addr);
        FAIL.store(true, SeqCst);
        assert!(Global.realloc(first, small, DIRECT).is_null());
        FAIL.store(false, SeqCst);
        assert_eq!(*first.add(63), 71);
        let p = Global.realloc(first, small, DIRECT);
        assert!(!p.is_null() && p.addr() < 1 << 31);
        let mut blocks = Vec::new();
        let layout = Layout::from_size_align(DIRECT - 1, 16).unwrap();
        let before = MAPS.load(SeqCst);
        for _ in 0..36 {
            let block = allocate(layout, false);
            assert!(!block.is_null() && block.addr() < 1 << 31);
            blocks.push(block);
        }
        assert!(MAPS.load(SeqCst) > before);
        for block in blocks {
            deallocate(block, layout);
        }
        p.expose_provenance()
    })
    .join()
    .unwrap();
    unsafe {
        let large = Layout::from_size_align(DIRECT, 64).unwrap();
        let p = Global.realloc(ptr::with_exposed_provenance_mut(grown), large, 64);
        assert!(!p.is_null() && p.addr() < 1 << 31);
        assert_eq!(*p.add(63), 71);
        deallocate(p, small);
        let over = Layout::from_size_align(128, 1 << 18).unwrap();
        let p = allocate(over, true);
        assert!(!p.is_null() && p.addr().is_multiple_of(over.align()));
        assert_eq!(*p.add(127), 0);
        let releases = RELEASES.load(SeqCst);
        FAIL_RELEASE.store(true, SeqCst);
        deallocate(p, over);
        let next = allocate(over, false);
        assert!(!next.is_null() && next != p);
        deallocate(next, over);
        assert_eq!(RELEASES.load(SeqCst), releases + 2);
    }
    assert!(map(1usize << 32).is_err());
}
