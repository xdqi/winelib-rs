//! Exercise the real allocation paths with a bounded Linux VM substitute.
//! Only the separate paired tests use Wine's view table and live TEBs.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

#[cfg(any(target_os = "macos", target_arch = "aarch64"))]
const TEST_LIMIT: usize = (1usize << 47) - 1;
#[cfg(not(any(target_os = "macos", target_arch = "aarch64")))]
const TEST_LIMIT: usize = 0x7fff_ffff;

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
    bytes: *mut usize,
    flags: u32,
    protect: u32,
    params: *mut vm::MemExtendedParameter,
    count: u32,
) -> i32 {
    assert_eq!((process, flags, protect, count), (-1, 0x103000, 4, 1));
    assert!(!params.is_null());
    let param = unsafe { &*params };
    assert_eq!(param.kind, 1);
    assert!(!param.pointer.is_null());
    let req = unsafe { &*param.pointer.cast::<vm::MemAddressRequirements>() };
    assert_eq!(
        (req.lowest.addr(), req.highest.addr(), req.alignment),
        (vm::GRANULARITY, TEST_LIMIT, vm::GRANULARITY)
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
    #[cfg(target_os = "macos")]
    let raw = unsafe {
        libc::mmap(
            ptr::null_mut(),
            total,
            3,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    #[cfg(all(not(target_os = "macos"), target_arch = "aarch64"))]
    let raw = {
        let mut chosen = libc::MAP_FAILED;
        let mut probe = 0x1000_0000usize;
        while probe + total <= TEST_LIMIT {
            let p = unsafe {
                libc::mmap(
                    ptr::without_provenance_mut(probe),
                    total,
                    3,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            if p != libc::MAP_FAILED {
                chosen = p;
                break;
            }
            probe = probe.saturating_add(total.next_multiple_of(vm::GRANULARITY));
        }
        chosen
    };
    #[cfg(all(not(target_os = "macos"), not(target_arch = "aarch64")))]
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
        limit: TEST_LIMIT,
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
        assert!(!p.is_null() && p.addr() <= TEST_LIMIT);
        let mut blocks = Vec::new();
        let layout = Layout::from_size_align(DIRECT - 1, 16).unwrap();
        let before = MAPS.load(SeqCst);
        for _ in 0..36 {
            let block = allocate(layout, false);
            assert!(!block.is_null() && block.addr() <= TEST_LIMIT);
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
        assert!(!p.is_null() && p.addr() <= TEST_LIMIT);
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
    #[cfg(any(target_os = "macos", target_arch = "aarch64"))]
    assert!(map(TEST_LIMIT + 1).is_err());
    #[cfg(not(any(target_os = "macos", target_arch = "aarch64")))]
    assert!(map(1usize << 32).is_err());
}

#[test]
fn address_requirements_preserve_exact_ceiling_and_reject_oob() {
    use std::sync::Mutex;

    assert!(vm::checked_limit(0).is_err());
    assert!(vm::checked_limit(vm::GRANULARITY).is_err());
    assert!(vm::checked_limit(0x7ffe_1234).is_err());
    assert!(vm::checked_limit(1usize << 32).is_err());
    assert_eq!(vm::checked_limit(0x7ffe_ffff).unwrap(), 0x7ffe_ffff);
    assert_eq!(vm::checked_limit(0x7fff_ffff).unwrap(), 0x7fff_ffff);
    if cfg!(winelib_memory = "low31") {
        assert_eq!(vm::checked_limit(0xfffe_ffff).unwrap(), 0x7fff_ffff);
        assert_eq!(vm::checked_limit(0xffff_ffff).unwrap(), 0x7fff_ffff);
    } else {
        assert_eq!(vm::checked_limit(0xfffe_ffff).unwrap(), 0xfffe_ffff);
        assert_eq!(vm::checked_limit(0xffff_ffff).unwrap(), 0xffff_ffff);
    }

    static SEEN: Mutex<Option<(usize, usize, usize)>> = Mutex::new(None);
    static FREED: Mutex<Option<usize>> = Mutex::new(None);
    static REPLY: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn stub_alloc(
        process: isize,
        base: *mut *mut u8,
        bytes: *mut usize,
        flags: u32,
        protect: u32,
        params: *mut vm::MemExtendedParameter,
        count: u32,
    ) -> i32 {
        assert_eq!((process, flags, protect, count), (-1, 0x103000, 4, 1));
        let param = unsafe { &*params };
        assert_eq!(param.kind, 1);
        let req = unsafe { &*param.pointer.cast::<vm::MemAddressRequirements>() };
        *SEEN.lock().unwrap() = Some((req.lowest.addr(), req.highest.addr(), req.alignment));
        unsafe {
            *base = ptr::without_provenance_mut(REPLY.load(SeqCst));
            *bytes = (*bytes).next_multiple_of(4096);
        }
        0
    }
    unsafe extern "C" fn stub_free(
        _process: isize,
        base: *mut *mut u8,
        _size: *mut usize,
        _flags: u32,
    ) -> i32 {
        *FREED.lock().unwrap() = Some(unsafe { *base }.addr());
        0
    }

    let non_laa = Vm {
        lowest: vm::GRANULARITY,
        limit: 0x7ffe_ffff,
        alloc: stub_alloc,
        free: stub_free,
        teb,
    };
    // Simulate the macOS/Wine-11 OOB address 0x7fff0000: must be released and rejected.
    REPLY.store(0x7fff_0000, SeqCst);
    *FREED.lock().unwrap() = None;
    assert!(matches!(non_laa.map(0x10000), Err(Error::InvalidPointer)));
    assert_eq!(
        *SEEN.lock().unwrap(),
        Some((vm::GRANULARITY, 0x7ffe_ffff, vm::GRANULARITY))
    );
    assert_eq!(*FREED.lock().unwrap(), Some(0x7fff_0000));

    // A region ending at 0x7ffe_ffff is accepted without release.
    REPLY.store(0x7ffe_0000, SeqCst);
    *FREED.lock().unwrap() = None;
    assert_eq!(non_laa.map(0x10000).unwrap().addr(), 0x7ffe_0000);
    assert_eq!(*FREED.lock().unwrap(), None);

    // LAA passes exact 0xfffe_ffff rather than 0xffff_ffff.
    let laa = Vm {
        lowest: vm::GRANULARITY,
        limit: 0xfffe_ffff,
        alloc: stub_alloc,
        free: stub_free,
        teb,
    };
    REPLY.store(0xfffe_0000, SeqCst);
    assert_eq!(laa.map(0x10000).unwrap().addr(), 0xfffe_0000);
    assert_eq!(
        *SEEN.lock().unwrap(),
        Some((vm::GRANULARITY, 0xfffe_ffff, vm::GRANULARITY))
    );
}
