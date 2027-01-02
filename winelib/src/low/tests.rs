//! Exercise the real allocation paths with a bounded Linux VM substitute.
//! Only the separate paired tests use Wine's view table and live TEBs.
use super::*;
use stats::{memory_stats_enabled, report_memory_stats_if_enabled, MemoryScope, MemoryStats};
use std::sync::{
    atomic::{AtomicUsize, Ordering::SeqCst},
    Once,
};

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
        assert!(matches!(vm.map_ex(4096), Err(Error::AllocationFailed)));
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

fn ensure_installed() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        install(Vm {
            lowest: vm::GRANULARITY,
            limit: TEST_LIMIT,
            alloc: reserve,
            free,
            teb,
        })
        .unwrap();
        assert_eq!(MAPS.load(SeqCst), 1);
    });
}

#[test]
fn resident_heap_transfer_refill_growth_and_uncertain_release() {
    let _guard = TEST_LOCK.lock().unwrap();
    ensure_installed();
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
        // Another test may have warmed the shared pool; keep allocating
        // until a refill is observed.
        for _ in 0..128 {
            let block = allocate(layout, false);
            assert!(!block.is_null() && block.addr() <= TEST_LIMIT);
            blocks.push(block);
            if MAPS.load(SeqCst) > before {
                break;
            }
        }
        assert!(MAPS.load(SeqCst) > before, "pool did not refill");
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
    if crate::memory::policy() == Some("low31") {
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
    assert!(matches!(
        non_laa.map_ex(0x10000).map(|(base, _)| base),
        Err(Error::InvalidPointer)
    ));
    assert_eq!(
        *SEEN.lock().unwrap(),
        Some((vm::GRANULARITY, 0x7ffe_ffff, vm::GRANULARITY))
    );
    assert_eq!(*FREED.lock().unwrap(), Some(0x7fff_0000));

    // A region ending at 0x7ffe_ffff is accepted without release.
    REPLY.store(0x7ffe_0000, SeqCst);
    *FREED.lock().unwrap() = None;
    assert_eq!(non_laa.map_ex(0x10000).unwrap().0.addr(), 0x7ffe_0000);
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
    assert_eq!(laa.map_ex(0x10000).unwrap().0.addr(), 0xfffe_0000);
    assert_eq!(
        *SEEN.lock().unwrap(),
        Some((vm::GRANULARITY, 0xfffe_ffff, vm::GRANULARITY))
    );
}

#[test]
fn diagnostics_disabled_and_scoped_stats() {
    let _guard = TEST_LOCK.lock().unwrap();
    ensure_installed();
    stats::reset_for_test();
    let small = Layout::from_size_align(64, 16).unwrap();

    // The default path records nothing; snapshot activates collection.
    let idle = allocate(small, false);
    assert!(!idle.is_null());
    assert!(!memory_stats_enabled());
    let idle_snapshot = MemoryStats::snapshot();
    assert_eq!(idle_snapshot, MemoryStats::default());
    assert!(memory_stats_enabled());

    // Freeing an untracked block after a reset still records nothing.
    stats::reset_for_test();
    unsafe { deallocate(idle, small) };
    assert!(!memory_stats_enabled());

    // A scope enables collection and yields exact counter and live deltas.
    stats::reset_for_test();
    let scope = MemoryScope::start();
    assert!(memory_stats_enabled());
    let p = allocate(small, false);
    let q = allocate(small, false);
    assert!(!p.is_null() && !q.is_null());
    let inner = MemoryScope::start();
    unsafe { deallocate(p, small) };
    let inner = inner.finish();
    assert_eq!(inner.allocations, 0);
    assert_eq!(inner.deallocations, 1);
    assert_eq!(inner.freed_bytes, 64);
    assert_eq!(inner.live_blocks, -1);
    assert_eq!(inner.live_bytes, -64);
    assert_eq!(inner.heap_blocks, -1);
    assert_eq!(inner.heap_bytes, -64);

    let outer = scope.finish();
    assert_eq!(outer.allocations, 2);
    assert_eq!(outer.reallocations, 0);
    assert_eq!(outer.deallocations, 1);
    assert_eq!(outer.allocation_failures, 0);
    assert_eq!(outer.reallocation_failures, 0);
    assert_eq!(outer.allocated_bytes, 128);
    assert_eq!(outer.freed_bytes, 64);
    assert_eq!(outer.live_blocks, 1);
    assert_eq!(outer.live_bytes, 64);
    assert_eq!(outer.heap_blocks, 1);
    assert_eq!(outer.heap_bytes, 64);
    assert_eq!(outer.direct_blocks, 0);
    assert_eq!(outer.direct_bytes, 0);
    assert_eq!(outer.direct_mapped_bytes, 0);
    assert_eq!(outer.heap_segments, 0);
    assert_eq!(outer.heap_segment_bytes, 0);
    assert_eq!(outer.release_failures, 0);

    let before = MemoryStats::snapshot();
    unsafe { deallocate(q, small) };
    let delta = MemoryStats::snapshot().since(before);
    assert_eq!(delta.deallocations, 1);
    assert_eq!(delta.freed_bytes, 64);
    assert_eq!(delta.live_blocks, -1);
    assert_eq!(delta.live_bytes, -64);
    assert_eq!(delta.heap_blocks, -1);
    assert_eq!(delta.heap_bytes, -64);
    stats::reset_for_test();
}

#[test]
fn diagnostics_realloc_routes_failures_and_quarantine() {
    let _guard = TEST_LOCK.lock().unwrap();
    ensure_installed();
    stats::reset_for_test();
    stats::configure_value(b"trace", false);
    let small = Layout::from_size_align(64, 16).unwrap();
    let direct = Layout::from_size_align(DIRECT, 16).unwrap();

    let p = allocate(small, false);
    assert!(!p.is_null());
    unsafe { p.write_bytes(0x5a, 64) };
    let s = MemoryStats::snapshot();
    assert_eq!(
        (
            s.allocations,
            s.allocated_bytes,
            s.live_blocks,
            s.live_bytes,
            s.heap_blocks,
            s.heap_bytes
        ),
        (1, 64, 1, 64, 1, 64)
    );

    // Growing across the cutoff moves heap -> direct as one reallocation.
    let p = unsafe { Global.realloc(p, small, DIRECT) };
    assert!(!p.is_null());
    unsafe { assert_eq!(*p.add(63), 0x5a) };
    let (storage, _) = prefixed_mapping(direct).unwrap();
    let extra = storage.align().saturating_sub(vm::GRANULARITY);
    let expected_mapped = (storage.size() + extra).next_multiple_of(4096);
    let s = MemoryStats::snapshot();
    assert_eq!(s.allocations, 1);
    assert_eq!(s.reallocations, 1);
    assert_eq!(s.deallocations, 0);
    assert_eq!(s.allocated_bytes, 64);
    assert_eq!(s.freed_bytes, 0);
    assert_eq!((s.live_blocks, s.live_bytes), (1, DIRECT as i64));
    assert_eq!((s.heap_blocks, s.heap_bytes), (0, 0));
    assert_eq!((s.direct_blocks, s.direct_bytes), (1, DIRECT as i64));
    assert_eq!(s.direct_mapped_bytes, expected_mapped as i64);
    assert_eq!(s.peak_live_bytes, DIRECT as i64);
    let mut text = String::new();
    trace::report(&mut text).unwrap();
    assert!(text.contains(&format!(
        "live direct address={:#x} bytes={DIRECT}",
        p.addr()
    )));
    assert!(text.contains("recorded=1 dropped=0"));

    // Shrinking back moves direct -> heap and releases the old mapping.
    let p = unsafe { Global.realloc(p, direct, small.size()) };
    assert!(!p.is_null());
    unsafe { assert_eq!(*p.add(63), 0x5a) };
    let s = MemoryStats::snapshot();
    assert_eq!(s.allocations, 1);
    assert_eq!(s.reallocations, 2);
    assert_eq!(s.deallocations, 0);
    assert_eq!((s.live_blocks, s.live_bytes), (1, 64));
    assert_eq!((s.heap_blocks, s.heap_bytes), (1, 64));
    assert_eq!((s.direct_blocks, s.direct_bytes), (0, 0));
    assert_eq!(s.direct_mapped_bytes, 0);

    // A failed reallocation keeps the original live and unchanged.
    FAIL.store(true, SeqCst);
    let failed = unsafe { Global.realloc(p, small, DIRECT) };
    FAIL.store(false, SeqCst);
    assert!(failed.is_null());
    unsafe { assert_eq!(*p.add(63), 0x5a) };
    let s = MemoryStats::snapshot();
    assert_eq!(s.reallocations, 2);
    assert_eq!(s.reallocation_failures, 1);
    assert_eq!(s.allocation_failures, 0);
    assert_eq!((s.live_blocks, s.live_bytes), (1, 64));
    assert_eq!((s.heap_blocks, s.heap_bytes), (1, 64));
    assert_eq!((s.direct_blocks, s.direct_bytes), (0, 0));

    // An overflowing new layout is a reallocation failure, not a free.
    let invalid = unsafe { Global.realloc(p, small, usize::MAX) };
    assert!(invalid.is_null());
    let s = MemoryStats::snapshot();
    assert_eq!(s.reallocation_failures, 2);
    assert_eq!((s.live_blocks, s.live_bytes), (1, 64));
    unsafe { assert_eq!(*p.add(63), 0x5a) };

    unsafe { deallocate(p, small) };
    let s = MemoryStats::snapshot();
    assert_eq!(s.allocations, 1);
    assert_eq!(s.reallocations, 2);
    assert_eq!(s.deallocations, 1);
    assert_eq!(s.freed_bytes, 64);
    assert_eq!((s.live_blocks, s.live_bytes), (0, 0));
    assert_eq!((s.heap_blocks, s.heap_bytes), (0, 0));
    assert_eq!((s.direct_blocks, s.direct_bytes), (0, 0));
    assert_eq!(s.direct_mapped_bytes, 0);
    assert_eq!(s.allocation_failures, 0);
    assert_eq!(s.reallocation_failures, 2);

    // A failed fresh direct allocation is counted separately from realloc.
    FAIL.store(true, SeqCst);
    let refused = allocate(direct, false);
    FAIL.store(false, SeqCst);
    assert!(refused.is_null());
    let s = MemoryStats::snapshot();
    assert_eq!(s.allocations, 1);
    assert_eq!(s.allocation_failures, 1);
    assert_eq!(s.reallocation_failures, 2);
    assert_eq!((s.live_blocks, s.live_bytes), (0, 0));
    assert_eq!((s.direct_blocks, s.direct_bytes), (0, 0));
    assert_eq!(s.direct_mapped_bytes, 0);

    text.clear();
    trace::report(&mut text).unwrap();
    assert!(text.contains("recorded=0 dropped=0"));

    // A failed mapping release is quarantined and stays counted as mapped.
    stats::reset_for_test();
    stats::configure_value(b"1", false);
    let over = Layout::from_size_align(128, 1 << 18).unwrap();
    let a = allocate(over, true);
    assert!(!a.is_null());
    let s = MemoryStats::snapshot();
    let mapped = s.direct_mapped_bytes;
    assert!(mapped > 128 && mapped % 4096 == 0);
    assert_eq!(
        (s.direct_blocks, s.direct_bytes, s.live_blocks, s.live_bytes),
        (1, 128, 1, 128)
    );
    FAIL_RELEASE.store(true, SeqCst);
    unsafe { deallocate(a, over) };
    let s = MemoryStats::snapshot();
    assert_eq!(s.release_failures, 1);
    assert_eq!(s.deallocations, 1);
    assert_eq!(s.freed_bytes, 128);
    assert_eq!((s.direct_blocks, s.direct_bytes), (0, 0));
    assert_eq!((s.live_blocks, s.live_bytes), (0, 0));
    assert_eq!(s.direct_mapped_bytes, mapped);

    let b = allocate(over, false);
    assert!(!b.is_null());
    let s = MemoryStats::snapshot();
    let mapped_b = s.direct_mapped_bytes - mapped;
    assert!(mapped_b > 128 && mapped_b % 4096 == 0);
    assert_eq!(s.direct_blocks, 1);
    unsafe { deallocate(b, over) };
    let s = MemoryStats::snapshot();
    assert_eq!(s.direct_mapped_bytes, mapped);
    assert_eq!(s.direct_blocks, 0);
    assert_eq!(s.release_failures, 1);
    assert_eq!(s.discarded_mapping_bytes, 0);

    let vm = VM.get().unwrap();
    let (view, bytes) = vm.map_ex(4096).unwrap();
    FAIL_RELEASE.store(true, SeqCst);
    unsafe { vm.discard(view, bytes) };
    let s = MemoryStats::snapshot();
    assert_eq!(s.release_failures, 2);
    assert_eq!(s.direct_mapped_bytes, mapped);
    assert_eq!(s.discarded_mapping_bytes, bytes as u64);
    stats::reset_for_test();
}

#[test]
fn diagnostics_heap_segments_and_report_format() {
    let _guard = TEST_LOCK.lock().unwrap();
    ensure_installed();
    stats::reset_for_test();
    stats::configure_value(b"1", false);
    let start = MemoryStats::snapshot();
    let big = Layout::from_size_align(DIRECT - 1, 16).unwrap();
    let mut blocks = Vec::with_capacity(128);
    for _ in 0..128 {
        let block = allocate(big, false);
        assert!(!block.is_null());
        blocks.push(block);
        if MemoryStats::snapshot().heap_segments > start.heap_segments {
            break;
        }
    }
    let count = blocks.len();
    let s = MemoryStats::snapshot();
    assert!(s.heap_segments > start.heap_segments);
    assert_eq!(
        s.heap_segment_bytes - start.heap_segment_bytes,
        (s.heap_segments - start.heap_segments) * pool::SEGMENT as u64
    );
    assert_eq!(s.heap_blocks, count as i64);
    assert_eq!(s.heap_bytes, count as i64 * (DIRECT - 1) as i64);
    assert_eq!(s.live_blocks, count as i64);
    assert_eq!(s.live_bytes, count as i64 * (DIRECT - 1) as i64);
    assert_eq!(s.allocations, count as u64);
    assert_eq!(s.allocated_bytes, count as u64 * (DIRECT - 1) as u64);
    assert_eq!(s.direct_blocks, 0);
    assert_eq!(s.direct_mapped_bytes, 0);
    for block in blocks {
        unsafe { deallocate(block, big) };
    }
    let end = MemoryStats::snapshot();
    assert_eq!(end.deallocations, count as u64);
    assert_eq!(end.freed_bytes, end.allocated_bytes);
    assert_eq!((end.live_blocks, end.live_bytes), (0, 0));
    assert_eq!(end.peak_live_bytes, count as i64 * (DIRECT - 1) as i64);
    assert_eq!((end.heap_blocks, end.heap_bytes), (0, 0));

    // Report formatting covers every counter without touching allocator state.
    let mut text = String::new();
    stats::write_report(&end, &mut text).unwrap();
    assert!(text.starts_with("winelib: low memory stats: "));
    assert!(text.ends_with('\n'));
    for field in [
        format!("allocations={}", end.allocations),
        format!("deallocations={}", end.deallocations),
        format!("live_blocks={}", end.live_blocks),
        format!("heap_segment_bytes={}", end.heap_segment_bytes),
        format!("direct_mapped_bytes={}", end.direct_mapped_bytes),
        format!("release_failures={}", end.release_failures),
    ] {
        assert!(text.contains(&field), "missing {field} in {text}");
    }
    let before = MemoryStats::snapshot();
    let mut second = String::new();
    stats::write_report(&before, &mut second).unwrap();
    assert_eq!(MemoryStats::snapshot(), before);
    stats::reset_for_test();
}

#[test]
fn trace_reports_capacity_loss_and_reuses_retired_addresses() {
    let _guard = TEST_LOCK.lock().unwrap();
    stats::reset_for_test();
    stats::configure_value(b"trace", false);
    for index in 0..4096 {
        trace::publish(0x10000 + index * 16, 4, stats::Kind::Heap);
    }
    let mut report = String::new();
    trace::report(&mut report).unwrap();
    assert!(!report.contains("dropped=0\n"));
    let count = report
        .lines()
        .filter(|line| line.contains("live heap"))
        .count();
    assert!((1..=2048).contains(&count));
    for index in 0..4096 {
        trace::retire(0x10000 + index * 16);
    }
    trace::publish(0x10000, 8192, stats::Kind::Direct);
    report.clear();
    trace::report(&mut report).unwrap();
    assert!(report.contains("live direct address=0x10000 bytes=8192"));
    assert!(report.contains("recorded=1 "));
    stats::reset_for_test();
}

#[test]
fn diagnostics_env_opt_in_and_report_gate() {
    let _guard = TEST_LOCK.lock().unwrap();
    stats::reset_for_test();
    assert!(!memory_stats_enabled());
    for value in [b"0".as_slice(), b"1 ", b"true", b"", b"01"] {
        stats::configure_value(value, true);
        assert!(!memory_stats_enabled());
        assert_eq!(stats::take_report(), None);
    }
    stats::configure_value(b"1", false);
    assert!(memory_stats_enabled());
    assert_eq!(stats::take_report(), None);
    stats::reset_for_test();
    stats::configure_value(b"1", true);
    assert_eq!(stats::take_report(), Some(MemoryStats::default()));
    assert_eq!(stats::take_report(), None);
    stats::reset_for_test();

    let key = c"WINELIB_MEMORY_STATS";
    let previous = unsafe { libc::getenv(key.as_ptr()) };
    let saved = if previous.is_null() {
        None
    } else {
        Some(
            std::ffi::CString::new(unsafe { std::ffi::CStr::from_ptr(previous) }.to_bytes())
                .unwrap(),
        )
    };
    unsafe { libc::setenv(key.as_ptr(), c"0".as_ptr(), 1) };
    stats::configure_from_env();
    assert!(!memory_stats_enabled());
    unsafe { libc::setenv(key.as_ptr(), c"1".as_ptr(), 1) };
    stats::configure_from_env();
    assert!(memory_stats_enabled());
    assert_eq!(stats::take_report(), Some(MemoryStats::default()));
    assert_eq!(stats::take_report(), None);
    stats::reset_for_test();
    unsafe { libc::setenv(key.as_ptr(), c"01".as_ptr(), 1) };
    stats::configure_from_env();
    assert!(!memory_stats_enabled());
    unsafe {
        match saved {
            Some(value) => {
                libc::setenv(key.as_ptr(), value.as_ptr(), 1);
            }
            None => {
                libc::unsetenv(key.as_ptr());
            }
        }
    }
    stats::reset_for_test();
    assert!(!report_memory_stats_if_enabled());
}
