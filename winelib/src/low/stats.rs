//! Low-address allocator diagnostics.
//!
//! Collection is off by default: every record function checks one relaxed
//! atomic flag first. It is enabled at allocator initialization when
//! `WINELIB_MEMORY_STATS=1` or `trace` is present, or on first use of a snapshot/scope.
//! Recording and reporting use only atomics and stack formatting so they can
//! never recurse into the allocator.

use std::{
    ffi::CStr,
    fmt::{self, Write},
    sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::Relaxed},
};

#[derive(Clone, Copy, Debug)]
pub(crate) enum Kind {
    Heap,
    Direct,
}

/// Snapshot of low-address allocator counters.
///
/// Counters and live gauges cover allocations made through Winelib's low
/// allocator: explicit WoW64 owners in every policy and ordinary Rust global
/// allocations routed low by `low31`/`low32`. Host `System` allocations and
/// guarded application stack mappings are not included. Successful
/// `GlobalAlloc::realloc` moves are counted in [`Self::reallocations`] rather
/// than as a fresh allocation plus deallocation; allocator-api2's default
/// `grow`/`shrink` calls this allocator's `allocate` and `deallocate`, so they
/// appear as separate operations.
///
/// Tracking that starts after allocator use cannot see earlier blocks. Their
/// later frees appear as negative live values; enable
/// `WINELIB_MEMORY_STATS=1` at initialization for complete process gauges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryStats {
    /// Successful fresh allocation requests, excluding reallocation.
    pub allocations: u64,
    /// Successful reallocation requests; the live block count is unchanged.
    pub reallocations: u64,
    /// Successful explicit deallocations, excluding the old block of a
    /// reallocation.
    pub deallocations: u64,
    /// Failed fresh allocation requests.
    pub allocation_failures: u64,
    /// Failed reallocation requests, including invalid layouts. The original
    /// block remains live and unchanged.
    pub reallocation_failures: u64,
    /// Sum of payload bytes in successful fresh allocations.
    pub allocated_bytes: u64,
    /// Sum of payload bytes in successful explicit deallocations.
    pub freed_bytes: u64,
    /// Live blocks. Negative only if tracking began after earlier allocations
    /// and those untracked blocks are later freed.
    pub live_blocks: i64,
    /// Live payload bytes (excluding allocator prefixes and alignment slack).
    pub live_bytes: i64,
    /// High-water mark of tracked live payload bytes. Interval snapshots
    /// report the increase in the process high-water mark, not a local peak.
    pub peak_live_bytes: i64,
    /// Live blocks served from Wine-backed mimalloc segments.
    pub heap_blocks: i64,
    /// Live payload bytes served from Wine-backed mimalloc segments.
    pub heap_bytes: i64,
    /// Live blocks backed by dedicated `NtAllocateVirtualMemory` mappings.
    pub direct_blocks: i64,
    /// Live payload bytes backed by dedicated mappings.
    pub direct_bytes: i64,
    /// Actual bytes in live dedicated mappings. Includes alignment slack and
    /// mappings whose release failed and remain quarantined.
    pub direct_mapped_bytes: i64,
    /// Wine-backed mimalloc segments mapped since tracking began.
    pub heap_segments: u64,
    /// Actual bytes in those segments. Segments remain owned for process life.
    pub heap_segment_bytes: u64,
    /// Bytes reported by the VM for rejected or redundant mappings whose
    /// release failed before they could become a segment or live allocation.
    pub discarded_mapping_bytes: u64,
    /// All failed low VM releases, including guarded stacks and pool cleanup.
    /// Previously published direct views remain in `direct_mapped_bytes`.
    pub release_failures: u64,
}

impl MemoryStats {
    /// Enable collection if necessary and return the current counters.
    ///
    /// The snapshot reads counters independently; it is exact when allocator
    /// activity is quiescent and may mix states under concurrent mutation.
    pub fn snapshot() -> Self {
        activate();
        snapshot_internal()
    }

    /// Difference from an earlier snapshot. Signed live fields yield the exact
    /// net change during the interval even if tracking began late; unsigned
    /// counters use wrapping subtraction.
    #[must_use]
    pub fn since(self, earlier: Self) -> Self {
        Self {
            allocations: self.allocations.wrapping_sub(earlier.allocations),
            reallocations: self.reallocations.wrapping_sub(earlier.reallocations),
            deallocations: self.deallocations.wrapping_sub(earlier.deallocations),
            allocation_failures: self
                .allocation_failures
                .wrapping_sub(earlier.allocation_failures),
            reallocation_failures: self
                .reallocation_failures
                .wrapping_sub(earlier.reallocation_failures),
            allocated_bytes: self.allocated_bytes.wrapping_sub(earlier.allocated_bytes),
            freed_bytes: self.freed_bytes.wrapping_sub(earlier.freed_bytes),
            live_blocks: self.live_blocks.wrapping_sub(earlier.live_blocks),
            live_bytes: self.live_bytes.wrapping_sub(earlier.live_bytes),
            peak_live_bytes: self.peak_live_bytes.wrapping_sub(earlier.peak_live_bytes),
            heap_blocks: self.heap_blocks.wrapping_sub(earlier.heap_blocks),
            heap_bytes: self.heap_bytes.wrapping_sub(earlier.heap_bytes),
            direct_blocks: self.direct_blocks.wrapping_sub(earlier.direct_blocks),
            direct_bytes: self.direct_bytes.wrapping_sub(earlier.direct_bytes),
            direct_mapped_bytes: self
                .direct_mapped_bytes
                .wrapping_sub(earlier.direct_mapped_bytes),
            heap_segments: self.heap_segments.wrapping_sub(earlier.heap_segments),
            heap_segment_bytes: self
                .heap_segment_bytes
                .wrapping_sub(earlier.heap_segment_bytes),
            discarded_mapping_bytes: self
                .discarded_mapping_bytes
                .wrapping_sub(earlier.discarded_mapping_bytes),
            release_failures: self.release_failures.wrapping_sub(earlier.release_failures),
        }
    }
}

/// Measures process-wide low allocator activity during its lifetime.
///
/// Starting a scope enables collection and captures a baseline. [`Self::finish`]
/// or [`Self::elapsed`] returns the difference for counters and net live
/// changes. Deltas include allocations by other threads during the interval.
#[derive(Clone, Copy, Debug)]
pub struct MemoryScope {
    start: MemoryStats,
}

impl MemoryScope {
    /// Enable collection and capture the starting counters.
    pub fn start() -> Self {
        activate();
        Self {
            start: snapshot_internal(),
        }
    }

    /// Counters since this scope started without consuming the scope.
    #[must_use]
    pub fn elapsed(&self) -> MemoryStats {
        snapshot_internal().since(self.start)
    }

    /// Consume the scope and return counters since it started.
    #[must_use]
    pub fn finish(self) -> MemoryStats {
        self.elapsed()
    }
}

/// Whether low allocator statistics collection is active.
///
/// Collection stays active once enabled.
pub fn memory_stats_enabled() -> bool {
    ACTIVE.load(Relaxed)
}

/// Write the current low allocator statistics to standard error.
///
/// Enables collection like [`MemoryStats::snapshot`]. Formatting allocates no
/// memory and does not take stdio locks.
pub fn report_memory_stats() {
    let stats = MemoryStats::snapshot();
    write_report_to_stderr(&stats);
}

/// Write one statistics report if `WINELIB_MEMORY_STATS=1` was observed at
/// allocator initialization.
///
/// The report is written at most once; the exit hook and `atexit` handler share
/// this guard. Returns whether this call wrote the report.
pub fn report_memory_stats_if_enabled() -> bool {
    match take_report() {
        Some(stats) => {
            write_report_to_stderr(&stats);
            true
        }
        None => false,
    }
}

static ACTIVE: AtomicBool = AtomicBool::new(false);
static REPORT_AT_EXIT: AtomicBool = AtomicBool::new(false);
static REPORTED: AtomicBool = AtomicBool::new(false);
static EXIT_ARMED: AtomicBool = AtomicBool::new(false);

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static REALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static DEALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static ALLOCATION_FAILURES: AtomicU64 = AtomicU64::new(0);
static REALLOCATION_FAILURES: AtomicU64 = AtomicU64::new(0);
static ALLOCATED_BYTES: AtomicU64 = AtomicU64::new(0);
static FREED_BYTES: AtomicU64 = AtomicU64::new(0);
static LIVE_BLOCKS: AtomicI64 = AtomicI64::new(0);
static PEAK_LIVE_BYTES: AtomicI64 = AtomicI64::new(0);
static LIVE_BYTES: AtomicI64 = AtomicI64::new(0);
static HEAP_BLOCKS: AtomicI64 = AtomicI64::new(0);
static HEAP_BYTES: AtomicI64 = AtomicI64::new(0);
static DIRECT_BLOCKS: AtomicI64 = AtomicI64::new(0);
static DIRECT_BYTES: AtomicI64 = AtomicI64::new(0);
static DIRECT_MAPPED_BYTES: AtomicI64 = AtomicI64::new(0);
static HEAP_SEGMENTS: AtomicU64 = AtomicU64::new(0);
static HEAP_SEGMENT_BYTES: AtomicU64 = AtomicU64::new(0);
static DISCARDED_MAPPING_BYTES: AtomicU64 = AtomicU64::new(0);
static RELEASE_FAILURES: AtomicU64 = AtomicU64::new(0);

fn activate() {
    ACTIVE.store(true, Relaxed);
}

fn snapshot_internal() -> MemoryStats {
    MemoryStats {
        allocations: ALLOCATIONS.load(Relaxed),
        reallocations: REALLOCATIONS.load(Relaxed),
        deallocations: DEALLOCATIONS.load(Relaxed),
        allocation_failures: ALLOCATION_FAILURES.load(Relaxed),
        reallocation_failures: REALLOCATION_FAILURES.load(Relaxed),
        allocated_bytes: ALLOCATED_BYTES.load(Relaxed),
        freed_bytes: FREED_BYTES.load(Relaxed),
        live_blocks: LIVE_BLOCKS.load(Relaxed),
        live_bytes: LIVE_BYTES.load(Relaxed),
        peak_live_bytes: PEAK_LIVE_BYTES.load(Relaxed),
        heap_blocks: HEAP_BLOCKS.load(Relaxed),
        heap_bytes: HEAP_BYTES.load(Relaxed),
        direct_blocks: DIRECT_BLOCKS.load(Relaxed),
        direct_bytes: DIRECT_BYTES.load(Relaxed),
        direct_mapped_bytes: DIRECT_MAPPED_BYTES.load(Relaxed),
        heap_segments: HEAP_SEGMENTS.load(Relaxed),
        heap_segment_bytes: HEAP_SEGMENT_BYTES.load(Relaxed),
        discarded_mapping_bytes: DISCARDED_MAPPING_BYTES.load(Relaxed),
        release_failures: RELEASE_FAILURES.load(Relaxed),
    }
}

fn add_live_bytes(delta: i64) {
    let live = LIVE_BYTES.fetch_add(delta, Relaxed).wrapping_add(delta);
    if live > PEAK_LIVE_BYTES.load(Relaxed) {
        PEAK_LIVE_BYTES.fetch_max(live, Relaxed);
    }
}

pub(crate) fn record_alloc(kind: Kind, bytes: usize, mapped: usize) {
    if !ACTIVE.load(Relaxed) {
        return;
    }
    ALLOCATIONS.fetch_add(1, Relaxed);
    ALLOCATED_BYTES.fetch_add(bytes as u64, Relaxed);
    LIVE_BLOCKS.fetch_add(1, Relaxed);
    add_live_bytes(bytes as i64);
    match kind {
        Kind::Heap => {
            HEAP_BLOCKS.fetch_add(1, Relaxed);
            HEAP_BYTES.fetch_add(bytes as i64, Relaxed);
        }
        Kind::Direct => {
            DIRECT_BLOCKS.fetch_add(1, Relaxed);
            DIRECT_BYTES.fetch_add(bytes as i64, Relaxed);
            DIRECT_MAPPED_BYTES.fetch_add(mapped as i64, Relaxed);
        }
    }
}

pub(crate) fn record_alloc_failure() {
    if ACTIVE.load(Relaxed) {
        ALLOCATION_FAILURES.fetch_add(1, Relaxed);
    }
}

pub(crate) fn record_dealloc(kind: Kind, bytes: usize, mapped: usize, released: bool) {
    if !ACTIVE.load(Relaxed) {
        return;
    }
    DEALLOCATIONS.fetch_add(1, Relaxed);
    FREED_BYTES.fetch_add(bytes as u64, Relaxed);
    LIVE_BLOCKS.fetch_sub(1, Relaxed);
    LIVE_BYTES.fetch_sub(bytes as i64, Relaxed);
    match kind {
        Kind::Heap => {
            HEAP_BLOCKS.fetch_sub(1, Relaxed);
            HEAP_BYTES.fetch_sub(bytes as i64, Relaxed);
        }
        Kind::Direct => {
            DIRECT_BLOCKS.fetch_sub(1, Relaxed);
            DIRECT_BYTES.fetch_sub(bytes as i64, Relaxed);
            if released {
                DIRECT_MAPPED_BYTES.fetch_sub(mapped as i64, Relaxed);
            }
        }
    }
}

#[cfg(any(test, winelib_memory = "low31", winelib_memory = "low32"))]
pub(crate) fn record_realloc(
    old_kind: Kind,
    old_bytes: usize,
    old_mapped: usize,
    old_released: bool,
    new_kind: Kind,
    new_bytes: usize,
    new_mapped: usize,
) {
    if !ACTIVE.load(Relaxed) {
        return;
    }
    REALLOCATIONS.fetch_add(1, Relaxed);
    add_live_bytes(new_bytes as i64 - old_bytes as i64);
    match old_kind {
        Kind::Heap => {
            HEAP_BLOCKS.fetch_sub(1, Relaxed);
            HEAP_BYTES.fetch_sub(old_bytes as i64, Relaxed);
        }
        Kind::Direct => {
            DIRECT_BLOCKS.fetch_sub(1, Relaxed);
            DIRECT_BYTES.fetch_sub(old_bytes as i64, Relaxed);
            if old_released {
                DIRECT_MAPPED_BYTES.fetch_sub(old_mapped as i64, Relaxed);
            }
        }
    }
    match new_kind {
        Kind::Heap => {
            HEAP_BLOCKS.fetch_add(1, Relaxed);
            HEAP_BYTES.fetch_add(new_bytes as i64, Relaxed);
        }
        Kind::Direct => {
            DIRECT_BLOCKS.fetch_add(1, Relaxed);
            DIRECT_BYTES.fetch_add(new_bytes as i64, Relaxed);
            DIRECT_MAPPED_BYTES.fetch_add(new_mapped as i64, Relaxed);
        }
    }
}

#[cfg(any(test, winelib_memory = "low31", winelib_memory = "low32"))]
pub(crate) fn record_realloc_failure() {
    if ACTIVE.load(Relaxed) {
        REALLOCATION_FAILURES.fetch_add(1, Relaxed);
    }
}

pub(crate) fn record_segment(bytes: usize) {
    if ACTIVE.load(Relaxed) {
        HEAP_SEGMENTS.fetch_add(1, Relaxed);
        HEAP_SEGMENT_BYTES.fetch_add(bytes as u64, Relaxed);
    }
}

pub(super) fn record_discard_failure(bytes: usize) {
    if ACTIVE.load(Relaxed) {
        DISCARDED_MAPPING_BYTES.fetch_add(bytes as u64, Relaxed);
    }
}

pub(crate) fn record_release_failure() {
    if ACTIVE.load(Relaxed) {
        RELEASE_FAILURES.fetch_add(1, Relaxed);
    }
}

/// Read `WINELIB_MEMORY_STATS` without allocating; only `1` and `trace`
/// enables collection and the exit report.
pub(crate) fn configure_from_env() {
    let value = unsafe { libc::getenv(c"WINELIB_MEMORY_STATS".as_ptr()) };
    if value.is_null() {
        return;
    }
    let bytes = unsafe { CStr::from_ptr(value) }.to_bytes();
    configure_value(bytes, true);
}

pub(crate) fn configure_value(value: &[u8], arm_exit: bool) {
    if value == b"trace" {
        super::trace::enable();
    } else if value != b"1" {
        return;
    }
    activate();
    if arm_exit {
        REPORT_AT_EXIT.store(true, Relaxed);
        if !EXIT_ARMED.swap(true, Relaxed) {
            // Registration allocates no Rust heap. Failure is harmless: an
            // explicit hook can still call report_memory_stats_if_enabled.
            let _ = unsafe { libc::atexit(exit_report) };
        }
    }
}

extern "C" fn exit_report() {
    let _ = report_memory_stats_if_enabled();
}

pub(crate) fn take_report() -> Option<MemoryStats> {
    if !REPORT_AT_EXIT.load(Relaxed) || REPORTED.swap(true, Relaxed) {
        return None;
    }
    Some(snapshot_internal())
}

fn write_report_to_stderr(stats: &MemoryStats) {
    struct Stderr;
    impl fmt::Write for Stderr {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            let mut rest = text.as_bytes();
            while !rest.is_empty() {
                // SAFETY: rest is a live byte slice; fd 2 is not closed here.
                let written = unsafe { libc::write(2, rest.as_ptr().cast(), rest.len()) };
                if written <= 0 {
                    break;
                }
                rest = &rest[written as usize..];
            }
            Ok(())
        }
    }
    let mut out = Stderr;
    let _ = write_report(stats, &mut out);
    let _ = super::trace::report(&mut out);
}

pub(crate) fn write_report(stats: &MemoryStats, out: &mut impl Write) -> fmt::Result {
    writeln!(
        out,
        "winelib: low memory stats: allocations={} reallocations={} deallocations={} \
         allocation_failures={} reallocation_failures={} live_blocks={} live_bytes={} peak_live_bytes={} \
         allocated_bytes={} freed_bytes={} heap_blocks={} heap_bytes={} heap_segments={} \
         heap_segment_bytes={} direct_blocks={} direct_bytes={} direct_mapped_bytes={} \
         discarded_mapping_bytes={} release_failures={}",
        stats.allocations,
        stats.reallocations,
        stats.deallocations,
        stats.allocation_failures,
        stats.reallocation_failures,
        stats.live_blocks,
        stats.live_bytes,
        stats.peak_live_bytes,
        stats.allocated_bytes,
        stats.freed_bytes,
        stats.heap_blocks,
        stats.heap_bytes,
        stats.heap_segments,
        stats.heap_segment_bytes,
        stats.direct_blocks,
        stats.direct_bytes,
        stats.direct_mapped_bytes,
        stats.discarded_mapping_bytes,
        stats.release_failures,
    )
}

#[cfg(test)]
pub(crate) fn reset_for_test() {
    super::trace::reset();
    ACTIVE.store(false, Relaxed);
    REPORT_AT_EXIT.store(false, Relaxed);
    REPORTED.store(false, Relaxed);
    ALLOCATIONS.store(0, Relaxed);
    REALLOCATIONS.store(0, Relaxed);
    DEALLOCATIONS.store(0, Relaxed);
    ALLOCATION_FAILURES.store(0, Relaxed);
    REALLOCATION_FAILURES.store(0, Relaxed);
    ALLOCATED_BYTES.store(0, Relaxed);
    FREED_BYTES.store(0, Relaxed);
    LIVE_BLOCKS.store(0, Relaxed);
    LIVE_BYTES.store(0, Relaxed);
    PEAK_LIVE_BYTES.store(0, Relaxed);
    HEAP_BLOCKS.store(0, Relaxed);
    HEAP_BYTES.store(0, Relaxed);
    DIRECT_BLOCKS.store(0, Relaxed);
    DIRECT_BYTES.store(0, Relaxed);
    DIRECT_MAPPED_BYTES.store(0, Relaxed);
    HEAP_SEGMENTS.store(0, Relaxed);
    HEAP_SEGMENT_BYTES.store(0, Relaxed);
    DISCARDED_MAPPING_BYTES.store(0, Relaxed);
    RELEASE_FAILURES.store(0, Relaxed);
}
