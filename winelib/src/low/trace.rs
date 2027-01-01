//! Bounded live-object sampling. Entries hold numeric metadata only; no
//! references to application memory survive a call. Never allocate or wait.
use super::stats::Kind;
use std::{
    fmt,
    sync::atomic::{
        AtomicBool, AtomicUsize,
        Ordering::{Acquire, Relaxed, Release},
    },
};

const SLOTS: usize = 2048;
const BUSY: usize = 1; // Low views start at or above Wine's allocation granularity.
static ENABLED: AtomicBool = AtomicBool::new(false);
static DROPPED: AtomicUsize = AtomicUsize::new(0);
static TABLE: [Slot; SLOTS] = [const {
    Slot {
        address: AtomicUsize::new(0),
        bytes: AtomicUsize::new(0),
        direct: AtomicBool::new(false),
    }
}; SLOTS];

struct Slot {
    address: AtomicUsize,
    bytes: AtomicUsize,
    direct: AtomicBool,
}

pub(super) fn enable() {
    ENABLED.store(true, Release);
}

// Bound probing even when the table is full. Removal examines the entire
// probe range because holes left by earlier frees are not tombstones.
fn candidates(address: usize) -> impl Iterator<Item = &'static Slot> {
    let start = (address >> 3).wrapping_mul(2654435761) ^ (address >> 14);
    (0..32).map(move |i| &TABLE[start.wrapping_add(i) % SLOTS])
}

pub(super) fn publish(address: usize, bytes: usize, kind: Kind) {
    if !ENABLED.load(Acquire) {
        return;
    }
    for slot in candidates(address) {
        if slot
            .address
            .compare_exchange(0, BUSY, Acquire, Relaxed)
            .is_ok()
        {
            slot.bytes.store(bytes, Relaxed);
            slot.direct.store(matches!(kind, Kind::Direct), Relaxed);
            slot.address.store(address, Release);
            return;
        }
    }
    DROPPED.fetch_add(1, Relaxed);
}

pub(super) fn retire(address: usize) {
    if !ENABLED.load(Acquire) {
        return;
    }
    for slot in candidates(address) {
        if slot.address.load(Relaxed) == address
            && slot
                .address
                .compare_exchange(address, 0, Release, Relaxed)
                .is_ok()
        {
            return;
        }
    }
}

// Like aggregate counters, the report is exact only with quiescent workers.
pub(super) fn report(out: &mut impl fmt::Write) -> fmt::Result {
    if !ENABLED.load(Acquire) {
        return Ok(());
    }
    let mut count = 0;
    for slot in &TABLE {
        let address = slot.address.load(Acquire);
        if address <= BUSY {
            continue;
        }
        let bytes = slot.bytes.load(Relaxed);
        let kind = if slot.direct.load(Relaxed) {
            "direct"
        } else {
            "heap"
        };
        if slot.address.load(Acquire) != address {
            continue;
        }
        writeln!(
            out,
            "winelib: live {kind} address={address:#x} bytes={bytes}"
        )?;
        count += 1;
    }
    writeln!(
        out,
        "winelib: low memory trace: recorded={count} dropped={}",
        DROPPED.load(Relaxed)
    )
}

#[cfg(test)]
pub(super) fn reset() {
    ENABLED.store(false, Release);
    DROPPED.store(0, Relaxed);
    for slot in &TABLE {
        slot.address.store(0, Relaxed);
    }
}
