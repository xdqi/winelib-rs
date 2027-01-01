//! One shared mimalloc v3 heap per exclusive Wine view. Never publish a
//! thread-local `mi_theap_t`, install a default heap, or delete a live heap.

use super::Vm;
use crate::{Error, Result};
use libmimalloc_sys as mi;
use std::{alloc::Layout, ptr, sync::OnceLock};

pub(super) const SEGMENT: usize = 32 << 20;
// 128 slots cover the 32-bit address space (4 GiB); 512 slots provide 16 GiB
// of pooled small-object capacity for ARM64 47-bit mixed mode.
#[cfg(target_arch = "aarch64")]
const SLOTS: usize = 512;
#[cfg(not(target_arch = "aarch64"))]
const SLOTS: usize = (1usize << 32) / SEGMENT;
static HEAPS: [OnceLock<Heap>; SLOTS] = [const { OnceLock::new() }; SLOTS];

struct Heap {
    base: usize,
    handle: *mut mi::mi_heap_t,
}

// SAFETY: first-class heaps in mimalloc 3.3 support allocations and frees on
// arbitrary threads. Published handles and their arenas remain live forever.
unsafe impl Send for Heap {}
unsafe impl Sync for Heap {}

impl Heap {
    fn register(vm: &Vm, base: *mut u8, bytes: usize) -> Result<Self> {
        let mut id = ptr::null_mut();
        // SAFETY: a fresh, zero-filled, committed 64 KiB-aligned Wine view.
        // Mark it pinned so mimalloc cannot purge/decommit Wine's pages, and
        // exclusive so other heaps cannot use it. The returned heap is tied to
        // this arena even when its calling thread runs out of local pages.
        unsafe {
            if !mi::mi_manage_os_memory_ex(
                base.cast(),
                SEGMENT,
                true,
                true,
                true,
                -1,
                true,
                &mut id,
            ) {
                vm.discard(base, bytes);
                return Err(Error::AllocationFailed);
            }
            // The view now belongs to mimalloc for process life, even if heap
            // creation fails and it can no longer be released safely.
            super::stats::record_segment(bytes);
            if id.is_null() {
                return Err(Error::AllocationFailed);
            }
            let handle = mi::mi_heap_new_in_arena(id);
            if handle.is_null() {
                return Err(Error::AllocationFailed);
            }
            Ok(Self {
                base: base.addr(),
                handle,
            })
        }
    }

    fn allocate(&self, layout: Layout, zeroed: bool) -> Option<*mut u8> {
        let alloc = if zeroed {
            mi::mi_heap_zalloc_aligned
        } else {
            mi::mi_heap_malloc_aligned
        };
        // SAFETY: a permanent shared heap, a nonempty request and a power-of-two alignment.
        let ptr: *mut u8 = unsafe { alloc(self.handle, layout.size(), layout.align()) }.cast();
        if ptr.is_null() {
            return None;
        }
        // Fail closed even if a mismatched mimalloc returns a default-heap block.
        if !ptr.addr().is_multiple_of(layout.align())
            || ptr.addr() < self.base
            || ptr
                .addr()
                .checked_add(layout.size())
                .is_none_or(|end| end > self.base + SEGMENT)
        {
            crate::fatal(format_args!(
                "exclusive mimalloc heap returned invalid block {ptr:p}"
            ));
        }
        Some(ptr)
    }
}

pub(super) fn preallocate(vm: &Vm) -> Result<()> {
    if unsafe { mi::mi_arena_min_size() } > SEGMENT {
        return Err(Error::InvalidLayout);
    }
    let (base, bytes) = vm.map_ex(SEGMENT)?;
    let heap = Heap::register(vm, base, bytes)?;
    HEAPS[0].set(heap).map_err(|_| Error::ProtocolMismatch)
}

pub(super) fn allocate(vm: &Vm, layout: Layout, zeroed: bool) -> Option<*mut u8> {
    // Probe published segments without taking a lock. On concurrent refill,
    // release a redundant fresh mapping before registration if possible. If
    // publication races after registration, publish at the next vacant slot.
    let mut slots = HEAPS.iter();
    while let Some(slot) = slots.next() {
        if let Some(heap) = slot.get() {
            if let Some(ptr) = heap.allocate(layout, zeroed) {
                return Some(ptr);
            }
            continue;
        }
        let (base, bytes) = vm.map_ex(SEGMENT).ok()?;
        if let Some(heap) = slot.get() {
            unsafe { vm.discard(base, bytes) };
            if let Some(ptr) = heap.allocate(layout, zeroed) {
                return Some(ptr);
            }
            continue;
        }
        let mut heap = Heap::register(vm, base, bytes).ok()?;
        for target in std::iter::once(slot).chain(slots) {
            match target.set(heap) {
                Ok(()) => return target.get()?.allocate(layout, zeroed),
                Err(other) => heap = other,
            }
        }
        return None;
    }
    None
}
