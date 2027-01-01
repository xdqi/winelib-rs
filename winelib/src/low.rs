//! Resident allocator shared by explicit WoW64 owners and the constrained
//! global allocator. No dispatch scope, thread-owned pool or teardown hook.

mod pool;
mod vm;

use crate::{Error, Result};
use std::alloc::Layout;
#[cfg(any(test, winelib_memory = "low31", winelib_memory = "low32"))]
use std::alloc::{GlobalAlloc, System};
use std::ptr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    OnceLock,
};
use vm::Vm;

const DIRECT: usize = 1 << 20;
const MAX_SMALL_ALIGN: usize = 4096;
static VM: OnceLock<Vm> = OnceLock::new();

/// Publish only after the initial exclusive heap is ready. The startup
/// caller supplies the inclusive guest/policy ceiling, never a byte count.
pub(crate) fn init(lowest: usize, limit: usize) -> Result<()> {
    static STARTED: AtomicBool = AtomicBool::new(false);
    let limit = vm::checked_limit(limit)?;
    if STARTED.swap(true, Ordering::AcqRel) {
        return Err(Error::ProtocolMismatch);
    }
    install(Vm::load(lowest, limit)?)
}

fn install(vm: Vm) -> Result<()> {
    let _error = vm.preserve();
    pool::preallocate(&vm)?;
    VM.set(vm).map_err(|_| Error::ProtocolMismatch)
}

/// Allocate a whole region, without allocator metadata (for guarded stacks).
#[cfg(any(
    test,
    winelib_memory = "low31",
    winelib_memory = "low32",
    all(
        target_arch = "aarch64",
        winelib_memory = "mixed",
        not(winelib_target = "wow64")
    )
))]
pub(crate) fn map(bytes: usize) -> Result<*mut u8> {
    let vm = VM.get().ok_or(Error::AllocationFailed)?;
    let _error = vm.preserve();
    vm.map(bytes)
}

/// # Safety
/// `base` must be the original, still-live result of `map`. All uses must
/// have ended, including execution on any stack backed by this mapping.
pub(crate) unsafe fn release(base: *mut u8) {
    let Some(vm) = VM.get() else {
        crate::fatal(format_args!("release before low allocator initialization"));
    };
    let _error = vm.preserve();
    unsafe { vm.release(base) };
}

// A prefix on *every* allocation through Global, including System allocations
// made before startup. No pointer classification by numeric address, current
// thread or new size. A live block and its prefix always move together.
#[derive(Clone, Copy)]
enum Origin {
    #[cfg(any(test, winelib_memory = "low31", winelib_memory = "low32"))]
    System,
    Heap(*mut u8),
    Mapping(*mut u8),
}

fn prefixed(layout: Layout) -> Option<(Layout, usize)> {
    Layout::new::<Origin>().extend(layout).ok()
}

// SAFETY: base holds the full prefixed layout; offset comes from extend. The
// final prefix-sized part of any alignment padding is still aligned for Origin.
unsafe fn publish(base: *mut u8, offset: usize, origin: Origin) -> *mut u8 {
    let data = unsafe { base.add(offset) };
    unsafe { data.cast::<Origin>().sub(1).write(origin) };
    data
}

/// Non-empty explicit allocations and new active-scope global allocations.
pub(crate) fn allocate(layout: Layout, zeroed: bool) -> *mut u8 {
    let Some(vm) = VM.get() else {
        return ptr::null_mut();
    };
    let Some((storage, offset)) = prefixed(layout) else {
        return ptr::null_mut();
    };
    let _error = vm.preserve();
    let (base, origin) = if layout.size() >= DIRECT || layout.align() > MAX_SMALL_ALIGN {
        // Fresh anonymous MEM_COMMIT pages are zero-filled. For alignments
        // beyond Wine's granularity retain the original base, not the aligned
        // interior address. Validate the *whole* mapping including slack.
        let extra = storage.align().saturating_sub(vm::GRANULARITY);
        let Some(bytes) = storage.size().checked_add(extra) else {
            return ptr::null_mut();
        };
        let Ok(mapping) = vm.map(bytes) else {
            return ptr::null_mut();
        };
        let delta = mapping.align_offset(storage.align());
        if delta > extra {
            unsafe { vm.release(mapping) };
            return ptr::null_mut();
        }
        (unsafe { mapping.add(delta) }, Origin::Mapping(mapping))
    } else {
        let Some(base) = pool::allocate(vm, storage, zeroed) else {
            return ptr::null_mut();
        };
        (base, Origin::Heap(base))
    };
    // SAFETY: both routes return storage aligned and sized for the prefix and payload.
    unsafe { publish(base, offset, origin) }
}

/// # Safety
/// `ptr` denotes a live non-empty allocation with the given fitting layout.
pub(crate) unsafe fn deallocate(ptr: *mut u8, _layout: Layout) {
    // SAFETY: read the prefix exactly once before handing the storage back.
    let origin = unsafe { ptr.cast::<Origin>().sub(1).read() };
    match origin {
        #[cfg(any(test, winelib_memory = "low31", winelib_memory = "low32"))]
        Origin::System => {
            let Some((storage, offset)) = prefixed(_layout) else {
                crate::fatal(format_args!("invalid global deallocation layout"));
            };
            unsafe { System.dealloc(ptr.sub(offset), storage) };
        }
        Origin::Heap(base) => {
            let Some(vm) = VM.get() else {
                crate::fatal(format_args!("missing low allocator for a live block"));
            };
            let _error = vm.preserve();
            // mimalloc v3 handles remote frees, including after creator exit.
            unsafe { libmimalloc_sys::mi_free(base.cast()) };
        }
        Origin::Mapping(base) => unsafe { release(base) },
    }
}

#[cfg(any(test, winelib_memory = "low31", winelib_memory = "low32"))]
pub struct Global;

#[cfg(any(test, winelib_memory = "low31", winelib_memory = "low32"))]
impl Global {
    fn allocate(layout: Layout, zeroed: bool, low: bool) -> *mut u8 {
        if low {
            return allocate(layout, zeroed);
        }
        let Some((storage, offset)) = prefixed(layout) else {
            return ptr::null_mut();
        };
        // SAFETY: use System directly, never the registered global allocator.
        unsafe {
            let base = if zeroed {
                System.alloc_zeroed(storage)
            } else {
                System.alloc(storage)
            };
            if base.is_null() {
                base
            } else {
                publish(base, offset, Origin::System)
            }
        }
    }
}

// SAFETY: only a fresh allocation consults the dispatch scope. Allocation
// metadata is private, precedes the payload and remains valid until free.
#[cfg(any(test, winelib_memory = "low31", winelib_memory = "low32"))]
unsafe impl GlobalAlloc for Global {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Self::allocate(layout, false, crate::thread::active())
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Self::allocate(layout, true, crate::thread::active())
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { deallocate(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, old: Layout, bytes: usize) -> *mut u8 {
        let Ok(new) = Layout::from_size_align(bytes, old.align()) else {
            return ptr::null_mut();
        };
        let origin = unsafe { ptr.cast::<Origin>().sub(1).read() };
        let next = Self::allocate(new, false, !matches!(origin, Origin::System));
        if !next.is_null() {
            // SAFETY: separate live blocks. On failure ownership never changes.
            unsafe {
                ptr::copy_nonoverlapping(ptr, next, old.size().min(bytes));
                deallocate(ptr, old);
            }
        }
        next
    }
}

#[cfg(test)]
mod tests;
