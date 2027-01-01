//! Resident allocator shared by explicit WoW64 owners and the constrained
//! global allocator. No dispatch scope, thread-owned pool or teardown hook.

mod pool;
pub(crate) mod stats;
mod trace;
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
    stats::configure_from_env();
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
    vm.map_ex(bytes).map(|(base, _)| base)
}

/// # Safety
/// `base` must be the original, still-live result of `map`. All uses must
/// have ended, including execution on any stack backed by this mapping.
pub(crate) unsafe fn release(base: *mut u8) -> bool {
    let Some(vm) = VM.get() else {
        crate::fatal(format_args!("release before low allocator initialization"));
    };
    let _error = vm.preserve();
    unsafe { vm.release(base) }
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

// Direct mappings need the actual view size for diagnostics. This prefix is
// used only for direct mappings, so small allocations keep Origin's size. Its
// final field is Origin, at the same address as an ordinary prefix.
#[repr(C)]
#[derive(Clone, Copy)]
struct MappingPrefix {
    bytes: usize,
    origin: Origin,
}

const _: () = {
    assert!(core::mem::offset_of!(MappingPrefix, origin) == size_of::<usize>());
    assert!(size_of::<MappingPrefix>() == size_of::<usize>() + size_of::<Origin>());
};

fn prefixed(layout: Layout) -> Option<(Layout, usize)> {
    Layout::new::<Origin>().extend(layout).ok()
}

fn prefixed_mapping(layout: Layout) -> Option<(Layout, usize)> {
    Layout::new::<MappingPrefix>().extend(layout).ok()
}

// SAFETY: base holds the full prefixed layout; offset comes from extend. The
// final prefix-sized part of any alignment padding is still aligned for Origin.
unsafe fn publish(base: *mut u8, offset: usize, origin: Origin) -> *mut u8 {
    let data = unsafe { base.add(offset) };
    unsafe { data.cast::<Origin>().sub(1).write(origin) };
    data
}

// SAFETY: same as publish, with storage from prefixed_mapping. The struct ends
// with Origin so deallocation can still read the routing prefix first.
unsafe fn publish_mapping(base: *mut u8, offset: usize, origin: Origin, bytes: usize) -> *mut u8 {
    let data = unsafe { base.add(offset) };
    unsafe {
        data.cast::<MappingPrefix>()
            .sub(1)
            .write(MappingPrefix { bytes, origin })
    };
    data
}

#[cfg(any(test, winelib_memory = "low31", winelib_memory = "low32"))]
fn low_kind(origin: Origin) -> Option<stats::Kind> {
    match origin {
        Origin::Heap(_) => Some(stats::Kind::Heap),
        Origin::Mapping(_) => Some(stats::Kind::Direct),
        #[cfg(any(test, winelib_memory = "low31", winelib_memory = "low32"))]
        Origin::System => None,
    }
}

struct Block {
    ptr: *mut u8,
    kind: stats::Kind,
    mapped: usize,
}

struct Freed {
    kind: Option<stats::Kind>,
    mapped: usize,
    released: bool,
}

fn try_allocate(layout: Layout, zeroed: bool) -> Option<Block> {
    let direct = layout.size() >= DIRECT || layout.align() > MAX_SMALL_ALIGN;
    let prefixed_layout = if direct {
        prefixed_mapping(layout)
    } else {
        prefixed(layout)
    };
    let (storage, offset) = prefixed_layout?;
    let vm = VM.get()?;
    let _error = vm.preserve();
    if direct {
        // Fresh anonymous MEM_COMMIT pages are zero-filled. For alignments
        // beyond Wine's granularity retain the original base, not the aligned
        // interior address. Validate the *whole* mapping including slack.
        let extra = storage.align().saturating_sub(vm::GRANULARITY);
        let bytes = storage.size().checked_add(extra)?;
        let Ok((mapping, mapped)) = vm.map_ex(bytes) else {
            return None;
        };
        let delta = mapping.align_offset(storage.align());
        if delta > extra {
            unsafe { vm.discard(mapping, mapped) };
            return None;
        }
        let base = unsafe { mapping.add(delta) };
        let ptr = unsafe { publish_mapping(base, offset, Origin::Mapping(mapping), mapped) };
        Some(Block {
            ptr,
            kind: stats::Kind::Direct,
            mapped,
        })
    } else {
        let base = pool::allocate(vm, storage, zeroed)?;
        // SAFETY: both routes return storage aligned and sized for the prefix and payload.
        let ptr = unsafe { publish(base, offset, Origin::Heap(base)) };
        Some(Block {
            ptr,
            kind: stats::Kind::Heap,
            mapped: 0,
        })
    }
}

/// Non-empty explicit allocations and new active-scope global allocations.
pub(crate) fn allocate(layout: Layout, zeroed: bool) -> *mut u8 {
    match try_allocate(layout, zeroed) {
        Some(block) => {
            trace::publish(block.ptr.addr(), layout.size(), block.kind);
            stats::record_alloc(block.kind, layout.size(), block.mapped);
            block.ptr
        }
        None => {
            stats::record_alloc_failure();
            ptr::null_mut()
        }
    }
}

// SAFETY: ptr denotes a live non-empty allocation with the given fitting layout.
unsafe fn free_raw(ptr: *mut u8, _layout: Layout) -> Freed {
    // SAFETY: read the prefix exactly once before handing the storage back.
    let origin = unsafe { ptr.cast::<Origin>().sub(1).read() };
    match origin {
        #[cfg(any(test, winelib_memory = "low31", winelib_memory = "low32"))]
        Origin::System => {
            let Some((storage, offset)) = prefixed(_layout) else {
                crate::fatal(format_args!("invalid global deallocation layout"));
            };
            unsafe { System.dealloc(ptr.sub(offset), storage) };
            Freed {
                kind: None,
                mapped: 0,
                released: true,
            }
        }
        Origin::Heap(base) => {
            trace::retire(ptr.addr());
            let Some(vm) = VM.get() else {
                crate::fatal(format_args!("missing low allocator for a live block"));
            };
            let _error = vm.preserve();
            // mimalloc v3 handles remote frees, including after creator exit.
            unsafe { libmimalloc_sys::mi_free(base.cast()) };
            Freed {
                kind: Some(stats::Kind::Heap),
                mapped: 0,
                released: true,
            }
        }
        Origin::Mapping(base) => {
            trace::retire(ptr.addr());
            // SAFETY: publish_mapping wrote this prefix before the payload.
            let prefix = unsafe { ptr.cast::<MappingPrefix>().sub(1).read() };
            let released = unsafe { release(base) };
            Freed {
                kind: Some(stats::Kind::Direct),
                mapped: prefix.bytes,
                released,
            }
        }
    }
}

/// # Safety
/// `ptr` denotes a live non-empty allocation with the given fitting layout.
pub(crate) unsafe fn deallocate(ptr: *mut u8, layout: Layout) {
    let freed = unsafe { free_raw(ptr, layout) };
    if let Some(kind) = freed.kind {
        stats::record_dealloc(kind, layout.size(), freed.mapped, freed.released);
    }
}

/// Global allocator for constrained `low31`/`low32` applications.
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
        let origin = unsafe { ptr.cast::<Origin>().sub(1).read() };
        let kind = low_kind(origin);
        let Ok(new) = Layout::from_size_align(bytes, old.align()) else {
            if kind.is_some() {
                stats::record_realloc_failure();
            }
            return ptr::null_mut();
        };
        let Some(old_kind) = kind else {
            let next = Self::allocate(new, false, false);
            if !next.is_null() {
                // SAFETY: separate live blocks. On failure ownership never changes.
                unsafe {
                    ptr::copy_nonoverlapping(ptr, next, old.size().min(bytes));
                    deallocate(ptr, old);
                }
            }
            return next;
        };
        let Some(block) = try_allocate(new, false) else {
            stats::record_realloc_failure();
            return ptr::null_mut();
        };
        // SAFETY: separate live blocks. On failure ownership never changes and
        // the original stays live; only a successful move releases it.
        unsafe { ptr::copy_nonoverlapping(ptr, block.ptr, old.size().min(bytes)) };
        let freed = unsafe { free_raw(ptr, old) };
        trace::publish(block.ptr.addr(), bytes, block.kind);
        stats::record_realloc(
            old_kind,
            old.size(),
            freed.mapped,
            freed.released,
            block.kind,
            new.size(),
            block.mapped,
        );
        block.ptr
    }
}

#[cfg(test)]
mod tests;
