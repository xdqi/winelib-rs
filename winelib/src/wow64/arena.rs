//! Scoped, single-threaded suballocation. Only the payload lives in guest memory.
use std::alloc::Layout;
use std::cell::RefCell;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ops::{Deref, DerefMut, Range};
use std::ptr::NonNull;
use std::slice;

/// Typed values can contain uninitialized padding, even after they are dropped.
pub struct Arena<'mem> {
    base: *mut u8,
    capacity: usize,
    live: RefCell<Vec<Range<usize>>>,
    _backing: PhantomData<&'mem mut [MaybeUninit<u8>]>,
}

/// Reservation metadata is independent of how the payload is initialized.
pub(super) struct Lease<'a> {
    live: &'a RefCell<Vec<Range<usize>>>,
    start: usize,
}

pub struct Block<'a> {
    bytes: &'a mut [u8],
    _lease: Lease<'a>,
}

impl<'mem> Arena<'mem> {
    pub fn new(storage: &'mem mut [MaybeUninit<u8>]) -> Self {
        Self {
            base: storage.as_mut_ptr().cast(),
            capacity: storage.len(),
            live: RefCell::new(Vec::new()),
            _backing: PhantomData,
        }
    }

    pub fn alloc_zeroed(&self, layout: Layout) -> Option<Block<'_>> {
        let (pointer, lease) = self.reserve(layout)?;
        // SAFETY: the lease keeps this range exclusive. Initialize every byte
        // before creating a slice, including any previous object's padding.
        let bytes = unsafe {
            pointer.as_ptr().write_bytes(0, layout.size());
            slice::from_raw_parts_mut(pointer.as_ptr(), layout.size())
        };
        Some(Block {
            bytes,
            _lease: lease,
        })
    }

    /// First fit among sorted live ranges. Empty requests have no guest pointer.
    pub(super) fn reserve(&self, layout: Layout) -> Option<(NonNull<u8>, Lease<'_>)> {
        if layout.size() == 0 || layout.size() > self.capacity {
            return None;
        }
        let mut live = self.live.borrow_mut();
        let mut cursor = 0;
        for index in 0..=live.len() {
            // Align the actual address, not the offset into a possibly unaligned slice.
            let addr = self.base.addr().checked_add(cursor)?;
            let padding = addr.wrapping_neg() & (layout.align() - 1);
            let start = cursor.checked_add(padding)?;
            let end = start.checked_add(layout.size())?;
            if end > self.capacity {
                return None;
            }
            if let Some(next) = live.get(index) {
                if end > next.start {
                    cursor = next.end;
                    continue;
                }
            }
            let pointer = NonNull::new(self.base.wrapping_add(start))?;
            live.try_reserve(1).ok()?;
            live.insert(index, start..end);
            return Some((
                pointer,
                Lease {
                    live: &self.live,
                    start,
                },
            ));
        }
        None
    }
}

impl Deref for Block<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.bytes
    }
}

impl DerefMut for Block<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.bytes
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut live = self.live.borrow_mut();
        let index = live
            .binary_search_by_key(&self.start, |range| range.start)
            .unwrap();
        live.remove(index);
    }
}
