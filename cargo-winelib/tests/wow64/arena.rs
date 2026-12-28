//! Scoped, single-threaded suballocation. Only the payload lives in guest memory.
use std::alloc::Layout;
use std::cell::RefCell;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut, Range};
use std::slice;

/// The backing region stays exclusively borrowed until the arena goes away.
pub struct Arena<'mem> {
    base: *mut u8,
    capacity: usize,
    live: RefCell<Vec<Range<usize>>>,
    _backing: PhantomData<&'mem mut [u8]>,
}

/// A unique byte slice. A shared borrow of the arena permits other allocations
/// while this block is live, including during synchronous PE32 callbacks.
pub struct Block<'a> {
    bytes: &'a mut [u8],
    live: &'a RefCell<Vec<Range<usize>>>,
    start: usize,
}

impl<'mem> Arena<'mem> {
    pub fn new(storage: &'mem mut [u8]) -> Self {
        Self {
            base: storage.as_mut_ptr(),
            capacity: storage.len(),
            live: RefCell::new(Vec::new()),
            _backing: PhantomData,
        }
    }

    /// First fit among sorted live ranges. Empty requests have no guest pointer.
    pub fn alloc_zeroed(&self, layout: Layout) -> Option<Block<'_>> {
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
            live.try_reserve(1).ok()?;
            live.insert(index, start..end);
            // SAFETY: this in-bounds interval is disjoint from every live block.
            // No other accessor to the backing slice exists. Drop removes the
            // reservation only when the unique borrow can no longer be used.
            let bytes = unsafe { slice::from_raw_parts_mut(self.base.add(start), layout.size()) };
            bytes.fill(0);
            return Some(Block {
                bytes,
                live: &self.live,
                start,
            });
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

impl Drop for Block<'_> {
    fn drop(&mut self) {
        let mut live = self.live.borrow_mut();
        let index = live
            .binary_search_by_key(&self.start, |range| range.start)
            .unwrap();
        live.remove(index);
    }
}
