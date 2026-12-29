//! Test the allocator against ordinary storage, without Wine or a PE compiler.
#[path = "../../winelib/src/wow64/arena.rs"]
mod arena;
#[allow(dead_code)]
#[path = "../../winelib/src/error.rs"]
mod winelib_error;

use arena::Arena;
use std::alloc::Layout;
use std::mem::MaybeUninit;

fn layout(size: usize, align: usize) -> Layout {
    Layout::from_size_align(size, align).unwrap()
}

#[test]
fn aligns_absolute_addresses_and_reuses_padding() {
    #[repr(align(4096))]
    struct Storage([MaybeUninit<u8>; 8192]);
    let mut storage = Storage([MaybeUninit::new(0xff); 8192]);
    let start = storage.0.as_ptr().addr();
    let arena = Arena::new(&mut storage.0[1..]);
    let page = arena.alloc_zeroed(layout(4096, 4096)).unwrap();
    assert_eq!(page.as_ptr().addr(), start + 4096);
    assert_eq!(page.len(), 4096);
    let gap = arena.alloc_zeroed(layout(4095, 1)).unwrap();
    assert_eq!(gap.as_ptr().addr(), start + 1);
    assert!(gap.iter().chain(page.iter()).all(|b| *b == 0));
    assert!(arena.alloc_zeroed(layout(1, 1)).is_err());
}

#[test]
fn reclaims_holes_in_any_order_without_touching_live_neighbors() {
    let mut storage = [MaybeUninit::uninit(); 96];
    let arena = Arena::new(&mut storage);
    let small = layout(24, 1);
    let mut first = arena.alloc_zeroed(small).unwrap();
    let mut second = arena.alloc_zeroed(small).unwrap();
    let third = arena.alloc_zeroed(small).unwrap();
    let mut last = arena.alloc_zeroed(small).unwrap();
    first.fill(1);
    second.fill(2);
    last.fill(4);
    let hole = second.as_ptr().addr();
    drop(second);
    assert!(arena.alloc_zeroed(layout(25, 1)).is_err());
    drop(third);
    let combined = arena.alloc_zeroed(layout(48, 1)).unwrap();
    assert_eq!(combined.as_ptr().addr(), hole);
    assert_eq!(&*combined, &[0; 48]);
    assert_eq!(&*first, &[1; 24]);
    assert_eq!(&*last, &[4; 24]);
    drop((first, last, combined));
    assert_eq!(&*arena.alloc_zeroed(layout(96, 1)).unwrap(), &[0; 96]);
}

#[test]
fn invalid_or_oversized_requests_leave_the_pool_usable() {
    let mut storage = [MaybeUninit::uninit(); 32];
    let arena = Arena::new(&mut storage);
    for request in [layout(0, 8), layout(33, 1), layout(isize::MAX as usize, 1)] {
        assert!(arena.alloc_zeroed(request).is_err());
    }
    assert!(arena.alloc_zeroed(layout(32, 1)).is_ok());
}

#[test]
fn metadata_growth_does_not_move_live_allocations() {
    let mut storage = vec![MaybeUninit::uninit(); 8192];
    let arena = Arena::new(&mut storage);
    let mut blocks = Vec::new();
    for i in 0..128 {
        let align = 1 << (i % 7);
        let mut block = arena.alloc_zeroed(layout(1 + i % 31, align)).unwrap();
        let address = block.as_ptr().addr();
        assert_eq!(address % align, 0);
        block.fill(i as u8);
        blocks.push((address, block));
    }
    for (i, (address, block)) in blocks.iter().enumerate() {
        assert_eq!(block.as_ptr().addr(), *address);
        assert!(block.iter().all(|b| *b == i as u8));
    }
}
