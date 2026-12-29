//! Check the guest address and ownership contracts without loading Wine.
#![cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]

#[path = "../../winelib/src/wow64/arena.rs"]
mod arena;
#[path = "../../winelib/src/wow64/ptr32.rs"]
mod guest;
#[path = "../../winelib/src/wow64/typed.rs"]
mod typed;
#[allow(dead_code)]
#[path = "../../winelib/src/error.rs"]
mod winelib_error;

use arena::Arena;
use guest::Ptr32;
use std::alloc::Layout;
use std::cell::Cell;
use std::mem::{align_of, size_of, MaybeUninit};
use std::{ptr, slice};
use typed::WowBox;

#[test]
fn pointer_is_nullable_copyable_and_zero_extended() {
    struct NotCopy;
    assert_eq!(size_of::<Ptr32<NotCopy>>(), 4);
    assert_eq!(align_of::<Ptr32<NotCopy>>(), 4);
    let null = Ptr32::<u32>::try_from_ptr(ptr::null_mut()).unwrap();
    assert!(null.is_null() && null.as_ptr().is_null());
    let original = Ptr32::<NotCopy>::null();
    let copy = original;
    assert_eq!(copy.addr(), original.addr());
    // Numeric conversions only. No storage is implied at these addresses.
    let last = Ptr32::<u32>::try_from_ptr(ptr::without_provenance_mut(0xffff_fffc)).unwrap();
    assert_eq!(last.as_ptr().addr(), 0xffff_fffc);
    assert_eq!(last.addr(), 0xffff_fffc);
}

#[test]
fn checks_alignment_and_the_entire_object_before_narrowing() {
    assert!(Ptr32::<u32>::try_from_ptr(ptr::without_provenance_mut(3)).is_err());
    assert!(Ptr32::<u8>::try_from_ptr(ptr::without_provenance_mut(1 << 32)).is_err());
    assert!(Ptr32::<[u8; 2]>::try_from_ptr(ptr::without_provenance_mut(0xffff_ffff)).is_err());
    assert!(Ptr32::<[u8; 2]>::try_from_ptr(ptr::without_provenance_mut(usize::MAX)).is_err());
    assert_eq!(
        Ptr32::<u8>::try_from_slice(&mut []).err(),
        Some(winelib_error::Error::InvalidLayout)
    );
}

#[test]
fn failed_construction_returns_the_reservation() {
    let mut storage = [MaybeUninit::uninit(); 32];
    let arena = Arena::new(&mut storage);
    assert_eq!(
        WowBox::new_in((), &arena).err(),
        Some(winelib_error::Error::InvalidLayout)
    );
    assert_eq!(
        WowBox::new_in([1u8; 33], &arena).err(),
        Some(winelib_error::Error::ArenaExhausted)
    );
    if storage_address_is_high(&arena) {
        assert_eq!(
            WowBox::new_in(1u8, &arena).err(),
            Some(winelib_error::Error::InvalidPointer)
        );
    }
    assert!(arena.alloc_zeroed(Layout::new::<[u8; 32]>()).is_ok());
}

fn storage_address_is_high(arena: &Arena<'_>) -> bool {
    let block = arena.alloc_zeroed(Layout::new::<u8>()).unwrap();
    block.as_ptr().addr() > u32::MAX as usize
}

// Test fixture only: Linux MAP_32BIT is not used to allocate Wine guest memory.
fn with_low_page(test: impl FnOnce(&Arena<'_>)) {
    unsafe extern "C" {
        fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
        fn munmap(addr: *mut u8, len: usize) -> i32;
    }
    const LEN: usize = 4096;
    const PRIVATE_ANON_32BIT: i32 = 0x02 | 0x20 | 0x40;
    let base = unsafe { mmap(ptr::null_mut(), LEN, 3, PRIVATE_ANON_32BIT, -1, 0) };
    assert!(!base.is_null() && base.addr() < 1 << 31);
    // SAFETY: this is a fresh, exclusive RW mapping kept alive for the closure.
    let storage = unsafe { slice::from_raw_parts_mut(base.cast(), LEN) };
    test(&Arena::new(storage));
    assert_eq!(unsafe { munmap(base, LEN) }, 0);
}

#[test]
fn typed_pointer_aliases_the_owned_object_and_nested_bytes() {
    #[repr(C)]
    struct Record {
        count: u32,
        data: Ptr32<u8>,
    }
    with_low_page(|arena| {
        let mut bytes = arena.alloc_zeroed(Layout::new::<[u8; 7]>()).unwrap();
        let data = Ptr32::try_from_slice(&mut bytes).unwrap();
        let mut record = WowBox::new_in(Record { count: 1, data }, arena).unwrap();
        record.count += 1;
        let raw = record.as_mut_ptr32().as_ptr();
        // SAFETY: neither owner is accessed or dropped during this simulated guest call.
        unsafe {
            (*raw).count += 3;
            (*raw).data.as_ptr().add(6).write(0x5a);
        }
        assert_eq!(record.count, 5);
        assert_eq!(bytes[6], 0x5a);
    });
}

#[test]
fn drop_runs_before_reuse_and_padding_can_be_zeroed_again() {
    #[repr(align(64))]
    struct Watch<'a> {
        drops: &'a Cell<u32>,
        arena: &'a Arena<'a>,
    }
    impl Drop for Watch<'_> {
        fn drop(&mut self) {
            assert!(self
                .arena
                .alloc_zeroed(Layout::new::<[u8; 4096]>())
                .is_err());
            self.drops.set(self.drops.get() + 1);
        }
    }
    with_low_page(|arena| {
        let drops = Cell::new(0);
        let mut value = WowBox::new_in(
            Watch {
                drops: &drops,
                arena,
            },
            arena,
        )
        .unwrap();
        let address = value.as_mut_ptr32().addr();
        assert_eq!(address % 64, 0);
        assert_eq!(drops.get(), 0);
        drop(value);
        assert_eq!(drops.get(), 1);
        let page = arena.alloc_zeroed(Layout::new::<[u8; 4096]>()).unwrap();
        assert_eq!(page.as_ptr().addr(), address as usize);
        assert!(page.iter().all(|b| *b == 0));
    });
}
