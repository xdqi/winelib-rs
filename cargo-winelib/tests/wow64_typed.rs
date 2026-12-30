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
#[path = "../../winelib/src/wow64/sequence.rs"]
mod sequence;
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
fn guest_reads_check_dimensions_before_borrowing() {
    use winelib_error::Error::{InvalidLayout, InvalidPointer};
    let null = Ptr32::<u32>::null();
    let misaligned = Ptr32::<u32>::from_addr(3);
    let last = Ptr32::<u32>::from_addr(0xffff_fffc);
    let zst = Ptr32::<()>::from_addr(1);
    // SAFETY: empty reads never use the address. Every other request is
    // numerically invalid; no reference may be created or visitor invoked.
    unsafe {
        for p in [null, misaligned] {
            assert_eq!(p.try_with_slice(0, |s| s.len()), Ok(0));
            assert_eq!(p.try_with_ref(|_| ()), Err(InvalidPointer));
            assert_eq!(p.try_with_slice(1, |_| ()), Err(InvalidPointer));
        }
        assert_eq!(last.try_with_slice(2, |_| ()), Err(InvalidPointer));
        assert_eq!(last.try_with_slice(u32::MAX, |_| ()), Err(InvalidPointer));
        let wide = Ptr32::<[u8; 2]>::from_addr(u32::MAX);
        assert_eq!(wide.try_with_ref(|_| ()), Err(InvalidPointer));
        assert_eq!(zst.try_with_ref(|_| ()), Err(InvalidLayout));
        assert_eq!(zst.try_with_slice(0, |s| s.len()), Ok(0));
        let huge = Ptr32::<[u8; 1 << 33]>::from_addr(1);
        assert_eq!(huge.try_with_slice(u32::MAX, |_| ()), Err(InvalidLayout));
    }
}

#[test]
fn guest_reads_copy_nested_data_before_reuse() {
    #[repr(C)]
    struct View {
        bytes: Ptr32<u8>,
        len: u32,
    }
    with_low_page(|arena| {
        let bytes = arena.str("abc").unwrap();
        let view = arena
            .alloc(View {
                bytes: bytes.as_ptr32(),
                len: 3,
            })
            .unwrap();
        // SAFETY: both live owners are immutable until both visits finish.
        let copy = unsafe {
            view.as_ptr32()
                .try_with_ref(|v| v.bytes.try_with_slice(v.len, |s| s.to_vec()))
        }
        .unwrap()
        .unwrap();
        drop((view, bytes));
        let _reused = arena.str("xyz").unwrap();
        assert_eq!(copy, b"abc");
    });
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
    with_low_mapping(4096, test);
}

fn with_low_mapping(len: usize, test: impl FnOnce(&Arena<'_>)) {
    unsafe extern "C" {
        fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
        fn munmap(addr: *mut u8, len: usize) -> i32;
    }
    const PRIVATE_ANON_32BIT: i32 = 0x02 | 0x20 | 0x40;
    let base = unsafe { mmap(ptr::null_mut(), len, 3, PRIVATE_ANON_32BIT, -1, 0) };
    assert!(!base.is_null() && base.addr() < 1 << 31);
    // SAFETY: this is a fresh, exclusive RW mapping kept alive for the closure.
    let storage = unsafe { slice::from_raw_parts_mut(base.cast(), len) };
    test(&Arena::new(storage));
    assert_eq!(unsafe { munmap(base, len) }, 0);
}

#[test]
fn slice_copy_does_not_stage_an_element_on_the_stack() {
    const SIZE: usize = 256 * 1024;
    static SOURCE: [[u8; SIZE]; 1] = [[7; SIZE]];
    std::thread::Builder::new()
        .stack_size(SIZE / 2)
        .spawn(|| {
            with_low_mapping(SIZE, |arena| {
                let copy = arena.slice_copy(&SOURCE).unwrap();
                assert_eq!(copy.len(), 1);
                assert!(copy[0].iter().all(|&byte| byte == 7));
            });
        })
        .unwrap()
        .join()
        .unwrap();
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
        let record = WowBox::new_in(Record { count: 1, data }, arena).unwrap();
        let input = record.as_ptr32();
        assert_eq!(input.as_ptr().cast_const(), ptr::from_ref(&*record));
        let mut record = record;
        record.count += 1;
        let raw = record.as_mut_ptr32().as_ptr();
        assert_eq!(raw, input.as_ptr());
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

#[test]
fn guest_arrays_are_aligned_initialized_and_reusable() {
    use winelib_error::Error;
    #[repr(align(64))]
    #[derive(Copy, Clone)]
    struct Entry(u32);
    impl Default for Entry {
        fn default() -> Self {
            Self(42)
        }
    }
    with_low_page(|arena| {
        let one = arena.alloc(7u8).unwrap();
        let mut entries = arena.alloc_slice::<Entry>(3).unwrap();
        let ptr = entries.as_mut_ptr32();
        assert_eq!(ptr.addr() % 64, 0);
        assert!(entries.iter().all(|item| item.0 == 42));
        // SAFETY: this guest write targets the second live entry with no outstanding borrows.
        unsafe {
            (*ptr.as_ptr().add(1)).0 = 100;
        }
        let copy = arena.slice_copy(&entries).unwrap();
        entries[1].0 = 0;
        assert_eq!(copy[1].0, 100);
        assert_eq!(arena.alloc_slice::<()>(1).err(), Some(Error::InvalidLayout));
        assert_eq!(
            arena.alloc_slice::<u64>(usize::MAX).err(),
            Some(Error::InvalidLayout)
        );
        assert_eq!(
            arena.alloc_slice::<u8>(1 << 32).err(),
            Some(Error::InvalidLayout)
        );
        assert_eq!(
            arena.alloc_slice::<u8>(4096).err(),
            Some(Error::ArenaExhausted)
        );
        assert_eq!(*one, 7);
        drop(entries);
        assert_eq!(
            arena.alloc_slice::<Entry>(3).unwrap().as_ptr32().addr(),
            ptr.addr()
        );
    });
}

#[test]
fn text_views_count_units_and_keep_empty_distinct_from_absent() {
    struct Text(Ptr32<u8>, u32);
    impl From<(Ptr32<u8>, u32)> for Text {
        fn from((ptr, len): (Ptr32<u8>, u32)) -> Self {
            Self(ptr, len)
        }
    }
    with_low_page(|arena| {
        let utf8 = arena.str("文🌟").unwrap();
        let Text(ptr, len) = utf8.view();
        assert_eq!(len, 7);
        assert_eq!(ptr.as_ptr().cast_const(), utf8.as_ptr());
        assert_eq!(&*utf8, "文🌟".as_bytes());
        let narrow = arena.cstr("文🌟").unwrap();
        let wide = arena.wstr_z("文🌟").unwrap();
        assert_eq!(&*wide, &[0x6587, 0xd83c, 0xdf1f]);
        let (p, n): (Ptr32<u16>, u32) = wide.view();
        assert_eq!(n, 3);
        // SAFETY: both terminated owners reserve an extra initialized unit.
        unsafe {
            assert_eq!(*p.as_ptr().add(n as usize), 0);
            assert_eq!(*narrow.as_ptr32().as_ptr().add(narrow.len()), 0);
        }
        assert_eq!(
            arena.cstr("a\0b").err(),
            Some(winelib_error::Error::InteriorNul)
        );
        assert_eq!(
            arena.wstr_z("x\0").err(),
            Some(winelib_error::Error::InteriorNul)
        );
        assert_eq!(&*arena.str("\0").unwrap(), &[0]);
        assert_eq!(&*arena.wstr("x\0").unwrap(), &[120, 0]);
        let empty = arena.str("").unwrap();
        let empty_z = arena.wstr_z("").unwrap();
        let Text(ptr, len) = empty.view();
        assert!(!ptr.is_null() && len == 0);
        assert!(empty_z.is_empty() && !empty_z.as_ptr32().is_null());
        assert_ne!(empty_z.as_ptr32().addr(), ptr.addr());
        // SAFETY: the allocation still contains the terminator for an empty string.
        assert_eq!(unsafe { *empty_z.as_ptr32().as_ptr() }, 0);
    });
}

#[test]
fn partial_default_initialization_drops_only_the_live_prefix() {
    thread_local! { static LIVE: Cell<u32> = const { Cell::new(0) }; }
    struct Item(u8);
    impl Default for Item {
        fn default() -> Self {
            assert!(LIVE.get() < 2, "third initializer fails");
            LIVE.set(LIVE.get() + 1);
            Self(9)
        }
    }
    impl Drop for Item {
        fn drop(&mut self) {
            assert_eq!(self.0, 9);
            LIVE.set(LIVE.get() - 1);
        }
    }
    with_low_page(|arena| {
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = arena.alloc_slice::<Item>(3);
        }));
        assert!(panic.is_err());
        assert_eq!(LIVE.get(), 0);
        drop(arena.alloc_slice::<Item>(2).unwrap());
        assert_eq!(LIVE.get(), 0);
        assert!(arena.alloc_slice::<u8>(4096).is_ok());
    });
}
