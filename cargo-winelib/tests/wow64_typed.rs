//! Check the guest address and ownership contracts without loading Wine.
#![cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]

#[allow(dead_code)]
mod guest {
    fn guest_range() -> (usize, usize) {
        (1, u32::MAX as usize)
    }
    include!("../../winelib/src/wow64/ptr32.rs");
    include!("../../winelib/src/wow64/standalone_ptr.rs");
}
#[allow(dead_code)]
#[path = "../../winelib/src/error.rs"]
mod winelib_error;

use guest::Ptr32;
use std::{
    mem::{align_of, size_of},
    ptr,
};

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
