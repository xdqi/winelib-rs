//! Downstream surface: no nightly feature attributes and no Wine dependency.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use winelib::{native as mem, Error};

struct Inject;
thread_local! { static DENY: Cell<bool> = const { Cell::new(false) }; }

unsafe impl GlobalAlloc for Inject {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if DENY.get() {
            std::ptr::null_mut()
        } else {
            unsafe { System.alloc(layout) }
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOC: Inject = Inject;

#[test]
fn native_uses_the_selected_global_and_standard_types() {
    #[derive(Clone)]
    #[repr(align(256))]
    struct Aligned<'a>(&'a AtomicUsize);
    impl Drop for Aligned<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Relaxed);
        }
    }
    fn by_value(value: Box<Aligned<'_>>, values: Vec<Aligned<'_>>) {
        assert_eq!((&*value as *const Aligned<'_>).addr() % 256, 0);
        assert_eq!(values.as_ptr().addr() % 256, 0);
        assert_eq!(values.len(), 4);
    }
    let drops = AtomicUsize::new(0);
    let value: mem::Box<_> = mem::new(Aligned(&drops)).unwrap();
    let values: mem::Vec<_> = mem::vec![Aligned(&drops); 4].unwrap();
    by_value(value, values);
    assert_eq!(drops.load(Relaxed), 5);

    DENY.set(true);
    let value = std::hint::black_box(mem::new(Aligned(&drops)));
    let values = std::hint::black_box(mem::vec![Aligned(&drops); 3]);
    let wide = mem::wstr("");
    let bytes = mem::cstr("hello");
    let empty = mem::vec![Aligned(&drops); 0];
    let unit = mem::new(());
    DENY.set(false);
    assert!(matches!(value, Err(Error::AllocationFailed)));
    assert!(matches!(values, Err(Error::AllocationFailed)));
    assert!(matches!(wide, Err(Error::AllocationFailed)));
    assert!(matches!(bytes, Err(Error::AllocationFailed)));
    assert!(empty.unwrap().is_empty());
    assert!(unit.is_ok());
    assert_eq!(drops.load(Relaxed), 8);
    assert!(matches!(
        mem::vec![Aligned(&drops); usize::MAX],
        Err(Error::InvalidLayout)
    ));
    assert_eq!(drops.load(Relaxed), 9);
}

#[test]
fn repeat_evaluates_once_and_drops_partial_initialization() {
    struct Value<'a>(&'a Cell<usize>);
    impl Clone for Value<'_> {
        fn clone(&self) -> Self {
            if self.0.get() == 3 {
                panic!("injected clone failure");
            }
            self.0.set(self.0.get() + 1);
            Self(self.0)
        }
    }
    impl Drop for Value<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }
    let live = Cell::new(1);
    let mut counts = 0;
    let values = mem::vec![Value(&live); { counts += 1; 3 }].unwrap();
    assert_eq!((counts, live.get()), (1, 3));
    drop(values);
    assert_eq!(live.get(), 0);
    #[cfg(panic = "unwind")]
    {
        live.set(1);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = mem::vec![Value(&live); 4];
        }));
        assert!(result.is_err());
        assert_eq!(live.get(), 0);
    }
}

#[test]
fn strings_count_units_and_have_a_readable_terminator() {
    for text in ["", "abc", "\u{4e2d}\u{1f3b2}"] {
        let wide = mem::wstr(text).unwrap();
        let narrow = mem::cstr(text).unwrap();
        assert_eq!(wide.len(), text.encode_utf16().count());
        assert_eq!(narrow.len(), text.len());
        assert_eq!(wide.is_empty(), text.is_empty());
        assert_eq!(narrow.is_empty(), text.is_empty());
        // SAFETY: both owners include the terminator and outlive the reads.
        unsafe {
            let units = std::slice::from_raw_parts(wide.as_ptr(), wide.len() + 1);
            assert!(units.iter().copied().eq(text.encode_utf16().chain([0])));
            let bytes = std::slice::from_raw_parts(narrow.as_ptr(), narrow.len() + 1);
            assert!(bytes.iter().copied().eq(text.bytes().chain([0])));
        }
    }
    for text in ["\0", "a\0b", "z\0"] {
        assert!(matches!(mem::wstr(text), Err(Error::InteriorNul)));
        assert!(matches!(mem::cstr(text), Err(Error::InteriorNul)));
    }
}

#[test]
fn wide_params_borrow_or_prepare_before_calling() {
    let name = mem::wstr("A🦀").unwrap();
    DENY.set(true);
    let borrowed = mem::WideParam::from(&name).__with_ptr(|p| p == name.as_ptr());
    let null = mem::WideParam::from(None).__with_ptr(|p| p.is_null());
    let mut called = false;
    let failed = mem::WideParam::from("A🦀").__with_ptr(|_| called = true);
    let invalid = mem::WideParam::from("A\0B").__with_ptr(|_| called = true);
    DENY.set(false);
    assert_eq!(borrowed, Ok(true));
    assert_eq!(null, Ok(true));
    assert_eq!(failed, Err(Error::AllocationFailed));
    assert_eq!(invalid, Err(Error::InteriorNul));
    assert!(!called);
    mem::WideParam::from("A🦀")
        .__with_ptr(|p| {
            // SAFETY: the temporary contains three UTF-16 units and a terminator.
            assert_eq!(
                unsafe { std::slice::from_raw_parts(p, 4) },
                &[65, 0xd83e, 0xdd80, 0]
            );
        })
        .unwrap();
}

#[cfg(any(winelib_target = "wow64", winelib_target = "dual"))]
#[test]
fn explicit_owners_do_not_fall_back_before_startup() {
    use winelib::{wow64 as mem, Wow64Box, Wow64Vec};
    assert_eq!(mem::__with_bytes(&[], |_| ()), Err(Error::InvalidLayout));
    assert_eq!(
        mem::__with_bytes(&[1], |_| ()),
        Err(Error::AllocationFailed)
    );
    assert_eq!(
        mem::__with_optional_output::<u32, _>(None, |p| p.is_null()),
        Ok(true)
    );
    let mut output = [17u16, 21];
    let result = mem::__with_output(&mut output, |_| panic!("called before startup"));
    assert_eq!(result, Err::<(), _>(Error::AllocationFailed));
    assert_eq!(output, [17, 21]);
    let zero: Wow64Box<()> = mem::new(()).unwrap();
    let empty: Wow64Vec<u16> = mem::vec![0u16; 0].unwrap();
    fn accept(_: mem::Box<()>, _: mem::Vec<u16>) {}
    accept(zero, empty);
    assert!(matches!(mem::new(1u8), Err(Error::AllocationFailed)));
    assert!(matches!(mem::vec![1u8; 2], Err(Error::AllocationFailed)));
    assert!(matches!(mem::cstr(""), Err(Error::AllocationFailed)));
    assert!(matches!(mem::wstr(""), Err(Error::AllocationFailed)));
    assert!(matches!(mem::wstr("\0"), Err(Error::InteriorNul)));
}
