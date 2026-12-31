//! Macro-only controls. hello-wow64 and the DLL fixture also use generated helpers.
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

mod binding {
    #[repr(C)]
    #[derive(Default)]
    pub struct Item {
        pub bytes: u16,
        pub value: u32,
        pub reserved: u16,
    }
    impl Item {
        pub fn __winelib_abi_bytes(n: u16) -> u16 {
            n
        }
        pub fn __winelib_abi_value(n: u32) -> u32 {
            n
        }
    }
    #[repr(C)]
    pub struct Outer {
        pub bytes: u8,
        pub item: Item,
        pub mark: u8,
    }
    impl Outer {
        pub fn __winelib_abi_bytes(n: u8) -> u8 {
            n
        }
        pub fn __winelib_abi_item(item: Item) -> Item {
            item
        }
        pub fn __winelib_abi_mark(mark: u8) -> u8 {
            mark
        }
    }
}
#[cfg(any(winelib_pointer_width = "32", winelib_pointer_width = "dual"))]
use binding as win32;
#[cfg(any(winelib_pointer_width = "64", winelib_pointer_width = "dual"))]
use binding as win64;

#[winelib::for_abi(win32, win64)]
pub fn make(count: &AtomicUsize, value: u32) -> api::Outer {
    type Alias = api::Item;
    winelib::abi!(api::Outer {
        mark: count.fetch_add(1, Relaxed) as u8,
        bytes: struct_size!(),
        item: Alias {
            bytes: struct_size!(),
            value,
            ..{
                assert_eq!(count.fetch_add(1, Relaxed), 1);
                Alias::default()
            }
        },
    })
}

#[winelib::for_abi(win64, win32)]
mod engine {
    pub fn check(item: api::Outer) {
        assert_eq!(item.bytes as usize, size_of::<api::Outer>());
        assert_eq!(item.item.bytes as usize, size_of::<api::Item>());
        assert_eq!((item.mark, item.item.value), (0, 42));
    }
}

#[test]
fn alias_order_shorthand_immediate_sizes_and_update_base() {
    #[cfg(any(winelib_pointer_width = "32", winelib_pointer_width = "dual"))]
    {
        let count = AtomicUsize::new(0);
        engine::win32::check(make::win32(&count, 42));
        assert_eq!(count.load(Relaxed), 2);
    }
    #[cfg(any(winelib_pointer_width = "64", winelib_pointer_width = "dual"))]
    {
        let count = AtomicUsize::new(0);
        engine::win64::check(make::win64(&count, 42));
        assert_eq!(count.load(Relaxed), 2);
    }
}

mod dual_bindings {
    use super::{AtomicUsize, Relaxed};

    mod narrow {
        pub type Word = u32;
        pub struct Record(pub Word, pub usize);
    }
    mod wide {
        pub type Word = u64;
        pub struct Record(pub Word, pub usize);
    }
    use narrow as win32;
    use wide as win64;

    // Replay one declaration set through the two proc macros winelib aliases
    // as for_abi, one per scope. This tests both bindings, not a dual runtime.
    macro_rules! fixture {
        ($scope:ident, $selector:ident) => {
            mod $scope {
                use super::*;
                use winelib_macros::$selector as for_abi;

                mod api {} // The selected alias must shadow this parent name.

                #[for_abi(win64, win32)]
                pub(super) fn make(value: api::Word) -> api::Record {
                    static CALLS: AtomicUsize = AtomicUsize::new(0);
                    api::Record(value, CALLS.fetch_add(1, Relaxed))
                }

                #[for_abi(win32, win64)]
                pub(super) mod engine {
                    use super::{AtomicUsize, Relaxed};

                    static RUNS: AtomicUsize = AtomicUsize::new(0);
                    pub fn run(record: api::Record) -> (api::Word, usize, usize) {
                        (record.0, record.1, RUNS.fetch_add(1, Relaxed))
                    }
                }
            }
        };
    }
    fixture!(app32, for_win32);
    fixture!(app64, for_win64);

    #[test]
    fn function_and_module_specializations_keep_independent_state() {
        let first = app32::make::win32(u32::MAX);
        let wide = app64::make::win64(1u64 << 40);
        let second = app32::make::win32(7);
        assert_eq!(app32::engine::win32::run(second), (7, 1, 0));
        assert_eq!(app64::engine::win64::run(wide), (1u64 << 40, 0, 0));
        assert_eq!(app32::engine::win32::run(first), (u32::MAX, 0, 1));
        assert_eq!(app64::engine::win64::run(app64::make::win64(8)), (8, 1, 1));
    }
}

#[test]
fn wide_literals_use_static_utf16_with_one_terminator() {
    let text = winelib::w!("\u{4e2d}\u{1f600}");
    unsafe {
        assert_eq!(
            std::slice::from_raw_parts(text, 4),
            &[0x4e2d, 0xd83d, 0xde00, 0]
        );
        assert_eq!(*winelib::w!(""), 0);
    }
}

#[cfg(any(winelib_target = "wow64", winelib_target = "dual"))]
#[test]
fn signed_integer_and_opaque_token_conversions_are_distinct() {
    use winelib::wow64::{Handle, Handle32};
    for bits in [
        0,
        1,
        0x8000_0000,
        0xb100_0000,
        u32::MAX - 2,
        u32::MAX - 1,
        u32::MAX,
    ] {
        let signed = bits as i32 as isize;
        assert_eq!(winelib::abi::<i32, _>(signed), bits as i32);
        assert_eq!(winelib::abi::<u32, _>(bits as usize), bits);
        for host in [bits as usize, signed as usize] {
            assert_eq!(winelib::abi::<Handle32, _>(Handle(host)).0, bits);
        }
    }
    assert!(winelib::ConstPtr32::<u8>::try_from_ptr(std::ptr::null())
        .unwrap()
        .is_null());
    // There is no live Wine limit in this process: no width-only fallback.
    assert!(
        winelib::ConstPtr32::<u8>::try_from_ptr(std::ptr::without_provenance(0x10000)).is_err()
    );
}
