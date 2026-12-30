//! Drive real generated win64 callback entries from a local Rust caller.
extern crate self as winelib;
pub use runtime::{abi, callback, fatal, implement, matches_selection, native};
pub mod thread {
    pub fn require() {}
}
#[allow(
    dead_code,
    non_upper_case_globals,
    non_snake_case,
    non_camel_case_types
)]
mod w {
    include!("bindings.rs");
}
use std::{cell::Cell, ffi::c_void, rc::Rc};
use w::com::{self, Implement, Interface};

#[winelib::implement(com::IObjectArray)]
struct Collection {
    last: Cell<*mut c_void>,
    dropped: Rc<Cell<bool>>,
}
impl Drop for Collection {
    fn drop(&mut self) {
        assert!(!self.dropped.replace(true));
    }
}
impl com::IObjectArray_Impl for Collection {
    unsafe fn GetCount(&self, out: *mut u32) -> i32 {
        // Simulate reentrant final Release. The callback must retain the
        // implementation until this method has finished, but no longer.
        let last = self.last.replace(std::ptr::null_mut());
        if !last.is_null() {
            assert_eq!(w::IUnknown_Release(last), 0);
            assert!(!self.dropped.get());
        }
        *out = 37;
        0
    }
    #[cfg(not(missing_method))]
    unsafe fn GetAt(&self, _: u32, _: *const w::GUID, _: *mut *mut c_void) -> i32 {
        0x80004001u32 as i32
    }
}
fn main() {
    let dropped = Rc::new(Cell::new(false));
    unsafe {
        let host = Collection {
            last: Cell::default(),
            dropped: dropped.clone(),
        }
        .into_com()
        .unwrap();
        let array = host.cast::<com::IObjectArray>().unwrap();
        assert_eq!(array.GetCount(), Ok(37));
        assert_eq!(host.reference_count(), 2);
        assert_eq!(
            array.cast::<com::IObjectCollection>().err(),
            Some(0x80004002u32 as i32)
        );
        let raw = array.as_raw();
        assert_eq!(
            w::IUnknown_QueryInterface(raw, &com::IUnknown::IID, std::ptr::null_mut()),
            0x80004003u32 as i32
        );
        let mut slot = raw;
        assert_eq!(
            w::IUnknown_QueryInterface(raw, std::ptr::null(), &mut slot),
            0x80004003u32 as i32
        );
        assert!(slot.is_null());
        host.last.set(raw);
        std::mem::forget(array); // Transfer the last reference to the callback.
        drop(host);
        let mut out = 0;
        assert_eq!(w::IObjectArray_GetCount(raw, &mut out), 0);
        assert_eq!(out, 37);
        assert!(dropped.get());
    }
}
