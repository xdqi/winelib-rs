//! Offline test of generated x64 slots. No Wine entry; stub only the runtime hooks.
#![allow(
    dead_code,
    non_snake_case,
    non_camel_case_types,
    non_upper_case_globals
)]
extern crate self as winelib;
pub const fn matches_selection(target: &str, memory: &str) -> bool {
    target.len() == 6 && memory.len() == 6
}
pub mod thread {
    pub fn require() {}
    pub fn require_native() {}
}
pub mod native {
    pub fn new<T>(v: T) -> Result<Box<T>, ()> {
        Ok(Box::new(v))
    }
}
mod w {
    include!("bindings.rs");
}
use std::{cell::Cell, ffi::c_void};
use w::com::{IObjectArray, IUnknown, Interface};

#[repr(C)]
struct Object {
    vt: *const w::IObjectArray_Vtbl,
    refs: Cell<u32>,
    status: Cell<i32>,
}
unsafe extern "win64" fn add(p: *mut c_void) -> u32 {
    let refs = &(*p.cast::<Object>()).refs;
    refs.set(refs.get() + 1);
    refs.get()
}
unsafe extern "win64" fn release(p: *mut c_void) -> u32 {
    let refs = &(*p.cast::<Object>()).refs;
    refs.set(refs.get() - 1);
    refs.get()
}
unsafe extern "win64" fn query(p: *mut c_void, iid: *const w::GUID, out: *mut *mut c_void) -> i32 {
    assert!((*out).is_null());
    assert_eq!((*iid).data1, 0x92ca9dcd);
    if (*p.cast::<Object>()).status.get() == 0 {
        add(p);
        *out = p;
    }
    0 // Includes a deliberately broken S_OK + null result.
}
unsafe extern "win64" fn count(p: *mut c_void, out: *mut u32) -> i32 {
    let status = (*p.cast::<Object>()).status.get();
    if status == 2 {
        return 0; // Broken provider: S_OK without writing the scalar.
    }
    *out = 37;
    status
}
unsafe extern "win64" fn get_at(
    _: *mut c_void,
    _: u32,
    _: *const w::GUID,
    _: *mut *mut c_void,
) -> i32 {
    0x80004001u32 as i32
}

fn main() {
    let vt = w::IObjectArray_Vtbl {
        base__: w::IUnknown_Vtbl {
            QueryInterface: query,
            AddRef: add,
            Release: release,
        },
        GetCount: count,
        GetAt: get_at,
    };
    let obj = Object {
        vt: &vt,
        refs: Cell::new(1),
        status: Cell::new(0),
    };
    unsafe {
        let raw = std::ptr::from_ref(&obj).cast_mut().cast();
        let owner = IUnknown::from_raw(raw).unwrap();
        assert_eq!(obj.refs.get(), 1);
        let list = owner.cast::<IObjectArray>().unwrap();
        assert_eq!(list.GetCount(), Ok(37));
        let retained = list.clone();
        assert_eq!(obj.refs.get(), 3);
        drop(list);
        obj.status.set(2);
        assert_eq!(retained.GetCount(), Ok(u32::MAX)); // Not a plausible zero.
        for hr in [1, 0x80004005u32 as i32] {
            obj.status.set(hr);
            assert_eq!(retained.GetCount(), Err(hr));
            assert_eq!(
                owner.cast::<IObjectArray>().err(),
                Some(0x80004003u32 as i32)
            );
            assert_eq!(obj.refs.get(), 2);
        }
        assert!(IUnknown::from_borrowed(std::ptr::null_mut()).is_err());
    }
    assert_eq!(obj.refs.get(), 0);
}

#[cfg(reject_threads)]
fn transfer() {
    fn send<T: Send>() {}
    fn sync<T: Sync>() {}
    send::<IObjectArray>();
    sync::<IUnknown>();
}
