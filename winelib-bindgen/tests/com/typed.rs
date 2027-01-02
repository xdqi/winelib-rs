//! Offline win64 control. Stand in for Automation to count transfers and frees.
extern crate self as winelib;
pub use runtime::{abi, callback, fatal, implement, matches_selection, native, native_callback};
pub mod thread {
    pub fn require() {}
    pub fn require_native() {}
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
use std::{cell::Cell, ffi::c_void, ptr};
use w::com::{self, Implement, Interface, BSTR};
type Raw = *mut c_void;
const FAIL: i32 = 0x80004005u32 as i32;
thread_local! {
    static LIVE: Cell<*const u16> = const { Cell::new(ptr::null()) };
    static FREES: Cell<u32> = const { Cell::new(0) };
}
#[export_name = "__winelib_oleaut32$SysAllocStringLen"]
unsafe extern "win64" fn alloc(p: *const u16, len: u32) -> *const u16 {
    assert!(p.is_null());
    if len != 3 {
        return ptr::null();
    }
    let allocated = Box::into_raw(Box::new([0u16; 4])).cast::<u16>();
    assert!(LIVE.replace(allocated).is_null());
    allocated
}
#[export_name = "__winelib_oleaut32$SysStringLen"]
unsafe extern "win64" fn length(p: *const u16) -> u32 {
    assert!(!p.is_null() && p == LIVE.get());
    3
}
#[export_name = "__winelib_oleaut32$SysFreeString"]
unsafe extern "win64" fn free(p: *const u16) {
    assert!(!p.is_null());
    assert_eq!(LIVE.replace(ptr::null()), p);
    drop(Box::from_raw(p.cast_mut().cast::<[u16; 4]>()));
    FREES.set(FREES.get() + 1);
}

#[winelib::implement(com::ITfUIElement)]
struct Label(Cell<i32>);
impl com::ITfUIElement_Impl for Label {
    fn GetDescription(&self) -> com::Result<BSTR> {
        match self.0.get() {
            0 => unsafe { BSTR::from_wide(&[65, 0, 66]) },
            2 => unsafe { Ok(BSTR::from_raw(ptr::null_mut())) },
            hr => Err(hr),
        }
    }
    unsafe fn GetGUID(&self, _: *mut w::GUID) -> i32 {
        FAIL
    }
    fn Show(&self, show: bool) -> com::Result<()> {
        self.0.set(if show { -1 } else { 0 });
        Ok(())
    }
    fn IsShown(&self) -> com::Result<i32> {
        Ok(self.0.get())
    }
}

// An independent provider can write provisional results and still fail.
unsafe extern "win64" fn begin(_: Raw, elem: Raw, show: *mut i32, id: *mut u32) -> i32 {
    assert!(elem.is_null());
    assert_eq!(*show, -1);
    *show = 0;
    *id = 10;
    1
}
unsafe extern "win64" fn get(_: Raw, _: u32, out: *mut Raw) -> i32 {
    assert!((*out).is_null());
    0 // Broken S_OK without a result.
}
unsafe extern "win64" fn status(_: Raw, _: u32) -> i32 {
    FAIL
}
unsafe extern "win64" fn enumerate(_: Raw, _: *mut Raw) -> i32 {
    FAIL
}
unsafe extern "win64" fn query(_: Raw, _: *const w::GUID, _: *mut Raw) -> i32 {
    FAIL
}
unsafe extern "win64" fn unused(_: Raw) -> u32 {
    unreachable!()
}
unsafe extern "win64" fn release(_: Raw) -> u32 {
    0
}
fn main() {
    let table = w::ITfUIElementMgr_Vtbl {
        base__: w::IUnknown_Vtbl {
            QueryInterface: query,
            AddRef: unused,
            Release: release,
        },
        BeginUIElement: begin,
        GetUIElement: get,
        UpdateUIElement: status,
        EndUIElement: status,
        EnumUIElements: enumerate,
    };
    let face = ptr::from_ref(&table);
    unsafe {
        let mgr = com::ITfUIElementMgr::from_raw(ptr::from_ref(&face).cast_mut().cast()).unwrap();
        let mut show = -1;
        assert_eq!(mgr.BeginUIElement(None, &mut show), Err(1));
        assert_eq!(show, -1);
        assert_eq!(mgr.GetUIElement(0).err(), Some(0x80004003u32 as i32));
        assert_eq!(mgr.EndUIElement(0), Err(FAIL));
        assert_eq!(BSTR::from_wide(&[0]).err(), Some(0x8007000eu32 as i32));
        let root = Label(Cell::new(0)).into_com().unwrap();
        let element = root.cast::<com::ITfUIElement>().unwrap();
        element.Show(true).unwrap();
        assert_eq!(element.IsShown().unwrap(), -1);
        element.Show(false).unwrap();
        assert_eq!(element.IsShown().unwrap(), 0);
        let bstr = element.GetDescription().unwrap();
        assert_eq!(bstr.as_wide(), &[65, 0, 66]);
        assert_eq!(FREES.get(), 0);
        drop(bstr);
        assert_eq!(FREES.get(), 1);
        root.0.set(2);
        assert!(element.GetDescription().unwrap().as_wide().is_empty());
        for hr in [1, FAIL] {
            root.0.set(hr);
            assert_eq!(element.GetDescription().err(), Some(hr));
            let mut slot = element.as_raw();
            assert_eq!(
                w::ITfUIElement_GetDescription(element.as_raw(), &mut slot),
                hr
            );
            assert!(slot.is_null());
        }
        assert_eq!(FREES.get(), 1);
        assert!(LIVE.get().is_null());
    }
}
