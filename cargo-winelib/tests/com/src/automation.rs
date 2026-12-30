//! Use Wine's oleaut32 on both sides of a generated IErrorInfo call.
use super::{w, E_POINTER};
use std::ptr;
use w::com::{self, Implement, BSTR};

// Includes an embedded NUL and a non-BMP character. A terminated string or a
// count of Unicode scalars instead of UTF-16 units would lose part of it.
const DESCRIPTION: &[u16] = &[0x41, 0, 0xd83d, 0xde03];

#[winelib::implement(com::IErrorInfo)]
struct ErrorInfo;

impl com::IErrorInfo_Impl for ErrorInfo {
    unsafe fn GetGUID(&self, out: *mut w::GUID) -> i32 {
        if out.is_null() {
            return E_POINTER;
        }
        *out = w::GUID::default();
        0
    }
    fn GetDescription(&self) -> com::Result<BSTR> {
        unsafe { BSTR::from_wide(DESCRIPTION) }
    }
    fn GetSource(&self) -> com::Result<BSTR> {
        unsafe { BSTR::from_wide(&[]) }
    }
    fn GetHelpFile(&self) -> com::Result<BSTR> {
        Ok(unsafe { BSTR::from_raw(ptr::null_mut()) })
    }
    unsafe fn GetHelpContext(&self, out: *mut u32) -> i32 {
        if out.is_null() {
            return E_POINTER;
        }
        *out = 0;
        0
    }
}

pub(super) unsafe fn check() {
    let object = ErrorInfo.into_com().unwrap();
    let info = object.cast::<com::IErrorInfo>().unwrap();
    let description = info.GetDescription().unwrap();
    let empty = info.GetSource().unwrap();
    let null = info.GetHelpFile().unwrap();
    // All three outputs are owned independently of the producing object.
    drop(info);
    drop(object);
    assert_eq!(description.as_wide(), DESCRIPTION);
    assert_eq!(
        w::SysStringByteLen(description.as_wide().as_ptr().cast_mut()),
        8
    );
    assert!(empty.is_empty() && null.is_empty());
    assert!(null.into_raw().is_null());
    let allocated = empty.into_raw();
    assert!(!allocated.is_null());
    w::SysFreeString(allocated.cast());
    drop(description); // Exercise the generated owner's SysFreeString path too.
}
