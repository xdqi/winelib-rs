//! Synchronous calls on the suspended Wine stack. The result is a borrowed guest frame.
use super::{stack, STATUS_UNSUCCESSFUL};
use std::{
    ffi::c_void,
    mem::{size_of, size_of_val},
    ptr,
};

// Wine 10's KeUserDispatchCallback is an inline wrapper around this Unix symbol.
const NT_USER_CALL_DISPATCH_CALLBACK: u32 = 0;

unsafe extern "C" {
    fn KeUserModeCallback(
        id: u32,
        args: *const c_void,
        len: u32,
        result: *mut *const c_void,
        result_len: *mut u32,
    ) -> i32;
}

// SAFETY: the caller must supply a valid callback frame and a matching,
// plain-data reply type. The guest result pointer expires on re-entry.
pub(super) unsafe fn invoke<R: Copy, T: ?Sized>(args: &T) -> Result<R, i32> {
    let len = u32::try_from(size_of_val(args)).map_err(|_| STATUS_UNSUCCESSFUL)?;
    let mut reply = None;
    let status = stack::on_wine(|| {
        let mut result = ptr::null();
        let mut result_len = 0;
        let status = KeUserModeCallback(
            NT_USER_CALL_DISPATCH_CALLBACK,
            ptr::from_ref(args).cast(),
            len,
            &mut result,
            &mut result_len,
        );
        if status != 0 {
            return status;
        }
        if result.is_null() || result_len as usize != size_of::<R>() {
            return STATUS_UNSUCCESSFUL;
        }
        reply = Some(result.cast::<R>().read_unaligned());
        0
    });
    if status != 0 {
        return Err(status);
    }
    reply.ok_or(STATUS_UNSUCCESSFUL)
}
