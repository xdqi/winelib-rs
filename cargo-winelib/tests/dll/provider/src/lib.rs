use core::ffi::c_void;
use sample_abi::{exports, Observe, Row};

const _: exports::scale_v1 = scale_v1;
const _: exports::visit_v1 = visit_v1;

#[no_mangle]
pub extern "system" fn scale_v1(value: u64, factor: u32) -> i64 {
    value.wrapping_mul(factor.into()) as i64
}

/// # Safety
/// The row and its name must be readable; the observer must accept the cookie.
#[no_mangle]
pub unsafe extern "system" fn visit_v1(
    row: *const Row,
    observer: Option<Observe>,
    cookie: *mut c_void,
) -> i32 {
    let row = unsafe { &*row };
    if row.tag != 9 || row.score != 1.5 || row.name.len != 3 || unsafe { *row.name.data } != b'a' {
        return -1;
    }
    match observer {
        Some(f) => unsafe { f(cookie, row) + 1 },
        None => 17,
    }
}
