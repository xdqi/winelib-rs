#[repr(C)]
#[derive(Default)]
pub struct Text {
    pub data: *const u8,
    pub len: usize,
}

#[repr(C)]
#[derive(Default)]
pub struct Row {
    pub tag: u32,
    pub score: f64,
    pub name: Text,
}

pub type Observe = unsafe extern "system" fn(*mut core::ffi::c_void, *const Row) -> i32;
pub type Visit =
    unsafe extern "system" fn(*const Row, Option<Observe>, *mut core::ffi::c_void) -> i32;
pub type Scale = unsafe extern "system" fn(u64, u32) -> i64;

pub mod exports {
    pub use super::Scale as scale_v1;
    pub use super::Scale as scale_v2;
    pub use super::Visit as visit_v1;
}
