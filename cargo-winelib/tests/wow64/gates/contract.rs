// Independent MinGW provider. The HANDLE alias is intentionally pointer-shaped.
pub type HANDLE = *mut core::ffi::c_void;
pub type Hook = unsafe extern "system" fn(HANDLE, *const u8) -> HANDLE;
pub type Notify = unsafe extern "system" fn();
pub type Data = unsafe extern "system" fn() -> *const u8;
#[repr(C)]
pub struct Pair {
    pub token: HANDLE,
    pub bytes: [*const u8; 2],
    pub hooks: [Option<Hook>; 2],
}
pub type Check = unsafe extern "system" fn(*mut Pair, *mut *const u8) -> u32;
pub type Run = unsafe extern "system" fn(Notify);
pub type Get = unsafe extern "system" fn() -> u32;
pub type ReturnData = unsafe extern "system" fn(Data);
pub type Nested = unsafe extern "system" fn(u32) -> u32;
pub type RoundTrip = unsafe extern "system" fn(*mut u8, usize, u32, Nested) -> u32;
pub type TestNative = unsafe extern "system" fn(u32, u64, u64, *mut core::ffi::c_void) -> i32;
pub mod exports {
    pub use super::Check as check_pair;
    pub use super::Get as zero;
    pub use super::Get as missing;
    pub use super::ReturnData as return_data;
    pub use super::RoundTrip as round_trip;
    pub use super::Run as run_hook;
    pub use super::TestNative as test_native;
}
