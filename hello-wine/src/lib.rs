#[allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]
mod windows {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}
#[no_mangle]
pub extern "C" fn main(_: i32, _: *mut *mut std::ffi::c_char) -> i32 {
    std::panic::catch_unwind(|| {
        let mut time = windows::SYSTEMTIME::default();
        let tid = unsafe {
            windows::GetSystemTime(&mut time);
            windows::GetCurrentThreadId()
        };
        assert!(time.wYear > 2000 && tid != 0);
        println!(
            "hello-wine: linux-pid={} wine-tid={tid} utc-year={}",
            std::process::id(),
            time.wYear
        );
        0
    })
    .unwrap_or(1)
}
