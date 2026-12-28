use std::os::unix::net::UnixDatagram;

#[allow(dead_code, non_snake_case, non_camel_case_types)]
mod windows {
    include!(env!("WINELIB_BINDINGS"));
}

use std::sync::atomic::{AtomicUsize, Ordering};
static LOCALES: AtomicUsize = AtomicUsize::new(0);

#[cfg(target_arch = "x86")]
unsafe extern "stdcall" fn locale(_: *mut u16) -> i32 {
    LOCALES.fetch_add(1, Ordering::Relaxed);
    1
}

#[cfg(target_arch = "x86_64")]
unsafe extern "win64" fn locale(_: *mut u16) -> i32 {
    LOCALES.fetch_add(1, Ordering::Relaxed);
    1
}

fn check_unix() {
    let socket = UnixDatagram::unbound().unwrap();
    assert!(socket.local_addr().unwrap().is_unnamed());
}

#[no_mangle]
pub extern "C" fn main(_: i32, _: *mut *mut std::ffi::c_char) -> i32 {
    std::panic::catch_unwind(|| {
        check_unix();
        // SAFETY: on Wine's entry thread; the WSADATA buffer and socket are
        // valid through the corresponding Winsock calls. No traffic is sent.
        unsafe {
            assert!(!windows::GetCommandLineA().is_null());
            assert_ne!(windows::EnumSystemLocalesW(Some(locale), 1), 0);
            assert!(LOCALES.load(Ordering::Relaxed) > 0);
            // An invalid HWND must return zero on both sides of the alias.
            assert_eq!(windows::GetWindowLongPtrW(std::ptr::null_mut(), -16), 0);
            const AF_INET: i32 = 2;
            const SOCK_DGRAM: i32 = 2;
            const WSANOTINITIALISED: i32 = 10093;
            let before = windows::socket(AF_INET, SOCK_DGRAM, 0);
            let err = windows::WSAGetLastError();
            assert_eq!(before, usize::MAX);
            assert_eq!(err, WSANOTINITIALISED);
            let mut data = windows::WSADATA::default();
            assert_eq!(windows::WSAStartup(0x0202, &mut data), 0);
            let handle = windows::socket(AF_INET, SOCK_DGRAM, 0);
            assert_ne!(handle, usize::MAX);
            check_unix();
            assert_eq!(windows::closesocket(handle), 0);
            assert_eq!(windows::WSACleanup(), 0);
        }
        check_unix();
        println!("socket checks passed ({}-bit)", usize::BITS);
        0
    })
    .unwrap_or(1)
}
