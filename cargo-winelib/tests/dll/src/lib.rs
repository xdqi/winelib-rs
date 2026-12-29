#[forbid(dead_code)]
mod sample {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}
#[allow(dead_code)]
mod strict {
    include!(concat!(env!("OUT_DIR"), "/strict.rs"));
}

#[allow(non_snake_case, clippy::upper_case_acronyms)]
mod windows {
    include!(concat!(env!("OUT_DIR"), "/windows.rs"));
}

use core::ffi::c_void;
use sample::{Row, Sample, Text};
use winelib::{Error, Win32Error};

#[winelib::callback]
unsafe fn observe(cookie: *mut c_void, row: *const Row) -> i32 {
    unsafe {
        *cookie.cast::<u32>() += 1;
        (*row).tag as i32 + (*row).name.len as i32
    }
}

#[no_mangle]
pub extern "C" fn main(_: i32, _: *mut *mut core::ffi::c_char) -> i32 {
    std::panic::catch_unwind(|| unsafe {
        let path = r"Z:\app\sample_provider.dll";
        let name: Vec<_> = "sample_provider.dll\0".encode_utf16().collect();
        let loaded = || !windows::GetModuleHandleW(name.as_ptr()).is_null();
        assert!(!loaded());
        assert!(matches!(
            strict::Strict::load(path),
            Err(Error::MissingExport {
                name: "scale_v2",
                code: Win32Error(127)
            })
        ));
        assert!(!loaded());
        assert!(matches!(
            Sample::load(r"Z:\app\not-present.dll"),
            Err(Error::Module(Win32Error(126)))
        ));
        assert!(matches!(
            Sample::load("invalid\0path"),
            Err(Error::InvalidPath)
        ));
        let api = Sample::load(path).unwrap();
        assert!(loaded());
        assert!(api.has_scale_v1());
        assert!(!api.has_scale_v2());
        assert_eq!(api.scale_v2(2, 3), None);
        assert_eq!(
            api.scale_v1(0x4000_0000_0000_0001, 3),
            Some(0xc000_0000_0000_0003u64 as i64)
        );
        #[allow(clippy::needless_update)]
        let row = Row {
            tag: 9,
            score: 1.5,
            name: Text {
                data: b"abc".as_ptr(),
                len: 3,
            },
            ..Row::default()
        };
        assert_eq!(api.visit_v1(&row, None, core::ptr::null_mut()), 17);
        let mut calls = 0u32;
        assert_eq!(
            api.visit_v1(&row, Some(observe), (&raw mut calls).cast()),
            13
        );
        assert_eq!(calls, 1);
        drop(api);
        assert!(!loaded());
        let resident = Sample::load_resident(path).unwrap();
        assert_eq!(resident.scale_v1(14, 3), Some(42));
        drop(resident);
        assert!(loaded());
        let other: Vec<_> = "sample_strict.dll\0".encode_utf16().collect();
        assert!(windows::GetModuleHandleW(other.as_ptr()).is_null());
        assert!(matches!(
            strict::Strict::load_resident(r"Z:\app\sample_strict.dll"),
            Err(Error::MissingExport {
                name: "scale_v2",
                code: Win32Error(127)
            })
        ));
        assert!(!windows::GetModuleHandleW(other.as_ptr()).is_null());
        println!("dynamic DLL checks passed ({}-bit)", usize::BITS);
        0
    })
    .unwrap_or(1)
}
