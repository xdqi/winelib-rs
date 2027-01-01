use std::{env, fs, process::Command};
use winelib_bindgen::{builder, Target};

#[test]
fn compile_win32_data_on_linux_x64() {
    let dir = env::temp_dir().join(format!("guest-layout-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let out = dir.join("bindings.rs");
    fs::write(out.with_extension("imports.txt"), "-lkernel32\n").unwrap();
    let mut bindings = builder();
    bindings
        .guest32()
        .target(Target::X86_64)
        .output(&out)
        .filter("Windows.Win32.BLOB")
        .filters([
            "FileTimeToSystemTime",
            "UNICODE_STRING",
            "GetSystemInfo",
            "RegisterClassW",
            "ReadFile",
            "WSAStartup",
            "GetOpenFileNameW",
            "VariantInit",
            "LARGE_INTEGER",
            "GetStartupInfoW",
            "GetThreadContext",
            "GetIfTable2",
            "RtlFillMemoryUlong",
        ]);
    assert!(bindings.write());
    assert!(!bindings.write());
    let code = fs::read_to_string(&out).unwrap();
    assert_eq!(code.matches("pub struct WSADATA {").count(), 1);
    assert!(!code.contains("extern \"") && !code.contains("windows_link::link"));
    assert!(!code.contains("__winelib_align_") && !code.contains("__winelib_kernel32$"));
    assert_eq!(
        fs::read_to_string(out.with_extension("imports.txt")).unwrap(),
        ""
    );

    // Checked independently against the i686 MinGW SDK headers. These are
    // PE32 offsets, even though rustc itself targets the host x86-64 ABI.
    fs::write(
        dir.join("check.rs"),
        r#"
        #![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
        use core::mem::{align_of, offset_of, size_of};
        include!("bindings.rs");
        macro_rules! layout {
            ($t:ty, $size:expr, $align:expr $(, $field:ident = $off:expr)*) => {
                const _: () = {
                    assert!(size_of::<$t>() == $size);
                    assert!(align_of::<$t>() == $align);
                    $(assert!(offset_of!($t, $field) == $off);)*
                };
            }
        }
        layout!(usize, 8, 8);
        layout!(Ptr32<u64>, 4, 4);
        layout!(SYSTEMTIME, 16, 2, wMilliseconds = 14);
        layout!(BLOB, 8, 4, pBlobData = 4);
        layout!(UNICODE_STRING, 8, 4, Buffer = 4);
        layout!(SYSTEM_INFO, 36, 4, dwActiveProcessorMask = 16, wProcessorRevision = 34);
        layout!(WNDCLASSW, 40, 4, lpfnWndProc = 4, lpszClassName = 36);
        layout!(OVERLAPPED, 20, 4, hEvent = 16);
        layout!(WSADATA, 400, 4, szDescription = 4, lpVendorInfo = 396);
        layout!(OPENFILENAMEW, 88, 1, lpfnHook = 68);
        layout!(VARIANT, 16, 8);
        layout!(LARGE_INTEGER, 8, 8);
        layout!(STARTUPINFOW, 68, 4, hStdError = 64);
        layout!(CONTEXT, 716, 4, Eip = 184);
        layout!(MIB_IF_ROW2, 1352, 8, TransmitLinkSpeed = 1192);
        layout!(MIB_IF_TABLE2, 1360, 8, Table = 8);
        pub fn field_types(v: tagVARIANT_0_0_0) {
            let _: Ptr32<Ptr32<core::ffi::c_void>> = unsafe { v.ppunkVal };
            let _: Ptr32<u16> = UNICODE_STRING::default().Buffer;
            let _: Ptr32<u8> = BLOB::default().pBlobData;
            let _: Ptr32<core::ffi::c_void> = OVERLAPPED::default().hEvent;
            let _: WNDPROC = 0u32;
            let _: LPARAM = -1i32;
            let _: WPARAM = u32::MAX;
        }
    "#,
    )
    .unwrap();
    let result = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args([
            "--edition=2021",
            "--crate-type=lib",
            "--emit=metadata",
            "-Dwarnings",
            "--target",
            if cfg!(target_os = "macos") {
                "x86_64-apple-darwin"
            } else {
                Target::X86_64.triple()
            },
        ])
        .arg(dir.join("check.rs"))
        .arg("--out-dir")
        .arg(&dir)
        .output()
        .unwrap();
    fs::remove_dir_all(dir).unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn cli_keeps_guest_selection_separate_from_native_imports() {
    let dir = env::temp_dir().join(format!("guest-cli-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let out = dir.join("types.rs");
    let run = |options: &[&str], name: &str| {
        Command::new(env!("CARGO_BIN_EXE_winelib-bindgen"))
            .args(options)
            .arg("--out")
            .arg(&out)
            .arg(name)
            .output()
            .unwrap()
    };
    let ok = run(&["--guest32"], "WSADATA");
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let code = fs::read_to_string(&out).unwrap();
    assert!(code.contains("pub lpVendorInfo: Ptr32<i8>"));
    for (flags, name, message) in [
        (
            &["--guest32", "--target", "i386"][..],
            "WSADATA",
            "64-bit consumer",
        ),
        (
            &["--guest32"][..],
            "RtlVirtualUnwind2",
            "missing RtlVirtualUnwind2",
        ),
        (&[][..], "WSADATA", "missing WSADATA"),
    ] {
        let result = run(flags, name);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains(message));
        assert_eq!(fs::read_to_string(&out).unwrap(), code);
    }
    fs::remove_dir_all(dir).unwrap();
}
