use std::{fs, process::Command};

// Exercise real WinMD metadata, not just synthesized link! syntax.
#[test]
fn filters_before_lowering_and_checks_the_selected_target() {
    let dir = std::env::temp_dir().join(format!("winelib-targets-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let list = dir.join("apis.txt");
    let generate = |target: Option<&str>, apis: &str| {
        fs::write(&list, apis).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_winelib-bindgen"));
        if let Some(target) = target {
            cmd.args(["--target", target]);
        }
        let result = cmd.arg(&list).arg(&dir).output().unwrap();
        if result.status.success() {
            Ok(fs::read_to_string(dir.join("winelib.rs")).unwrap())
        } else {
            Err(String::from_utf8(result.stderr).unwrap())
        }
    };
    let apis = "GetWindowLongPtrW\nSetWindowLongPtrW\nEnumSystemLocalesW\nWSAStartup";
    let x64 = generate(None, apis).unwrap();
    assert!(x64.contains("__winelib_user32$GetWindowLongPtrW"));
    assert!(x64.contains("__winelib_user32$SetWindowLongPtrW"));
    assert!(x64.contains("unsafe extern \"win64\" fn("));
    assert_eq!(x64.matches("pub struct WSADATA {").count(), 1);
    assert!(generate(None, "RtlFillMemoryUlong")
        .unwrap_err()
        .contains("missing RtlFillMemoryUlong"));

    let x86 = generate(Some("i386"), apis).unwrap();
    assert!(x86.contains("__winelib_user32$GetWindowLongW"));
    assert!(x86.contains("__winelib_user32$SetWindowLongW"));
    assert!(x86.contains("pub fn GetWindowLongPtrW("));
    assert!(x86.contains("unsafe extern \"stdcall\" fn("));
    assert!(!x86.contains("\"win64\""));
    assert_eq!(x86.matches("pub struct WSADATA {").count(), 1);
    assert!(
        generate(Some("i686-unknown-linux-gnu"), "RtlFillMemoryUlong")
            .unwrap()
            .contains("__winelib_ntdll$RtlFillMemoryUlong")
    );
    assert!(generate(Some("i386"), "RtlVirtualUnwind2")
        .unwrap_err()
        .contains("missing RtlVirtualUnwind2"));
    assert!(generate(Some("aarch64"), "GetSystemTime")
        .unwrap_err()
        .contains("unsupported target"));
    fs::remove_dir_all(dir).unwrap();
}
