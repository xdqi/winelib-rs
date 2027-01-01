use std::{fs, process::Command};

// Exercise real WinMD metadata, not just synthesized link! syntax.
#[test]
fn filters_before_lowering_and_checks_the_selected_target() {
    let dir = std::env::temp_dir().join(format!("winelib-targets-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let output = dir.join("bindings.rs");
    let generate = |target: Option<&str>, apis: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_winelib-bindgen"));
        if let Some(target) = target {
            cmd.args(["--target", target]);
        }
        let result = cmd
            .arg("--out")
            .arg(&output)
            .args(apis.split_whitespace())
            .output()
            .unwrap();
        if result.status.success() {
            Ok(fs::read_to_string(&output).unwrap())
        } else {
            Err(String::from_utf8(result.stderr).unwrap())
        }
    };
    let apis = "GetWindowLongPtrW SetWindowLongPtrW EnumSystemLocalesW WSAStartup";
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
        .unwrap()
        .contains("__winelib_kernel32$GetSystemTime"));
    assert!(generate(Some("riscv64"), "GetSystemTime")
        .unwrap_err()
        .contains("unsupported target"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn builder_accumulates_filters_and_reports_changes() {
    let dir = std::env::temp_dir().join(format!("winelib-builder-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let output = dir.join("bindings.rs");
    let mut bindings = winelib_bindgen::builder();
    bindings
        .standalone()
        .target(winelib_bindgen::Target::X86_64)
        .output(&output)
        .filter("Windows.Win32.GetSystemTime")
        .filters(["GetCurrentThreadId", "GetCurrentThreadId"]);
    assert!(bindings.write());
    let generated = fs::read_to_string(&output).unwrap();
    assert!(generated.contains("pub fn GetSystemTime("));
    assert!(generated.contains("pub struct SYSTEMTIME {"));
    assert_eq!(generated.matches("pub fn GetCurrentThreadId(").count(), 1);
    assert!(!bindings.write());
    assert!(bindings.filter("GetTickCount").write());
    assert!(fs::read_to_string(output)
        .unwrap()
        .contains("pub fn GetTickCount("));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_rejects_unknown_and_duplicate_mode_flags() {
    for flags in [&["--unknown"][..], &["--guest32", "--guest32"]] {
        let result = Command::new(env!("CARGO_BIN_EXE_winelib-bindgen"))
            .args(flags)
            .arg("--out")
            .arg(std::env::temp_dir().join(format!("removed-mode-{}.rs", std::process::id())))
            .arg("MulDiv")
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && error.contains("usage:"),
            "{error}"
        );
        assert!(error.contains("--guest32") && !error.contains("--unknown"));
    }
}
