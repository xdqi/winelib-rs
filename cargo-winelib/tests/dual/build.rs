fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let mut sys = winelib_bindgen::builder();
    sys.filters([
        "GetCurrentProcessId",
        "GetCurrentThreadId",
        "GetCurrentProcess",
        "GetLastError",
        "SetLastError",
        "MulDiv",
        "CoInitializeEx",
        "CoUninitialize",
        "CreateStreamOnHGlobal",
        "SysStringByteLen",
    ])
    .marshal(&[
        "GetModuleHandleW",
        "GetModuleFileNameW",
        "GetExitCodeProcess",
        "GetExitCodeThread",
        "GetFileAttributesW",
        "GetWindowThreadProcessId",
        "GetCurrentDirectoryW",
        "GetUserDefaultLocaleName",
        "StrCmpW",
        "StrCmpIW",
        "UrlIsW",
        "MessageBoxW",
        "HashData",
    ])
    .com("objectarray.h", "IObjectArray", |i| {
        i.s_ok(&["GetCount"]).raw(&["GetAt"]).implement()
    })
    .com("objectarray.h", "IObjectCollection", |i| {
        i.s_ok(&["AddFromArray", "GetCount"]).implement()
    })
    .com("objidl.h", "IPersist", |i| {
        i.raw(&["GetClassID"]).implement()
    })
    .com("objidl.h", "ISequentialStream", |i| i.raw(&["Write"]))
    .com("objidl.h", "IStream", |i| i)
    .com("oaidl.h", "IErrorInfo", |i| {
        i.s_ok_owned(&["GetDescription", "GetSource", "GetHelpFile"])
            .implement()
    });

    let mut sample = winelib_bindgen::builder();
    sample
        .abi(sample_abi::ABI)
        .dynamic_library_name("Sample")
        .optional("scale_v1")
        .optional("scale_v2");

    winelib_bindgen::app()
        .bindings("sys", &sys)
        .bindings("sample", &sample)
        .win64_bindings(
            "side",
            winelib_bindgen::builder().filter("GetCurrentProcessId"),
        )
        .win32_bindings("side", winelib_bindgen::builder().filter("GetTickCount"))
        .aarch64_bindings(
            "side",
            winelib_bindgen::builder().filter("GetCurrentThreadId"),
        )
        .write();
}
