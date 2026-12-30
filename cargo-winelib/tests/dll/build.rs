use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    winelib_bindgen::builder()
        .abi(sample_abi::ABI)
        .dynamic_library_name("Sample")
        .optional("scale_v1")
        .optional("scale_v2")
        .write();

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    winelib_bindgen::builder()
        .filters([
            "LoadLibraryW",
            "GetModuleHandleW",
            "FreeLibrary",
            "GetCurrentProcessId",
            "GetCurrentThreadId",
            "GetCurrentThreadStackLimits",
            "TlsAlloc",
            "TlsSetValue",
            "TlsGetValue",
            "TlsFree",
            "OpenThread",
            "WaitForSingleObject",
            "CloseHandle",
            "GetLastError",
            "SetLastError",
        ])
        .output(out.join("windows.rs"))
        .write();
    winelib_bindgen::builder()
        .abi(sample_abi::ABI)
        .dynamic_library_name("Strict")
        .filter("scale_v2")
        .output(out.join("strict.rs"))
        .write();
    // Loading policy belongs to the consumer, not to the Windows ABI.
    assert_eq!(
        std::fs::read(out.join("bindings.winmd")).unwrap(),
        std::fs::read(out.join("strict.winmd")).unwrap(),
    );
}
