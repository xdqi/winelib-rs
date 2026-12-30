use winelib_bindgen::{builder, wow64_app};

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=contract.rs");
    println!("cargo::rustc-link-arg=-Wl,--wrap=KeUserModeCallback");
    wow64_app()
        .bindings(
            "win",
            builder().filters([
                "GetModuleHandleW",
                "GetLastError",
                "SetLastError",
                "GetCurrentThreadId",
                "GetCurrentProcessId",
                "GetCurrentProcess",
                "GetProcessId",
                "MulDiv",
                "VerSetConditionMask",
                "MultiByteToWideChar",
                "FileTimeToSystemTime",
                "SystemTimeToFileTime",
            ]),
        )
        .bindings(
            "dll",
            builder()
                .abi(include_str!("contract.rs"))
                .dynamic_library_name("Owner")
                .optional("missing")
                .optional("zero"),
        )
        .write();
}
