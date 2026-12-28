fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    winelib_bindgen::builder()
        .filters([
            "socket",
            "closesocket",
            "WSAStartup",
            "WSAGetLastError",
            "WSACleanup",
            // The Wine CRT also imports this symbol.
            "GetCommandLineA",
            // Exercise a real callback and the pointer-width-specific user32 export.
            "EnumSystemLocalesW",
            "GetWindowLongPtrW",
        ])
        // An unused import must not capture the native getsockname.
        .filter("getsockname")
        .write();
}
