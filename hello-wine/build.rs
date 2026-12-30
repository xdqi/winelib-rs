fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    winelib_bindgen::builder()
        .filters(["GetCurrentThreadId", "GetSystemTime", "lstrlenA"])
        .write();
}
