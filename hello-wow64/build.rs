use winelib_bindgen::{builder, wow64_app};

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    wow64_app()
        .bindings(
            "windows",
            builder().filters(["GetCurrentThreadId", "MulDiv"]),
        )
        .bindings(
            "sample",
            builder()
                .abi(sample_abi::ABI)
                .dynamic_library_name("Sample")
                .optional("scale_v2"),
        )
        .write();
}
