#[allow(dead_code)]
mod build_selection;

fn main() {
    // Compile the complete platform capability set. Only the final application
    // consumes WINELIB_TARGET and WINELIB_MEMORY, never this shared rlib.
    let triple = std::env::var("TARGET").unwrap();
    let backend = (triple != "i686-unknown-linux-gnu").then_some("dual");
    let (target, memory) = build_selection::resolve(Some(&triple), backend, None)
        .unwrap_or_else(|e| panic!("winelib: {e}"));
    build_selection::emit(target, memory);
    println!("cargo::rustc-check-cfg=cfg(winelib_capabilities)");
    println!("cargo::rustc-cfg=winelib_capabilities");
    println!("cargo::rustc-check-cfg=cfg(winelib_nightly)");
    let version = std::process::Command::new(std::env::var_os("RUSTC").unwrap())
        .arg("--version")
        .output()
        .expect("rustc --version");
    assert!(version.status.success());
    println!("cargo::rustc-check-cfg=cfg(winelib_allocator_ext)");
    let version = String::from_utf8_lossy(&version.stdout);
    if (matches!(target, "wow64" | "dual") || memory == "mixed") && version.contains("-nightly") {
        println!("cargo::rustc-cfg=winelib_nightly");
        // Newer nightlies split off the still-unstable allocator extensions.
        if version
            .split('.')
            .nth(1)
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|v| v >= 100)
        {
            println!("cargo::rustc-cfg=winelib_allocator_ext");
        }
    }
}
