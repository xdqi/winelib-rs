mod build_selection;

fn main() {
    let (target, memory) = build_selection::configure();
    let marker = format!(
        r#"#[doc(hidden)] #[macro_export] macro_rules! __marker {{ () => {{ #[unsafe(no_mangle)] pub static __winelib_v3_{target}_{memory}: u8 = 1; }}; }}"#
    );
    std::fs::write(
        std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("marker.rs"),
        marker,
    )
    .unwrap();
    println!("cargo::rustc-env=WINELIB_BUILD_TARGET={target}");
    println!("cargo::rustc-env=WINELIB_BUILD_MEMORY={memory}");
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
