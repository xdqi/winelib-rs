use std::{env, fs, process::Command};
use winelib_bindgen::{builder, Target};

// Reference sizes and offsets are from the 32-bit Windows C headers.
#[test]
#[ignore = "requires the i686-unknown-linux-gnu Rust standard library"]
fn i386_winmd_layout() {
    let dir = env::temp_dir().join(format!("winelib-layout-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    builder()
        .filters([
            "GetIfTable2",
            "QueryPerformanceCounter",
            "VariantInit",
            "GlobalMemoryStatusEx",
        ])
        .standalone()
        .target(Target::I386)
        .output(dir.join("bindings.rs"))
        .write();
    // A zero-length alignment field still participates in derive bounds.
    builder()
        .target(Target::I386)
        .standalone()
        .abi(
            r#"
            #[repr(C)]
            #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, ::core::hash::Hash)]
            pub struct Entry { pub tag: u32, pub value: u64 }
            pub type Read = unsafe extern "system" fn(*const Entry) -> u32;
            pub mod exports { pub use super::Read as read_v1; }
        "#,
        )
        .dynamic_library_name("Library")
        .output(dir.join("contract.rs"))
        .write();
    fs::write(
        dir.join("check.rs"),
        r#"
        #![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
        use core::mem::{align_of, offset_of, size_of};
        include!("bindings.rs");
        pub mod contract {
            // A caller's macro alias must not affect generated marker derives.
            pub use core::fmt::Debug as Hash;
            include!("contract.rs");
        }
        const _: () = assert!(offset_of!(contract::Entry, value) == 8);
        const _: () = assert!(size_of::<contract::Entry>() == 16);
        const _: () = assert!(offset_of!(MIB_IF_ROW2, TransmitLinkSpeed) == 1192);
        const _: () = assert!(size_of::<MIB_IF_ROW2>() == 1352);
        const _: () = assert!(align_of::<MIB_IF_ROW2>() == 8);
        const _: () = assert!(offset_of!(MIB_IF_TABLE2, Table) == 8);
        const _: () = assert!(size_of::<MIB_IF_TABLE2>() == 1360);
        const _: () = assert!(align_of::<LARGE_INTEGER>() == 8);
        const _: () = assert!(size_of::<LARGE_INTEGER>() == 8);
        const _: () = assert!(align_of::<MEMORYSTATUSEX>() == 8);
        const _: () = assert!(align_of::<VARIANT>() == 8);
        const _: () = assert!(size_of::<VARIANT>() == 16);

        // A packed parent must cap the field alignment without altering
        // the child's own layout or triggering rustc's E0588.
        #[repr(C, packed(2))]
        pub struct Packed { pub tag: u8, pub row: MIB_IF_ROW2 }
        const _: () = assert!(offset_of!(Packed, row) == 2);
        const _: () = assert!(size_of::<Packed>() == 1354);
    "#,
    )
    .unwrap();
    let result = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args([
            "--edition=2021",
            "--crate-type=lib",
            "--emit=metadata",
            "-Dwarnings",
            "--target",
            Target::I386.triple(),
        ])
        .arg(dir.join("check.rs"))
        .arg("--out-dir")
        .arg(&dir)
        .output()
        .unwrap();
    fs::remove_dir_all(&dir).unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}
