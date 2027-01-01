use std::{env, fs, path::Path, process::Command};
use winelib_bindgen::{builder, Target};

const SAMPLE: &str = include_str!("../../cargo-winelib/tests/dll/abi/src/contract.rs");

fn compile(dir: &Path, body: &str) {
    let check = dir.join("check.rs");
    fs::write(&check, body).unwrap();
    let mut cmd = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    cmd.args([
        "--edition=2021",
        "--crate-type=lib",
        "--emit=metadata",
        "-Dwarnings",
    ]);
    if cfg!(target_os = "macos") {
        cmd.args(["--target", "x86_64-apple-darwin"]);
    }
    let status = cmd.arg(check).arg("--out-dir").arg(dir).status().unwrap();
    assert!(status.success());
}

#[test]
fn native_load_policy_cannot_be_shadowed_by_the_api_name() {
    let dir = env::temp_dir().join(format!("winelib-bool-api-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    builder()
        .target(Target::X86_64)
        .standalone()
        .abi(SAMPLE)
        .dynamic_library_name("bool")
        .filter("scale_v1")
        .output(dir.join("api.rs"))
        .write();
    compile(
        &dir,
        r#"
        #![allow(non_camel_case_types)]
        include!("api.rs");
        const _: unsafe fn(&str) -> winelib_error::Result<bool> = bool::load_resident;
    "#,
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn private_native_load_helpers_do_not_reserve_export_names() {
    let dir = env::temp_dir().join(format!("winelib-load-exports-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let contract = r#"
        pub type Init = unsafe extern "system" fn();
        pub mod exports {
            pub use super::Init as __load;
            pub use super::Init as __load_;
        }
    "#;
    builder()
        .target(Target::X86_64)
        .standalone()
        .abi(contract)
        .dynamic_library_name("Library")
        .output(dir.join("native.rs"))
        .write();
    compile(
        &dir,
        r#"
        include!("native.rs");
        const _: unsafe fn(&Library) = Library::__load;
        const _: unsafe fn(&Library) = Library::__load_;
    "#,
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn one_source_selects_the_windows_abi_not_the_build_host() {
    let dir = env::temp_dir().join(format!("winelib-rust-abi-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let out = dir.join("api.rs");
    let mut native = builder();
    native
        .standalone()
        .abi(SAMPLE)
        .dynamic_library_name("Library")
        .output(&out)
        .filter("visit_v1")
        .filter("scale_v2")
        .optional("scale_v2");
    let mut metadata = Vec::new();
    for (target, abi) in [(Target::I386, "stdcall"), (Target::X86_64, "win64")] {
        native.target(target);
        assert!(native.write());
        assert!(!native.write());
        let bytes = fs::read(out.with_extension("winmd")).unwrap();
        if !metadata.is_empty() {
            assert_eq!(bytes, metadata);
        }
        metadata = bytes;
        let index =
            windows_metadata::reader::Index::new(vec![windows_metadata::reader::File::new(
                metadata.clone(),
            )
            .unwrap()]);
        for symbol in ["scale_v1", "scale_v2", "visit_v1"] {
            let windows_metadata::reader::Item::Fn(f) =
                index.expect_item("Winelib.Exports", symbol)
            else {
                panic!("not a function")
            };
            assert_eq!(f.calling_convention(), "system");
            assert_eq!(f.impl_map().unwrap().import_name(), symbol);
        }
        let raw = fs::read_to_string(out.with_extension("raw.rs")).unwrap();
        assert!(raw.contains("fn visit_v1") && raw.contains("pub struct Row"));
        assert!(!raw.contains("fn scale_v1"));
        assert_eq!(
            fs::read_to_string(out.with_extension("imports.txt")).unwrap(),
            "-lkernel32\n"
        );
        let code = fs::read_to_string(&out).unwrap();
        assert!(code.contains(&format!("pub type Observe = unsafe extern \"{abi}\"")));
        assert!(code.contains("pub unsafe fn visit_v1") && code.contains("pub fn has_scale_v2"));
        assert!(!code.contains("scale_v1") && !code.contains("extern \"system\""));
        assert!(code.contains("__winelib_kernel32$GetProcAddress"));
        assert_eq!(code.contains("pub type INT_PTR"), target == Target::X86_64);
        assert_eq!(code.contains("__winelib_align_1"), target == Target::I386);
    }
    compile(
        &dir,
        r#"
        include!("api.rs");
        const _: unsafe fn(&str) -> winelib_error::Result<Library> = Library::load_resident;
        const _: unsafe fn(&Library, u64, u32) -> Option<i64> = Library::scale_v2;
        const _: unsafe fn(&Library, *const Row, Option<Observe>, *mut core::ffi::c_void) -> i32 = Library::visit_v1;
        const _: () = assert!(core::mem::size_of::<Row>() == 32);
    "#,
    );
    let extra = r#"
        #[repr(C, align(8))]
        pub struct Table {
            pub rows: [Row; 2],
            pub nested: *mut *const Row,
            pub callback: Option<Observe>,
        }
    "#;
    builder()
        .target(Target::X86_64)
        .abi(&format!("{SAMPLE}\n{extra}"))
        .guest32()
        .output(&out)
        .write();
    assert_eq!(
        fs::read_to_string(out.with_extension("imports.txt")).unwrap(),
        ""
    );
    compile(
        &dir,
        r#"
        include!("api.rs");
        use core::mem::{align_of, size_of, offset_of};
        const _: () = {
            assert!(size_of::<Text>() == 8);
            assert!(size_of::<Row>() == 24 && align_of::<Row>() == 8);
            assert!(offset_of!(Row, score) == 8 && offset_of!(Row, name) == 16);
            assert!(size_of::<Table>() == 56 && offset_of!(Table, callback) == 52);
        };
        pub fn check(table: &Table) {
            let _: Ptr32<ConstPtr32<Row>> = table.nested;
            let _: u32 = table.callback;
            let _: u32 = table.rows[0].name.len;
        }
    "#,
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn winmd_preserves_required_and_nullable_callbacks_at_each_use() {
    let dir = env::temp_dir().join(format!("winelib-nullability-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let out = dir.join("api.rs");
    let contract = r#"
        pub type Handler = unsafe extern "system" fn(i32) -> i32;
        pub type Choose = unsafe extern "system" fn(Handler, Option<Handler>) -> Option<Handler>;
        pub type Address = *mut *const usize;
        #[repr(C, align(16))]
        pub struct Hooks {
            pub required: Handler,
            pub nullable: [Option<Handler>; 2],
            pub address: Address,
        }
        pub mod exports {
            pub use super::Choose as choose;
        }
    "#;
    let mut native = builder();
    native
        .standalone()
        .target(Target::X86_64)
        .abi(contract)
        .dynamic_library_name("Api")
        .output(&out)
        .write();
    let metadata = fs::read(out.with_extension("winmd")).unwrap();
    let code = fs::read_to_string(&out).unwrap();
    assert!(!code.contains("__WinelibNullable_") && !code.contains("zeroed()"));
    compile(
        &dir,
        r#"
        include!("api.rs");
        const _: unsafe fn(&Api, Handler, Option<Handler>) -> Option<Handler> = Api::choose;
        const _: () = assert!(core::mem::align_of::<Hooks>() == 16);
        pub fn inspect(h: &Hooks) {
            let _: Handler = h.required;
            let _: [Option<Handler>; 2] = h.nullable;
            let _: *mut *const usize = h.address;
        }
    "#,
    );
    // Changing one use of the same callback alias must change the actual metadata.
    let changed = contract.replace("fn(Handler,", "fn(Option<Handler>,");
    native.abi(&changed).write();
    assert_ne!(metadata, fs::read(out.with_extension("winmd")).unwrap());
    compile(
        &dir,
        r#"
        include!("api.rs");
        const _: unsafe fn(&Api, Option<Handler>, Option<Handler>) -> Option<Handler> = Api::choose;
    "#,
    );
    builder()
        .target(Target::X86_64)
        .abi(contract)
        .guest32()
        .output(&out)
        .write();
    assert_eq!(metadata, fs::read(out.with_extension("winmd")).unwrap());
    compile(
        &dir,
        r#"
        include!("api.rs");
        const _: () = assert!(core::mem::size_of::<Hooks>() == 16 && core::mem::align_of::<Hooks>() == 16);
        pub fn inspect(h: &Hooks) {
            let _: u32 = h.required;
            let _: [u32; 2] = h.nullable;
            let _: Ptr32<ConstPtr32<u32>> = h.address;
        }
    "#,
    );
    fs::remove_dir_all(dir).unwrap();
}
