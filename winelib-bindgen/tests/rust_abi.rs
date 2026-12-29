use std::{env, fs, path::Path, process::Command};
use winelib_bindgen::{builder, Target};

const SAMPLE: &str = include_str!("../../cargo-winelib/tests/dll/abi/src/contract.rs");

fn compile(dir: &Path, body: &str) {
    let check = dir.join("check.rs");
    fs::write(&check, body).unwrap();
    let status = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args([
            "--edition=2021",
            "--crate-type=lib",
            "--emit=metadata",
            "-Dwarnings",
        ])
        .arg(check)
        .arg("--out-dir")
        .arg(dir)
        .status()
        .unwrap();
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
fn private_load_helpers_do_not_reserve_export_names() {
    let dir = env::temp_dir().join(format!("winelib-load-exports-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let contract = r#"
        pub type Init = unsafe extern "system" fn();
        pub mod exports {
            pub use super::Init as __load;
            pub use super::Init as __load_;
        }
    "#;
    let mut bindings = builder();
    bindings
        .target(Target::X86_64)
        .standalone()
        .abi(contract)
        .dynamic_library_name("Library")
        .output(dir.join("native.rs"))
        .write();
    bindings.wow64().output(dir.join("guest.rs")).write();
    compile(
        &dir,
        r#"
        pub mod native { include!("native.rs"); }
        pub mod guest { include!("guest.rs"); }
        pub unsafe fn check(n: &native::Library, g: &guest::Library<'_, impl Fn(&[u64]) -> Result<guest::Wow64Reply, i32>>) {
            n.__load(); n.__load_();
            g.__load().unwrap(); g.__load_().unwrap();
        }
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
            let _: Ptr32<Ptr32<Row>> = table.nested;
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
            let _: Ptr32<Ptr32<u32>> = h.address;
        }
    "#,
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn dynamic_wow64_pair_uses_runtime_resolution_and_a_scoped_callback() {
    let dir = env::temp_dir().join(format!("winelib-cross-dll-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let out = dir.join("api.rs");
    let mut gen = builder();
    gen.target(Target::X86_64)
        .abi(SAMPLE)
        .dynamic_library_name("Sample")
        .wow64()
        .optional("scale_v2")
        .output(&out);
    assert!(gen.write());
    assert!(!gen.write());
    let header = fs::read_to_string(out.with_extension("pe32.h")).unwrap();
    assert!(
        header.contains("winelib_Sample_dispatch")
            && header.contains("GetProcAddress")
            && header.contains("LoadLibraryW")
    );
    assert!(header.contains("winelib_Sample_callback") && !header.contains("winelib_dynamic.dll"));
    assert_eq!(
        fs::read_to_string(out.with_extension("pe32.libs")).unwrap(),
        "-lkernel32\n"
    );
    assert_eq!(
        fs::read_to_string(out.with_extension("imports.txt")).unwrap(),
        ""
    );
    compile(
        &dir,
        r#"
        include!("api.rs");
        pub unsafe fn check(wine: &Wow64<impl Fn(&[u64]) -> Result<Wow64Reply, i32>>, row: Ptr32<Row>) {
            let api = Sample::load(wine, r"Z:\app\sample_provider.dll").unwrap();
            let _: i64 = api.scale_v1(42, 3).unwrap().value;
            assert!(!api.has_scale_v2());
            assert!(api.scale_v2(0, 0).unwrap().is_none());
            let value = -5;
            let _: i32 = api.visit_v1(row, Some(&|_, _| value), Ptr32::null()).unwrap().value;
            api.close().unwrap();
        }
    "#,
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn wow64_export_subset_does_not_require_callback_transport() {
    let dir = env::temp_dir().join(format!("winelib-dll-scalars-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let out = dir.join("api.rs");
    let contract = r#"
        pub type Wide = unsafe extern "system" fn(i64, u64) -> u64;
        pub type Borrow = unsafe extern "system" fn(*mut u8, usize) -> *const u8;
        pub type Reset = unsafe extern "system" fn();
        pub mod exports {
            pub use super::Wide as wide;
            pub use super::Borrow as borrow;
            pub use super::Reset as reset;
        }
    "#;
    let mut gen = builder();
    gen.target(Target::X86_64)
        .abi(contract)
        .wow64()
        .dynamic_library_name("Scalar")
        .output(&out)
        .write();
    let header = fs::read_to_string(out.with_extension("pe32.h")).unwrap();
    assert!(header.contains("winelib_Scalar_dispatch"));
    assert!(!header.contains("winelib_Scalar_callback"));
    let check = dir.join("check.rs");
    fs::write(&check, r#"
        include!("api.rs");
        use std::cell::Cell;
        fn main() {
            let stage = Cell::new(0);
            let api = Wow64::new(0x12345678, 37, |w| {
                assert_eq!((w[0], w[1] as u32), (0x12345678, 37));
                let tag = (w[1] >> 32) as u32;
                let value = match stage.get() {
                    0 => {
                        let path: Vec<u16> = w[3..].iter().flat_map(|x| (0..4).map(move |i| (x >> (16*i)) as u16)).collect();
                        assert_eq!(&path[..w[2] as usize], "Z:\\sample-\u{1f31f}.dll\0".encode_utf16().collect::<Vec<_>>());
                        75
                    }
                    1 => { assert_eq!(&w[2..], &[75, (-5i64) as u64, u64::MAX]); u64::MAX }
                    2 => { assert_eq!(&w[2..], &[75, 0xff11_2200, 4]); 0xff11_2201 }
                    3 => 0x1_0000_0000,
                    4 => { assert_eq!(&w[2..], &[75]); 0 }
                    5 => { assert_eq!(&w[2..], &[75]); stage.set(6); return Err(-7); }
                    _ => panic!("unexpected extra dispatch"),
                };
                stage.set(stage.get()+1);
                Ok(Wow64Reply { value, tag, last_error: 123, ..Default::default() })
            });
            unsafe {
                let dll = Scalar::load(&api, "Z:\\sample-\u{1f31f}.dll").unwrap();
                let reply = dll.wide(-5, u64::MAX).unwrap();
                assert_eq!((reply.value,reply.last_error), (u64::MAX,123));
                assert_eq!(dll.borrow(Ptr32::from_addr(0xff11_2200),4).unwrap().value.addr(),0xff11_2201);
                assert_eq!(dll.borrow(Ptr32::null(),0).err(),Some(winelib_error::Error::ProtocolMismatch));
                dll.reset().unwrap();
                assert_eq!(dll.close(), Err(winelib_error::Error::Transport(winelib_error::NtStatus(-7))));
            }
            assert_eq!(stage.get(), 6);

            // FreeLibrary failure is a Win32 diagnostic, not transport loss.
            // Consuming close must not cause a second attempt during drop.
            let calls = Cell::new(0);
            let api = Wow64::new(1, 37, |w| {
                calls.set(calls.get() + 1);
                Ok(Wow64Reply {
                    tag: (w[1] >> 32) as u32,
                    value: if calls.get() == 1 { 75 } else { 0 },
                    last_error: 6,
                    ..Default::default()
                })
            });
            let dll = unsafe { Scalar::load(&api, "sample.dll").unwrap() };
            assert_eq!(dll.close(), Err(winelib_error::Error::Unload(winelib_error::Win32Error(6))));
            assert_eq!(calls.get(), 2);
        }
    "#).unwrap();
    let exe = dir.join("check");
    assert!(
        Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args(["--edition=2021", "-Dwarnings"])
            .arg(check)
            .arg("-o")
            .arg(&exe)
            .status()
            .unwrap()
            .success()
    );
    assert!(Command::new(exe).status().unwrap().success());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn callback_failure_requires_a_valid_return_slot() {
    let dir = env::temp_dir().join(format!("winelib-callback-result-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let out = dir.join("api.rs");
    let contract = r#"
        pub type Probe = unsafe extern "system" fn(*mut u8) -> i32;
        pub type Visit = unsafe extern "system" fn(Probe) -> *const u8;
        pub mod exports { pub use super::Visit as visit; }
    "#;
    builder()
        .abi(contract)
        .wow64()
        .target(Target::X86_64)
        .dynamic_library_name("Sample")
        .output(&out)
        .write();
    let check = dir.join("check.rs");
    fs::write(
        &check,
        r#"
        include!("api.rs");
        use winelib_error::{Error, Execution, NtStatus, Result};
        const _: Result<()> = Ok(());
        fn main() {
            let value = std::cell::Cell::new(0x1_0000_0000);
            let wine = Wow64::new(1, 2, |w| {
                let tag = (w[1] >> 32) as u32;
                if w.len() == 4 && w[3] == 1 {
                    Ok(Wow64Reply { tag, outcome: 3, status: 0xc000000d_u32 as i32,
                        value: value.get(), last_error: 87 })
                } else {
                    Ok(Wow64Reply { tag, value: 1, ..Default::default() })
                }
            });
            let api = unsafe { Sample::load(&wine, "sample.dll").unwrap() };
            let call = || unsafe { api.visit(&|_| 0).err().unwrap() };
            let invalid = call();
            assert_eq!(invalid, Error::ProtocolMismatch);
            assert_eq!(invalid.execution(), Execution::Unknown);
            value.set(0xffff_ffff);
            assert_eq!(call(), Error::CallbackFailed { status: NtStatus(0xc000000d_u32 as i32),
                value: 0xffff_ffff, last_error: 87 });
            api.close().unwrap();
        }
    "#,
    )
    .unwrap();
    let exe = dir.join("check");
    assert!(
        Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .args(["--edition=2018", "-Dwarnings"])
            .arg(check)
            .arg("-o")
            .arg(&exe)
            .status()
            .unwrap()
            .success()
    );
    assert!(Command::new(exe).status().unwrap().success());
    fs::remove_dir_all(dir).unwrap();
}
