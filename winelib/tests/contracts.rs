//! Reuse one Cargo target directory across incompatible selections. A consumer
//! with ABI-specific callbacks must select the ABI in its own build script.
use std::{env, fs, path::Path, process::Command};

#[test]
#[cfg(target_arch = "x86_64")]
fn target_graph_switches_without_proc_macro_host_cfg() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let project = env::temp_dir().join(format!("winelib-graph-{}", std::process::id()));
    fs::create_dir(&project).unwrap();
    for name in ["app", "facade", "direct"] {
        let dir = project.join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        let app = if name == "app" {
            "direct={path='../direct'}\nfacade={path='../facade'}\n[features]\nconflict=['facade/conflict']"
        } else {
            "[features]\nconflict=[]"
        };
        let build = format!(
            "[build-dependencies]\nwinelib-bindgen={{path={:?}}}",
            root.join("winelib-bindgen")
        );
        fs::write(dir.join("Cargo.toml"), format!("[package]\nname='{name}'\nversion='0.0.1'\nedition='2021'\n[dependencies]\nwinelib={{path={:?},features=['wow64']}}\n{app}\n{build}\n",root.join("winelib"))).unwrap();
    }
    fs::write(
        project.join("Cargo.toml"),
        "[workspace]\nmembers=['app','facade','direct']\nresolver='2'\n",
    )
    .unwrap();
    fs::write(
        project.join("facade/build.rs"),
        "fn main(){winelib_bindgen::configure();}",
    )
    .unwrap();
    fs::write(
        project.join("direct/build.rs"),
        "fn main(){winelib_bindgen::configure();}",
    )
    .unwrap();
    fs::write(
        project.join("direct/src/lib.rs"),
        r#"
        pub const WIDTH:usize=if cfg!(winelib_pointer_width="32"){32}else{64};
        pub const LOW:bool=cfg!(any(winelib_memory="low31",winelib_memory="low32"));
    "#,
    )
    .unwrap();
    fs::write(
        project.join("facade/src/lib.rs"),
        r#"
        #[cfg(feature="conflict")]
        #[global_allocator] static ALLOC:std::alloc::System=std::alloc::System;
        #[winelib::callback] pub fn hook(_:u32)->i32 { 42 }
        pub mod win32 {pub const WIDTH:usize=32;}
        pub mod win64 {pub const WIDTH:usize=64;}
        #[winelib::for_abi(win32,win64)] pub fn width()->usize {api::WIDTH}
        #[winelib::for_abi(win64,win32)] pub mod engine {
            pub fn run()->usize {api::WIDTH}
        }
    "#,
    )
    .unwrap();
    fs::write(project.join("app/build.rs"),r#"
        fn main(){
            let (t,_)=winelib_bindgen::configure();
            if t=="wow64" { winelib_bindgen::wow64_app().bindings("api",winelib_bindgen::builder().filter("GetCurrentThreadId")).write(); }
            else if std::env::var("TARGET").as_deref()==Ok("x86_64-apple-darwin") {
                winelib_bindgen::builder().filter("GetCurrentThreadId").write();
            }
        }
    "#).unwrap();
    let source = r#"
        #[cfg(winelib_target="wow64")] const HOOK:winelib::wow64::Token<fn(u32)->i32>=facade::hook;
        #[cfg(all(winelib_target="x86_64", target_os="macos"))] const HOOK:winelib::wow64::Token<fn(u32)->i32>=facade::hook;
        #[cfg(all(winelib_target="x86_64", not(target_os="macos")))] const HOOK:extern "win64" fn(u32)->i32=facade::hook;
        const _:()=assert!(direct::WIDTH==if cfg!(winelib_target="wow64"){32}else{64});
        const _:()=assert!(direct::LOW==cfg!(any(winelib_memory="low31",winelib_memory="low32")));
        #[winelib::main] fn main(){
            let _=HOOK;
            #[cfg(winelib_target="wow64")] use facade::{width::win32 as width,engine::win32::run};
            #[cfg(winelib_target="x86_64")] use facade::{width::win64 as width,engine::win64::run};
            assert_eq!(width(),direct::WIDTH);
            assert_eq!(run(),direct::WIDTH);
        }
    "#;
    let check = |target: &str, memory: &str, extra: &str, conflict: bool, expected: &str| {
        fs::write(project.join("app/src/lib.rs"), format!("{source}\n{extra}")).unwrap();
        let mut cmd = Command::new(env!("CARGO"));
        cmd.current_dir(&project)
            .args([
                "rustc",
                "--offline",
                "-p",
                "app",
                "--lib",
                "--crate-type",
                "staticlib",
            ])
            .env("CARGO_TARGET_DIR", project.join("target"))
            .env("WINELIB_TARGET", target)
            .env("WINELIB_MEMORY", memory);
        if cfg!(target_os = "macos") {
            cmd.args(["--target", "x86_64-apple-darwin"]);
        }
        if conflict {
            cmd.args(["--features", "conflict"]);
        }
        let output = cmd.output().unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() == expected.is_empty() && errors.contains(expected),
            "{target}/{memory} expected {expected:?}: {errors}"
        );
    };
    for (target, memory) in [
        ("wow64", "mixed"),
        ("x86_64", "native"),
        ("wow64", "low31"),
        ("x86_64", "low32"),
        ("wow64", "low32"),
        ("x86_64", "low31"),
        ("wow64", "mixed"),
    ] {
        check(target, memory, "", false, "");
    }
    check("wow64", "mixed", "", true, "");
    check("wow64", "low32", "", true, "global alloc");
    check(
        "x86_64",
        "low31",
        "#[global_allocator] static OTHER: std::alloc::System=std::alloc::System;",
        false,
        "global alloc",
    );
    for (case, error) in [
        (
            "#[winelib::for_abi(win64)] fn bad() {}",
            "no requested Windows ABI",
        ),
        (
            "#[winelib::for_abi(win32,win32)] fn bad() {}",
            "duplicate Windows ABI",
        ),
        ("#[winelib::for_abi(win16)] fn bad() {}", "unknown"),
        // Both binding modules exist in facade. The unused one may resolve
        // through a private glob import, but neither call may compile.
        (
            "fn bad() { facade::width::win64(); }",
            "facade::width::win64",
        ),
        (
            "fn bad() { facade::engine::win64::run(); }",
            "facade::engine::win64::run",
        ),
        (
            r#"mod source {
                use facade::win32;
                #[winelib::for_abi(win32)] fn hidden() {}
            }
            fn bad() { source::hidden::win32(); }"#,
            "module `hidden` is private",
        ),
        (
            r#"mod outer { pub mod source {
                use facade::win32;
                #[winelib::for_abi(win32)] pub(super) mod restricted { pub fn run() {} }
            }}
            fn bad() { outer::source::restricted::win32::run(); }"#,
            "module `restricted` is private",
        ),
        (
            r#"use facade::win32;
            mod make {}
            #[winelib::for_abi(win32)] fn make() {}"#,
            "the name `make` is defined multiple times",
        ),
        (
            r#"use facade::win32;
            #[winelib::for_abi(win32)] mod engine { mod api {} }"#,
            "the name `api` is defined multiple times",
        ),
    ] {
        check("wow64", "mixed", case, false, error);
    }
    for (case,error) in [
        ("fn bad() { let _=winelib::w!(\"a\\0b\"); }","embedded NUL"),
        ("fn bad(p:*const u8) { let _: winelib::Ptr32<u8>=winelib::abi(p); }","trait bound"),
        ("fn bad() { let _:winelib::wow64::Token<fn(usize)->i32>=facade::hook; }","mismatched types"),
        ("struct Big { n:u8, rest:[u8;300] } impl Big {fn __winelib_abi_n(n:u8)->u8{n}} pub fn bad(old:Big)->Big{winelib::abi!(Big{n:struct_size!(),..old})}","record size does not fit field"),
    ] {check("wow64","mixed",case,false,error);}
    fs::remove_dir_all(project).unwrap();
}

#[test]
#[cfg(target_arch = "x86_64")]
fn dual_target_for_abi_macros_and_pure_linux_unit_tests() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let project = env::temp_dir().join(format!("winelib-dual-contracts-{}", std::process::id()));
    fs::create_dir_all(project.join("src")).unwrap();
    fs::write(
        project.join("Cargo.toml"),
        format!(
            r#"[workspace]

[package]
name = "dual-contract"
version = "0.0.1"
edition = "2021"

[lib]
crate-type = ["lib", "staticlib"]

[dependencies]
winelib = {{ path = {:?}, features = ["wow64"] }}

[build-dependencies]
winelib-bindgen = {{ path = {:?} }}
"#,
            root.join("winelib"),
            root.join("winelib-bindgen")
        ),
    )
    .unwrap();
    fs::write(
        project.join("build.rs"),
        r#"
use winelib_bindgen::ComReturn::U32;
fn main() {
    let mut sys = winelib_bindgen::builder();
    sys.filters(["GetCurrentThreadId", "CoCreateInstance"])
        .com_interface("unknwn.h", "IUnknown", &["QueryInterface", "AddRef", "Release"], false)
        .com_interface("objectarray.h", "IObjectArray", &["GetCount", "GetAt"], true)
        .com_projection(&[])
        .com_implement(&["IObjectArray"])
        .com_typed("IObjectArray", &[("GetCount", U32)]);
    winelib_bindgen::app()
        .bindings("sys", &sys)
        .win64_bindings("side", winelib_bindgen::builder().filter("GetCurrentProcessId"))
        .win32_bindings("side", winelib_bindgen::builder().filter("GetTickCount"))
        .bindings_with("custom", |abi, b| match abi {
            winelib_bindgen::TargetAbi::Win64 => {
                b.filter("GetCurrentProcessId");
            }
            winelib_bindgen::TargetAbi::Win32 => {
                b.filter("GetTickCount");
            }
            winelib_bindgen::TargetAbi::Aarch64 => {
                b.filter("GetCurrentProcessId");
            }
        })
        .write();
}
"#,
    )
    .unwrap();
    fs::write(
        project.join("src/lib.rs"),
        r#"
#[winelib::for_abi(win32, win64)]
pub mod engine {
    mod sub {
        use super::api;

        pub const SUB_WIDTH: usize = api::POINTER_WIDTH;

        pub fn tag() -> &'static str {
            api::select_abi! {
                win32 => "pe32",
                win64 => "pe64",
            }
        }

        api::on_win64! {
            pub fn win64_only() -> u32 {
                let _ = api::side::GetCurrentProcessId;
                let _ = api::custom::GetCurrentProcessId;
                64
            }
        }

        api::on_win32! {
            pub fn win32_only() -> u32 {
                let _ = api::side::GetTickCount;
                let _ = api::custom::GetTickCount;
                32
            }
        }
    }

    api::on_win32! {
        type Slot = winelib::Ptr32<core::ffi::c_void>;
    }
    api::on_win64! {
        type Slot = *mut core::ffi::c_void;
    }

    #[api::callback]
    pub fn on_event(x: u32) -> i32 {
        x as i32
    }

    #[winelib::implement(api::sys::com::IObjectArray)]
    pub struct Items(u32);

    impl api::sys::com::IObjectArray_Impl for Items {
        fn GetCount(&self) -> api::sys::com::Result<u32> {
            Ok(self.0)
        }
        unsafe fn GetAt(&self, _: u32, _: *const api::sys::GUID, _: *mut Slot) -> i32 {
            -2147467262_i32
        }
    }

    pub fn summary() -> (&'static str, usize, bool, bool) {
        let _ = on_event;
        let _ = api::sys::com::Builder::<Items>::new;
        let _ = winelib::thread::spawn::<fn(), ()>;
        api::on_win64! {
            assert_eq!(sub::win64_only(), 64);
        }
        api::on_win32! {
            assert_eq!(sub::win32_only(), 32);
        }
        (sub::tag(), sub::SUB_WIDTH, api::IS_WIN64, api::IS_WIN32)
    }
}

#[winelib::for_abi(win32, win64)]
pub fn inline_width() -> usize {
    api::POINTER_WIDTH
}

#[winelib::main]
fn main() -> winelib::Launch {
    winelib::Launch::exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_abis_compile_and_run_pure_host_unit_tests() {
        assert!(cfg!(winelib_target = "dual"));
        assert!(cfg!(winelib_pointer_width = "dual"));
        assert_eq!(inline_width::win32(), 32);
        assert_eq!(inline_width::win64(), 64);
        assert_eq!(engine::win32::summary(), ("pe32", 32, false, true));
        assert_eq!(engine::win64::summary(), ("pe64", 64, true, false));
    }
}
"#,
    )
    .unwrap();

    // 1. Verify dual staticlib compiles cleanly with zero warnings across all 3 memory policies.
    for memory in ["mixed", "low31", "low32"] {
        let mut cmd = Command::new(env!("CARGO"));
        cmd.current_dir(&project).args([
            "rustc",
            "--offline",
            "--lib",
            "--crate-type",
            "staticlib",
        ]);
        if cfg!(target_os = "macos") {
            cmd.args(["--target", "x86_64-apple-darwin"]);
        }
        let out = cmd
            .args(["--", "-D", "warnings"])
            .env("CARGO_TARGET_DIR", project.join("target"))
            .env("WINELIB_TARGET", "dual")
            .env("WINELIB_MEMORY", memory)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "dual/{memory} rustc failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Verify pure host `cargo test --lib` links and passes with no Wine or duplicate `main`.
    let mut cmd = Command::new(env!("CARGO"));
    cmd.current_dir(&project)
        .args(["test", "--offline", "--lib"]);
    if cfg!(target_os = "macos") {
        cmd.args(["--target", "x86_64-apple-darwin"]);
    }
    let test = cmd
        .env("CARGO_TARGET_DIR", project.join("target"))
        .env("WINELIB_TARGET", "dual")
        .env("WINELIB_MEMORY", "mixed")
        .output()
        .unwrap();
    assert!(
        test.status.success(),
        "pure host dual cargo test --lib failed:\n{}\n{}",
        String::from_utf8_lossy(&test.stdout),
        String::from_utf8_lossy(&test.stderr)
    );

    // 3. Verify constrained dual still rejects a competing global allocator.
    let lib_src = fs::read_to_string(project.join("src/lib.rs")).unwrap();
    fs::write(
        project.join("src/lib.rs"),
        format!("{lib_src}\n#[global_allocator] static OTHER: std::alloc::System = std::alloc::System;\n"),
    )
    .unwrap();
    let mut cmd = Command::new(env!("CARGO"));
    cmd.current_dir(&project)
        .args(["rustc", "--offline", "--lib", "--crate-type", "staticlib"]);
    if cfg!(target_os = "macos") {
        cmd.args(["--target", "x86_64-apple-darwin"]);
    }
    let conflict = cmd
        .env("CARGO_TARGET_DIR", project.join("target"))
        .env("WINELIB_TARGET", "dual")
        .env("WINELIB_MEMORY", "low31")
        .output()
        .unwrap();
    assert!(
        !conflict.status.success()
            && String::from_utf8_lossy(&conflict.stderr).contains("global alloc"),
        "expected global allocator conflict in dual/low31"
    );

    fs::remove_dir_all(project).unwrap();
}
