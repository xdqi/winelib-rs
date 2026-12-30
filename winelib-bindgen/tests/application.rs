//! Exercise the public generators, macros and runtime ABI conversions. Replace
//! only the Wine entry/dispatch boundary; these are Linux tests, not Wine runs.
use std::{env, fs, path::Path, process::Command};
use winelib_bindgen::{builder, wow64_app, Target};

const CONTRACT: &str = r#"
    pub type HANDLE = *mut core::ffi::c_void;
    pub type Process = HANDLE;
    pub type Buffer = *mut core::ffi::c_void;
    pub type Size = usize;
    pub type LPARAM = isize;
    pub type View = *const *mut Size;
    pub type Visit = unsafe extern "system" fn(Process, Buffer, Size, LPARAM) -> Process;
    pub type Handler = Visit;
    pub type Maybe = Option<Handler>;
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub union Value { pub handle: Process, pub data: Buffer }
    #[repr(C)]
    #[derive(Default)]
    pub struct Header { pub size: u16, pub length: Size }
    #[repr(C)]
    pub struct Record {
        pub size: u32, pub header: Header, pub owner: Process, pub data: Buffer,
        pub addresses: [View; 2], pub lengths: [[Size; 2]; 2], pub delta: LPARAM,
        pub hook: Maybe, pub hooks: [Maybe; 2], pub output: *mut Option<Visit>,
        pub value: Value,
    }
    #[repr(C)]
    pub struct Required { pub required: Handler }
    #[repr(C)]
    pub struct TooLarge { pub size: u8, pub bytes: [u8; 256] }
    pub type Call = unsafe extern "system" fn(Process, Buffer, Size, LPARAM, Maybe) -> Process;
    pub type EntryPoint = Call;
    pub type Read = unsafe extern "system" fn(View, *mut *const Size) -> *const Size;
    pub type Probe = unsafe extern "system" fn() -> i32;
    pub mod exports {
        pub use super::EntryPoint as call;
        pub use super::Read as read;
        pub use super::Probe as missing;
        pub use super::Probe as zero;
    }
"#;

// A second binding exercises a callback-free table, wide slots and private
// load helper disambiguation without changing the first DLL's export policy.
const SCALAR: &str = r#"
    pub type Wide = unsafe extern "system" fn(i64, u64) -> u64;
    pub type Reset = unsafe extern "system" fn();
    pub mod exports {
        pub use super::Wide as wide;
        pub use super::Reset as __load;
        pub use super::Reset as __load_;
    }
"#;

// Run the build script in a child so selection and output variables cannot
// affect other generator tests or other targets running in parallel.
fn generate(dir: &Path, target: &str) {
    let status = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "wow64_application_projects_original_signatures_and_layouts",
        ])
        .env("WINELIB_GENERATOR_CHILD", "1")
        .env("OUT_DIR", dir)
        .env("TARGET", Target::X86_64.triple())
        .env("WINELIB_TARGET", target)
        .env_remove("WINELIB_MEMORY")
        .status()
        .unwrap();
    assert!(status.success());
}

fn generate_in_child() {
    let mut dll = builder();
    dll.abi(CONTRACT)
        .dynamic_library_name("Engine")
        .optional("missing")
        .optional("zero");
    if env::var("WINELIB_TARGET").as_deref() == Ok("wow64") {
        wow64_app()
            .bindings(
                "windows",
                builder().filters([
                    "SendMessageW",
                    "SetWindowLongPtrW",
                    "GetClassLongPtrW",
                    "SetTimer",
                    "GetCurrentProcess",
                    "GetProcessId",
                    "ReadFile",
                    "WNDCLASSEXW",
                    "GetProcAddress",
                    "GetSystemTime",
                    "GetLastError",
                    "SetLastError",
                    "MulDiv",
                    "FileTimeToSystemTime",
                    "VerSetConditionMask",
                    "send",
                ]),
            )
            .bindings("api", &dll)
            .bindings(
                "scalar",
                builder()
                    .abi(SCALAR)
                    .dynamic_library_name("Scalar")
                    .optional("__load_"),
            )
            .write();
    } else {
        dll.write();
        builder()
            .filter("WNDCLASSEXW")
            .output(Path::new(&env::var_os("OUT_DIR").unwrap()).join("windows.rs"))
            .write();
    }
}

fn output(target: &str) -> std::path::PathBuf {
    let dir = env::temp_dir().join(format!("winelib-generator-{}-{target}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    dir
}

fn fixture(dir: &Path, target: &str) -> Command {
    generate(dir, target);
    let exe = env::current_exe().unwrap();
    let build = exe
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join(format!("runtime-{target}"));
    let mut cargo = Command::new(env!("CARGO"));
    cargo
        .args([
            "build",
            "--frozen",
            "-p",
            "winelib",
            "--lib",
            "--target-dir",
        ])
        .arg(&build)
        .env("WINELIB_TARGET", target)
        .env_remove("WINELIB_MEMORY");
    if target == "wow64" {
        cargo.args(["--features", "wow64"]);
    }
    assert!(cargo.status().unwrap().success());
    let mut rustc = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    rustc
        .current_dir(dir)
        .args(["--edition=2021", "-Dwarnings", "-O", "check.rs", "--extern"])
        .arg(format!("runtime={}/debug/libwinelib.rlib", build.display()))
        .arg("-L")
        .arg(format!("dependency={}/debug/deps", build.display()));
    rustc
}

#[test]
fn native_loader_is_shared_and_preserves_last_error() {
    let dir = output("native");
    let mut rustc = fixture(&dir, "x86_64");
    fs::write(dir.join("check.rs"), include_str!("application/native.rs")).unwrap();
    assert!(rustc.status().unwrap().success());
    assert!(Command::new(dir.join("check")).status().unwrap().success());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn wow64_application_projects_original_signatures_and_layouts() {
    if env::var_os("WINELIB_GENERATOR_CHILD").is_some() {
        return generate_in_child();
    }
    let dir = output("wow64");
    let mut rustc = fixture(&dir, "wow64");
    for (slot, name) in [(1, "Engine"), (2, "Scalar")] {
        let out = dir.join(format!("winelib/slot{slot}.rs"));
        let header = fs::read_to_string(out.with_extension("pe32.h")).unwrap();
        assert!(header.contains(&format!("winelib_{name}_dispatch")));
        assert!(header.contains("GetProcAddress") && header.contains("LoadLibraryW"));
        assert!(!header.contains("winelib_dynamic.dll"));
        assert_eq!(
            fs::read(out.with_extension("pe32.libs")).unwrap(),
            b"-lkernel32\n"
        );
        assert_eq!(fs::read(out.with_extension("imports.txt")).unwrap(), b"");
    }
    let body = include_str!("application/wow64.rs");
    fs::write(dir.join("check.rs"), body).unwrap();
    assert!(rustc.status().unwrap().success());
    assert!(Command::new(dir.join("check")).status().unwrap().success());
    for (case, message) in [
        ("buffer", "call.arg1"),
        ("size", "call.arg2"),
        ("delta", "call.arg3"),
        ("handle", "call.arg0"),
        ("field", "Record.data"),
        ("callback", "Required.required"),
    ] {
        let result = Command::new(dir.join("check"))
            .arg(case)
            .current_dir(&dir)
            .output()
            .unwrap();
        let diagnostic = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && diagnostic.contains(message),
            "{case}: {diagnostic}"
        );
    }
    // Force code generation: an inline const is evaluated at monomorphization.
    let negative = body.replace("fn main() {", "fn main() { bad();");
    for (bad, message) in [
        ("let _: api::Handler = wrong;", "mismatched types"),
        (
            "let _ = winelib::abi!(api::Value { data: core::ptr::null::<core::ffi::c_void>() });",
            "mutability",
        ),
        (
            "let _ = winelib::abi!(api::TooLarge { size: struct_size!(), bytes: [0; 256] });",
            "record size does not fit field",
        ),
        ("let _ = windows::bind;", "cannot find value `bind`"),
    ] {
        fs::write(
            dir.join("check.rs"),
            format!("{negative}\nfn bad() {{ {bad} }}"),
        )
        .unwrap();
        let result = rustc.output().unwrap();
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && error.contains(message),
            "{bad}: {error}"
        );
    }
    // Width change hidden by padding: projected type must still be checked.
    fs::write(dir.join("check.rs"), body).unwrap();
    let api = dir.join("winelib/slot1.rs");
    let code = fs::read_to_string(&api).unwrap();
    fs::write(api, code.replace("pub size: u16,", "pub size: u8,")).unwrap();
    let result = rustc.output().unwrap();
    assert!(
        !result.status.success() && String::from_utf8_lossy(&result.stderr).contains("*const u16")
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "requires the i686 MinGW SDK and compiler"]
fn paired_c_layout_checks_reject_wrong_offsets() {
    let dir = output("mingw");
    generate(&dir, "wow64");
    fs::write(
        dir.join("check.c"),
        r#"
        #include <winsock2.h>
        #include <windows.h>
        #include "winelib/bridge.h"
        _Static_assert(sizeof(WNDCLASSEXW) == 48, "independent size");
        _Static_assert(offsetof(WNDCLASSEXW, lpszClassName) == 40, "independent offset");
    "#,
    )
    .unwrap();
    let mut cc = Command::new("i686-w64-mingw32-gcc");
    cc.current_dir(&dir).args([
        "-std=c11",
        "-fsyntax-only",
        "-Wall",
        "-Wextra",
        "-Werror",
        "check.c",
    ]);
    assert!(cc.status().unwrap().success());
    let header = dir.join("winelib/slot0.pe32.h");
    let text = fs::read_to_string(&header).unwrap();
    fs::write(
        header,
        text.replace("lpszClassName) == 40", "lpszClassName) == 44"),
    )
    .unwrap();
    let bad = cc.output().unwrap();
    assert!(
        !bad.status.success()
            && String::from_utf8_lossy(&bad.stderr).contains("WNDCLASSEXW.lpszClassName")
    );
    fs::remove_dir_all(dir).unwrap();
}
