use std::fmt::Write;

#[derive(Debug)]
pub struct GeneratedFile {
    pub path: &'static str,
    pub content: String,
}

pub const NAMES: &[&str] = &[
    "native",
    "single-elf",
    "wow64",
    "dual",
    "dll",
    "callback",
    "com",
];

const DESCRIPTIONS: &[(&str, &str)] = &[
    (
        "native",
        "Native Winelib application calling Windows APIs directly (default)",
    ),
    (
        "single-elf",
        "Native Winelib application packaged as one executable",
    ),
    (
        "wow64",
        "Paired WoW64 application calling PE32 through a bridge",
    ),
    (
        "dual",
        "Runtime-selected Win64/WoW64 (and ARM64 on Linux AArch64) application",
    ),
    (
        "dll",
        "Native x86_64 application loading a custom Windows DLL from a Rust ABI",
    ),
    (
        "callback",
        "Native x86_64 application receiving a Windows API callback",
    ),
    (
        "com",
        "Native x86_64 application using COM projections and implementations",
    ),
];

pub fn list() -> String {
    let mut out = String::from("Available templates:\n");
    for (name, description) in DESCRIPTIONS {
        let _ = writeln!(out, "  {name:<11}{description}");
    }
    out
}

/// Returns `(template, single_elf)` for a user-facing template name.
pub fn normalize(input: &str) -> Option<(&'static str, bool)> {
    match input {
        "native" => Some(("native", false)),
        "single-elf" => Some(("single-elf", true)),
        "wow64" => Some(("wow64", false)),
        "dual" => Some(("dual", false)),
        "dll" => Some(("dll", false)),
        "callback" => Some(("callback", false)),
        "com" => Some(("com", false)),
        _ => None,
    }
}

pub fn default_target(template: &str) -> &'static str {
    match template {
        "wow64" => "wow64",
        "dual" => "dual",
        _ => "x86_64",
    }
}

pub fn render(
    template: &str,
    name: &str,
    version: &str,
    target: &str,
    memory: Option<&str>,
    single_elf: bool,
) -> Result<Vec<GeneratedFile>, String> {
    let manifest = manifest(template, name, version)?;
    let config = config(target, memory);
    let build_rs = build_rs(template)?;
    let lib_rs = lib_rs(template)?;
    let readme = readme(template, name, target, memory, single_elf)?;
    let mut files = vec![
        GeneratedFile {
            path: "Cargo.toml",
            content: manifest,
        },
        GeneratedFile {
            path: ".cargo/config.toml",
            content: config,
        },
        GeneratedFile {
            path: "build.rs",
            content: build_rs.to_owned(),
        },
        GeneratedFile {
            path: "src/lib.rs",
            content: format!("{lib_rs}\n#[cfg(test)]\n#[winelib::test]\nfn startup_thread() {{\n    assert!(winelib::thread::active());\n    assert_ne!(winelib::startup_thread_id(), 0);\n}}\n"),
        },
        GeneratedFile {
            path: "README.md",
            content: readme,
        },
    ];
    if template == "dll" {
        files.push(GeneratedFile {
            path: "contract.rs",
            content: DLL_CONTRACT_RS.to_owned(),
        });
        files.push(GeneratedFile {
            path: "provider/Cargo.toml",
            content: DLL_PROVIDER_MANIFEST.to_owned(),
        });
        files.push(GeneratedFile {
            path: "provider/src/lib.rs",
            content: DLL_PROVIDER_LIB_RS.to_owned(),
        });
    }
    Ok(files)
}

fn manifest(template: &str, name: &str, version: &str) -> Result<String, String> {
    let (crate_type, dependency) = match template {
        "native" | "single-elf" | "dll" | "callback" | "com" => {
            ("[\"staticlib\"]", format!("winelib = \"{version}\""))
        }
        "wow64" => (
            "[\"cdylib\"]",
            format!("winelib = {{ version = \"{version}\", features = [\"wow64\"] }}"),
        ),
        "dual" => (
            "[\"lib\", \"staticlib\"]",
            format!("winelib = {{ version = \"{version}\", features = [\"wow64\"] }}"),
        ),
        other => return Err(format!("unknown template {other:?}")),
    };
    let workspace = if template == "dll" {
        "[workspace]\nmembers = [\"provider\"]\nresolver = \"2\""
    } else {
        "[workspace]"
    };
    Ok(format!(
        "{workspace}\n\
         \n\
         [package]\n\
         name = \"{name}\"\n\
         version = \"0.1.0\"\n\
         edition = \"2021\"\n\
         rust-version = \"1.93\"\n\
         publish = false\n\
         \n\
         [lib]\n\
         crate-type = {crate_type}\n\
         \n\
         [dependencies]\n\
         {dependency}\n\
         \n\
         [build-dependencies]\n\
         winelib-bindgen = \"{version}\"\n"
    ))
}

fn config(target: &str, memory: Option<&str>) -> String {
    let mut out = format!("[env]\nWINELIB_TARGET = \"{target}\"\n");
    if let Some(memory) = memory {
        let _ = writeln!(out, "WINELIB_MEMORY = \"{memory}\"");
    }
    out
}

fn build_rs(template: &str) -> Result<&'static str, String> {
    match template {
        "native" | "single-elf" => Ok(NATIVE_BUILD_RS),
        "wow64" => Ok(WOW64_BUILD_RS),
        "dual" => Ok(DUAL_BUILD_RS),
        "dll" => Ok(DLL_BUILD_RS),
        "callback" => Ok(CALLBACK_BUILD_RS),
        "com" => Ok(COM_BUILD_RS),
        other => Err(format!("unknown template {other:?}")),
    }
}

fn lib_rs(template: &str) -> Result<&'static str, String> {
    match template {
        "native" | "single-elf" => Ok(NATIVE_LIB_RS),
        "wow64" => Ok(WOW64_LIB_RS),
        "dual" => Ok(DUAL_LIB_RS),
        "dll" => Ok(DLL_LIB_RS),
        "callback" => Ok(CALLBACK_LIB_RS),
        "com" => Ok(COM_LIB_RS),
        other => Err(format!("unknown template {other:?}")),
    }
}

fn readme(
    template: &str,
    name: &str,
    target: &str,
    memory: Option<&str>,
    single_elf: bool,
) -> Result<String, String> {
    let mut out = String::new();
    let _ = writeln!(out, "# {name}\n");
    let summary = match template {
        "native" => {
            "A standalone Winelib application that calls Windows APIs from Rust on Wine."
        }
        "single-elf" => {
            "A standalone Winelib application that calls Windows APIs from Rust on Wine and is packaged as one executable."
        }
        "wow64" => {
            "A standalone paired WoW64 application. Rust runs as a 64-bit host application and calls PE32 Windows APIs through a generated bridge."
        }
        "dual" => {
            "A standalone multi-ABI Winelib application. One executable contains Win64 and WoW64 backends (and ARM64 on Linux AArch64) and selects one before Wine starts."
        }
        "dll" => {
            "A standalone Winelib application that loads a custom Windows DLL through a Rust ABI contract shared with the provider crate."
        }
        "callback" => {
            "A standalone Winelib application that registers a Windows API callback and receives it after the registration call returns."
        }
        "com" => {
            "A standalone Winelib application that initializes a COM apartment, calls a Wine COM stream, and implements a COM interface with reverse calls."
        }
        other => return Err(format!("unknown template {other:?}")),
    };
    let _ = writeln!(out, "{summary}\n");
    let _ = writeln!(
        out,
        "The project depends on the published `winelib` and `winelib-bindgen` crates and opts out of any parent Cargo workspace.\n"
    );
    let _ = writeln!(out, "## Build and run\n");
    let _ = writeln!(out, "```sh");
    let _ = writeln!(out, "cargo fetch");
    if template == "dll" {
        for command in run_commands(template, target, name, single_elf) {
            let _ = writeln!(out, "{command}");
        }
        let _ = writeln!(out, "```\n");
        let _ = writeln!(out, "These commands assume Cargo's default target directory. The Linux isolated runner exposes the application directory as `Z:\\app`. Pass another trusted Windows DLL path after `--` to override the default.\n");
        let _ = writeln!(
            out,
            "Building the provider requires the `x86_64-pc-windows-gnu` Rust target and a MinGW linker. `contract.rs` is shared by `build.rs` and the provider crate, so rebuild both together after changing the ABI.\n"
        );
        if single_elf {
            let _ = writeln!(
                out,
                "`--single-elf` writes one directly executable file. Use `cargo winelib run --single-elf` for the isolated smoke test; direct execution is not isolated.\n"
            );
        }
    } else if template == "dual" {
        let single = if single_elf { " --single-elf" } else { "" };
        let _ = writeln!(
            out,
            "cargo winelib build --target dual{single} --release --frozen"
        );
        let _ = writeln!(
            out,
            "cargo winelib run --target dual{single} --release --frozen -- --win64"
        );
        let _ = writeln!(
            out,
            "cargo winelib run --target dual{single} --release --frozen -- --wow64"
        );
        let _ = writeln!(out, "```\n");
        let _ = writeln!(
            out,
            "On Linux AArch64, `-- --aarch64` selects the pure ARM64 backend. Building WoW64 requires `i686-w64-mingw32-gcc`; macOS also needs `x86_64-w64-mingw32-gcc` for the PE64 bridge.\n"
        );
    } else {
        let single = if single_elf { "--single-elf " } else { "" };
        let _ = writeln!(
            out,
            "cargo winelib build {single}--target {target} --release --frozen"
        );
        let _ = writeln!(
            out,
            "cargo winelib run {single}--target {target} --release --frozen"
        );
        let _ = writeln!(out, "```\n");
        if template == "wow64" {
            let _ = writeln!(
                out,
                "Building requires `i686-w64-mingw32-gcc` and a compatible WoW64-capable Wine runtime for `run`.\n"
            );
        }
        if template == "callback" {
            let _ = writeln!(
                out,
                "`#[winelib::callback]` marks a named function registered with a Windows API. Keep delivery on a live Winelib thread; do not register from `DllMain` or unload a DLL with outstanding callbacks.\n"
            );
        }
        if template == "com" {
            let _ = writeln!(
                out,
                "Keep the COM apartment alive until every projected owner is dropped. Probe the stream and the Rust implementation on the startup thread before moving to other work.\n"
            );
        }
        if single_elf {
            let _ = writeln!(
                out,
                "`--single-elf` writes one directly executable file. Use `cargo winelib run --single-elf` for the isolated smoke test; direct execution is not isolated.\n"
            );
        }
    }
    let _ = writeln!(
        out,
        "`cargo winelib` resolves dependencies offline, so run `cargo fetch` once first. `.cargo/config.toml` sets the development target selection; explicit CLI flags override it."
    );
    if let Some(memory) = memory {
        let _ = writeln!(
            out,
            "\nThe project also selects the `{memory}` memory policy in `.cargo/config.toml`."
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## License\n");
    let _ = writeln!(
        out,
        "Your application code belongs to you. The `winelib` runtime and generated Wine startup code use LGPL-2.1-or-later WITH GCC-exception-2.0 and its linking exception; see the crates for details."
    );
    Ok(out)
}

pub fn run_commands(template: &str, target: &str, name: &str, single_elf: bool) -> Vec<String> {
    if template == "dll" {
        let provider = "target/x86_64-pc-windows-gnu/release/sample_provider.dll";
        let mut steps = vec!["cargo build --release --target x86_64-pc-windows-gnu --manifest-path provider/Cargo.toml".to_owned()];
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            let crate_name = name.replace('-', "_");
            steps.push("cargo winelib build --target x86_64 --release --frozen".into());
            steps.push(format!(
                "cp {provider} target/winelib/release/{crate_name}/app/"
            ));
            steps.push("cargo winelib run --target x86_64 --release --frozen".into());
        } else {
            let single = if single_elf { " --single-elf" } else { "" };
            steps.push(format!(
                "cargo winelib run --target x86_64{single} --release --frozen --dll {provider}"
            ));
        }
        steps
    } else if template == "dual" {
        let single = if single_elf { " --single-elf" } else { "" };
        vec![
            format!("cargo winelib build --target dual{single} --release --frozen"),
            format!("cargo winelib run --target dual{single} --release --frozen -- --win64"),
            format!("cargo winelib run --target dual{single} --release --frozen -- --wow64"),
        ]
    } else {
        let single = if single_elf { "--single-elf " } else { "" };
        vec![
            format!("cargo winelib build {single}--target {target} --release --frozen"),
            format!("cargo winelib run {single}--target {target} --release --frozen"),
        ]
    }
}

const NATIVE_BUILD_RS: &str = r#"fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    winelib_bindgen::builder()
        .filters(["GetCurrentThreadId", "GetSystemTime"])
        .write();
}
"#;

const NATIVE_LIB_RS: &str = r#"//! Minimal Winelib application: calls Windows APIs on two Wine threads.

#[allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]
mod windows {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

fn report() -> winelib::Result<u32> {
    let mut time = windows::mem::new(windows::SYSTEMTIME::default())?;
    // SAFETY: `time` is writable storage borrowed only during the call.
    unsafe { windows::GetSystemTime(&mut *time) };
    let tid = unsafe { windows::GetCurrentThreadId() };
    println!("winelib: wine-tid={tid} utc-year={}", time.wYear);
    Ok(tid)
}

#[winelib::main]
fn main() -> winelib::Result<()> {
    let startup = winelib::startup_thread_id();
    let owner = report()?;
    assert_eq!(owner, startup);
    let worker = winelib::thread::spawn(report)
        .join()
        .expect("worker thread panicked")?;
    assert_ne!(owner, worker);
    Ok(())
}
"#;

const WOW64_BUILD_RS: &str = r#"fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    winelib_bindgen::wow64_app()
        .bindings(
            "windows",
            winelib_bindgen::builder().filters(["GetCurrentThreadId", "GetSystemTime"]),
        )
        .write();
}
"#;

const WOW64_LIB_RS: &str = r#"//! Minimal paired WoW64 application. `#[winelib::main]` includes the
//! generated `windows` module from `wow64_app()`.

fn report() -> winelib::Result<u32> {
    let mut time = windows::mem::new(windows::SYSTEMTIME::default())?;
    // SAFETY: `time` is writable storage borrowed only during the call.
    unsafe { windows::GetSystemTime(&mut *time) };
    let tid = unsafe { windows::GetCurrentThreadId() };
    println!("winelib wow64: wine-tid={tid} utc-year={}", time.wYear);
    Ok(tid)
}

#[winelib::main]
fn main() -> winelib::Result<()> {
    let startup = winelib::startup_thread_id();
    let owner = report()?;
    assert_eq!(owner, startup);
    let worker = winelib::thread::spawn(report)
        .join()
        .expect("worker thread panicked")?;
    assert_ne!(owner, worker);
    Ok(())
}
"#;

const DUAL_BUILD_RS: &str = r#"fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let mut windows = winelib_bindgen::builder();
    windows.filters(["GetCurrentThreadId", "GetSystemTime"]);
    winelib_bindgen::app()
        .bindings("windows", &windows)
        .write();
}
"#;

const DUAL_LIB_RS: &str = r#"//! Minimal multi-ABI application. Select the backend with `--win64` or
//! `--wow64` (`--aarch64` is available on Linux AArch64).

#[winelib::for_abi(win32, win64, aarch64)]
mod app {
    fn report() -> winelib::Result<u32> {
        let mut time = api::windows::mem::new(api::windows::SYSTEMTIME::default())?;
        // SAFETY: `time` is writable storage borrowed only during the call.
        unsafe { api::windows::GetSystemTime(&mut *time) };
        let tid = unsafe { api::windows::GetCurrentThreadId() };
        println!("winelib dual: wine-tid={tid} utc-year={}", time.wYear);
        Ok(tid)
    }

    pub fn run() -> winelib::Result<()> {
        let startup = winelib::startup_thread_id();
        let owner = report()?;
        assert_eq!(owner, startup);
        let worker = winelib::thread::spawn(report)
            .join()
            .expect("worker thread panicked")?;
        assert_ne!(owner, worker);
        Ok(())
    }
}

#[winelib::main]
fn main() -> winelib::Launch {
    match std::env::args().nth(1).as_deref() {
        None | Some("--win64" | "win64") => winelib::Launch::win64(app::win64::run),
        Some("--wow64" | "wow64") => winelib::Launch::wow64(app::win32::run),
        #[cfg(target_arch = "aarch64")]
        Some("--aarch64" | "aarch64") => winelib::Launch::aarch64(app::aarch64::run),
        Some(other) => {
            eprintln!("unknown backend {other:?}; expected --win64, --wow64 or --aarch64");
            winelib::Launch::exit(2)
        }
    }
}
"#;

const DLL_CONTRACT_RS: &str = r#"pub type Add = unsafe extern "system" fn(u32, u32) -> u32;

pub mod exports {
    pub use super::Add as add_v1;
    pub use super::Add as add_v2;
}
"#;

const DLL_PROVIDER_MANIFEST: &str = r#"[package]
name = "sample-provider"
version = "0.1.0"
edition = "2021"
publish = false

[lib]
crate-type = ["cdylib"]
"#;

const DLL_PROVIDER_LIB_RS: &str = r#"#![allow(dead_code)]

// Shared with the caller's `build.rs` and `src/lib.rs` through `contract.rs`.
include!("../../contract.rs");

const _: exports::add_v1 = add_v1;
const _: exports::add_v2 = add_v2;

#[no_mangle]
pub extern "system" fn add_v1(left: u32, right: u32) -> u32 {
    left.wrapping_add(right)
}

#[no_mangle]
pub extern "system" fn add_v2(left: u32, right: u32) -> u32 {
    left.wrapping_add(right)
}
"#;

const DLL_BUILD_RS: &str = r#"fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=contract.rs");
    winelib_bindgen::builder()
        .abi(include_str!("contract.rs"))
        .dynamic_library_name("Sample")
        .optional("add_v2")
        .write();
}
"#;

const DLL_LIB_RS: &str = r#"//! Load a custom Windows DLL through the shared `contract.rs` ABI.

#[allow(dead_code, non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]
mod sample {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

#[winelib::main]
fn main() -> winelib::Result<()> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| r"Z:\app\sample_provider.dll".to_owned());
    // SAFETY: pass a trusted DLL whose exports match `contract.rs`.
    let api = unsafe { sample::Sample::load(&path) }.expect("load sample_provider.dll");
    let sum = unsafe { api.add_v1(20, 22) };
    assert_eq!(sum, 42);
    assert!(api.has_add_v2());
    let latest = unsafe { api.add_v2(20, 22) };
    assert_eq!(latest, Some(42));
    println!("winelib dll: add_v1(20, 22) = {sum}");
    Ok(())
}
"#;

const CALLBACK_BUILD_RS: &str = r#"fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    winelib_bindgen::builder()
        .filters([
            "GetCurrentThreadId",
            "SetTimer",
            "KillTimer",
            "PeekMessageW",
            "DispatchMessageW",
        ])
        .write();
}
"#;

const CALLBACK_LIB_RS: &str = r#"//! Register a thread timer and receive its callback after `SetTimer` returns.

use std::{cell::Cell, ptr, time::{Duration, Instant}};

#[allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]
mod windows {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

thread_local! {
    static TIMER_TICKS: Cell<u32> = const { Cell::new(0) };
}

#[winelib::callback]
fn on_timer(_window: windows::HWND, _id: u32, _tick: usize, _elapsed: u32) {
    assert_eq!(
        unsafe { windows::GetCurrentThreadId() },
        winelib::startup_thread_id()
    );
    TIMER_TICKS.set(TIMER_TICKS.get() + 1);
}

#[winelib::main]
fn main() -> winelib::Result<()> {
    let mut message = windows::mem::new(windows::MSG::default())?;
    // SAFETY: the entry is static and uses no borrowed registration state.
    let id = unsafe { windows::SetTimer(ptr::null_mut(), 0, 10, Some(on_timer)) };
    assert_ne!(id, 0);
    let deadline = Instant::now() + Duration::from_secs(2);
    while TIMER_TICKS.get() == 0 && Instant::now() < deadline {
        // SAFETY: `message` is writable storage borrowed only during the call.
        let pending = unsafe {
            windows::PeekMessageW(&mut *message, ptr::null_mut(), 0x113, 0x113, 1)
        };
        if pending != 0 {
            // SAFETY: dispatch the message just removed from this thread queue.
            unsafe { windows::DispatchMessageW(&*message) };
        } else {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    // SAFETY: stop the timer registered above before returning.
    assert_ne!(unsafe { windows::KillTimer(ptr::null_mut(), id) }, 0);
    let ticks = TIMER_TICKS.get();
    assert!(ticks > 0, "timer callback was not delivered");
    println!("winelib callback: timer delivered {ticks} time(s)");
    Ok(())
}
"#;

const COM_BUILD_RS: &str = r#"use winelib_bindgen::ComReturn::Bstr;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let mut bindings = winelib_bindgen::builder();
    bindings
        .filters([
            "CoInitializeEx",
            "CoUninitialize",
            "GetCurrentThreadId",
            "CreateStreamOnHGlobal",
            "SysAllocStringLen",
            "SysStringLen",
            "SysStringByteLen",
            "SysFreeString",
        ])
        .com_interface(
            "unknwn.h",
            "IUnknown",
            &["QueryInterface", "AddRef", "Release"],
            false,
        )
        .com_interface("objidl.h", "ISequentialStream", &["Write"], false)
        .com_interface("objidl.h", "IStream", &[], false)
        .com_interface(
            "oaidl.h",
            "IErrorInfo",
            &["GetDescription", "GetSource", "GetHelpFile"],
            true,
        )
        .com_projection(&[])
        .com_implement(&["IErrorInfo"])
        .com_typed(
            "IErrorInfo",
            &[
                ("GetDescription", Bstr),
                ("GetSource", Bstr),
                ("GetHelpFile", Bstr),
            ],
        );
    bindings.write();
}
"#;

const COM_LIB_RS: &str = r#"//! Initialize a COM apartment, write to a Wine stream, and implement IErrorInfo.

use std::{ffi::c_void, ptr};
use w::com::{self, Implement, Interface, IStream, IUnknown, BSTR};

const E_POINTER: i32 = 0x80004003u32 as i32;
// Includes an embedded NUL and a non-BMP character.
const DESCRIPTION: &[u16] = &[0x41, 0, 0xd83d, 0xde03];

#[allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]
mod w {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

#[winelib::implement(com::IErrorInfo)]
struct ErrorInfo;

impl com::IErrorInfo_Impl for ErrorInfo {
    unsafe fn GetGUID(&self, out: *mut w::GUID) -> i32 {
        if out.is_null() {
            return E_POINTER;
        }
        *out = w::GUID::default();
        0
    }

    fn GetDescription(&self) -> com::Result<BSTR> {
        unsafe { BSTR::from_wide(DESCRIPTION) }
    }

    fn GetSource(&self) -> com::Result<BSTR> {
        unsafe { BSTR::from_wide(&[]) }
    }

    fn GetHelpFile(&self) -> com::Result<BSTR> {
        Ok(unsafe { BSTR::from_raw(ptr::null_mut()) })
    }

    unsafe fn GetHelpContext(&self, out: *mut u32) -> i32 {
        if out.is_null() {
            return E_POINTER;
        }
        *out = 0;
        0
    }
}

fn apartment() -> winelib::Result<()> {
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: balances the successful CoInitializeEx on this thread.
            unsafe { w::CoUninitialize() };
        }
    }

    // SAFETY: pass null reserved and request a single-threaded apartment.
    assert!(matches!(
        unsafe { w::CoInitializeEx(ptr::null_mut(), 2) },
        0 | 1
    ));
    let _apartment = Apartment;

    let mut slot = w::mem::new(ptr::null_mut::<c_void>())?;
    // SAFETY: `slot` is writable storage for the returned stream pointer.
    assert_eq!(
        unsafe { w::CreateStreamOnHGlobal(Default::default(), 1, &mut *slot) },
        0
    );
    // SAFETY: the successful call returned one owned stream reference.
    let stream = unsafe { IStream::from_raw(*slot) }.expect("CreateStreamOnHGlobal returned null");
    let identity = stream.cast::<IUnknown>().expect("IStream as IUnknown");
    assert_eq!(identity.as_raw(), stream.as_raw());
    let data = w::mem::new(42u32)?;
    let mut written = w::mem::new(0u32)?;
    // SAFETY: data is readable for four bytes and `written` is writable output.
    assert_eq!(
        unsafe {
            w::ISequentialStream_Write(
                stream.as_raw(),
                ptr::from_ref(&*data).cast(),
                4,
                &mut *written,
            )
        },
        0
    );
    assert_eq!(*written, 4);
    drop(identity);
    drop(stream);

    // SAFETY: the apartment is initialized and this object stays on this thread.
    let object = unsafe { ErrorInfo.into_com() }.expect("create IErrorInfo object");
    let info = object.cast::<com::IErrorInfo>().expect("cast IErrorInfo");
    // SAFETY: each vtable call runs on the owning STA with a valid interface.
    let description = unsafe { info.GetDescription() }.expect("GetDescription");
    assert_eq!(description.as_wide(), DESCRIPTION);
    assert!(unsafe { info.GetSource() }.expect("GetSource").is_empty());
    assert!(unsafe { info.GetHelpFile() }.expect("GetHelpFile").is_empty());
    println!(
        "winelib com: written={} description-units={}",
        *written,
        description.as_wide().len()
    );
    drop(info);
    drop(object);
    drop(description);
    Ok(())
}

#[winelib::main]
fn main() -> winelib::Result<()> {
    apartment()
}
"#;
