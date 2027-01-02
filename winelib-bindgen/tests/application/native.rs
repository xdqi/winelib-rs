//! Win64 ABI import stubs, not a Wine process.
extern crate self as winelib;
pub use runtime::__macros;
pub use runtime::{abi, error, matches_selection, native};
use std::{
    cell::Cell,
    ffi::{c_void, CStr},
    sync::atomic::{AtomicUsize, Ordering},
};

thread_local! {
    static LAST: Cell<u32> = const { Cell::new(0) };
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
}
static FREED: AtomicUsize = AtomicUsize::new(0);

pub mod thread {
    pub fn active() -> bool {
        super::ACTIVE.get()
    }
    pub fn active_native() -> bool {
        active()
    }
    pub fn require() {
        assert!(active());
    }
    pub fn require_native() {
        require();
    }
}

pub mod api {
    include!("bindings.rs");
}
#[allow(non_snake_case, non_camel_case_types)]
pub mod windows {
    include!("windows.rs");
}
#[runtime::callback]
fn window_proc(_: windows::HWND, _: u32, _: usize, lparam: isize) -> isize {
    lparam
}

#[export_name = "__winelib_kernel32$LoadLibraryW"]
unsafe extern "win64" fn load(name: *const u16) -> *mut c_void {
    LAST.set(126);
    match unsafe { name.read() } {
        65 => 1usize as _,
        66 => 2usize as _,
        _ => core::ptr::null_mut(),
    }
}
#[export_name = "__winelib_kernel32$GetLastError"]
extern "win64" fn get() -> u32 {
    LAST.get()
}
#[export_name = "__winelib_kernel32$SetLastError"]
extern "win64" fn set(code: u32) {
    LAST.set(code);
}
#[export_name = "__winelib_kernel32$FreeLibrary"]
extern "win64" fn unload(_: *mut c_void) -> i32 {
    FREED.fetch_add(1, Ordering::SeqCst);
    LAST.set(999);
    1
}
#[export_name = "__winelib_kernel32$GetProcAddress"]
unsafe extern "win64" fn find(module: *mut c_void, name: *const u8) -> *const () {
    LAST.set(127);
    match unsafe { CStr::from_ptr(name.cast()) }.to_bytes() {
        b"call" if module as usize == 1 => call as *const (),
        b"read" => read as *const (),
        b"zero" => zero as *const (),
        _ => core::ptr::null(),
    }
}
unsafe extern "win64" fn zero() -> i32 {
    0
}
unsafe extern "win64" fn read(_: api::View, _: *mut *const usize) -> *const usize {
    core::ptr::null()
}
unsafe extern "win64" fn call(
    process: api::Process,
    data: api::Buffer,
    n: usize,
    delta: isize,
    hook: api::Maybe,
) -> api::Process {
    let result = unsafe { hook.unwrap()(process, data, n, delta) };
    LAST.set(0x8888);
    result
}
#[runtime::callback]
fn visit(process: api::Process, data: api::Buffer, n: usize, delta: isize) -> api::Process {
    assert_eq!((get(), n, delta), (0x6666, usize::MAX, isize::MIN));
    assert!(data.addr() > u32::MAX as usize);
    process
}

fn main() {
    use api::Engine;
    use error::{Error, Win32Error};
    fn shared<T: Send + Sync + 'static>() {}
    shared::<Engine>();
    ACTIVE.set(true);
    LAST.set(0x6666);
    let header = abi!(api::Header {
        size: struct_size!(),
        length: usize::MAX
    });
    assert_eq!((header.size, header.length), (16, usize::MAX));
    let class = abi!(windows::WNDCLASSEXW {
        cbSize: struct_size!(),
        lpfnWndProc: Some(window_proc),
        lpszClassName: runtime::w!("Window"),
        ..Default::default()
    });
    assert_eq!(class.cbSize, 80);
    assert!(class.lpfnWndProc.is_some());
    let data: api::mem::Box<u32> = Box::new(42);
    unsafe {
        assert_eq!(
            Engine::load("X").err(),
            Some(Error::Module(Win32Error(126)))
        );
        let error = Error::MissingExport {
            name: "call",
            code: Win32Error(127),
        };
        assert_eq!(Engine::load("B").err(), Some(error));
        assert_eq!(Engine::load_resident("B").err(), Some(error));
        assert_eq!((get(), FREED.load(Ordering::SeqCst)), (0x6666, 1));
        let owner = Engine::load("A").unwrap();
        assert_eq!((owner.zero(), owner.missing()), (Some(0), None));
        assert_eq!(get(), 0x6666);
        let p = core::ptr::from_ref(&*data).cast_mut().cast();
        assert_eq!(owner.call(p, p, usize::MAX, isize::MIN, Some(visit)), p);
        drop(owner);
        assert_eq!((get(), FREED.load(Ordering::SeqCst)), (0x8888, 2));
        let inactive_drop = Engine::load("A").unwrap();
        std::thread::spawn(move || drop(inactive_drop))
            .join()
            .unwrap();
        assert_eq!(FREED.load(Ordering::SeqCst), 2);
    }
}
