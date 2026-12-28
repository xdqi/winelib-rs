//! Unix entry points and a synchronous PE32 call on the original Wine stack.
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

#[cfg(not(all(
    target_arch = "x86_64",
    target_os = "linux",
    target_pointer_width = "64"
)))]
compile_error!("requires Linux x86-64");

mod app;
mod arena;
mod lowmem;
mod stack;
use stack::STATUS_UNSUCCESSFUL;

#[repr(C)]
struct Startup {
    callback: u64,
    windows_tid: u32,
    exit_code: i32,
}

#[repr(C)]
struct Call {
    callback: u64,
    value: u32,
    windows_tid: u32,
    buffer: u32,
    length: u32,
}

#[repr(C)]
struct Reply {
    value: u32,
    linux_tid: u32,
}

const _: () =
    assert!(size_of::<Startup>() == 16 && size_of::<Call>() == 24 && size_of::<Reply>() == 8);

// Wine 10's KeUserDispatchCallback is an inline wrapper around this Unix symbol.
const NT_USER_CALL_DISPATCH_CALLBACK: u32 = 0;

unsafe extern "C" {
    fn KeUserModeCallback(
        id: u32,
        args: *const Call,
        len: u32,
        result: *mut *const Reply,
        result_len: *mut u32,
    ) -> i32;
    fn gettid() -> i32;
}

type Entry = unsafe extern "C" fn(*mut c_void) -> i32;

#[no_mangle]
pub static __wine_unix_call_wow64_funcs: [Entry; 2] = [start, nested];

unsafe extern "C" fn start(args: *mut c_void) -> i32 {
    let args = args.cast::<Startup>();
    let startup = args.read_unaligned();
    let tid = gettid();
    stack::run(|| match app::run(&startup, tid) {
        Ok(code) if gettid() == tid => {
            (&raw mut (*args).exit_code).write_unaligned(code);
            0
        }
        Ok(_) => STATUS_UNSUCCESSFUL,
        Err(status) => status,
    })
}

impl Startup {
    fn call_pe32(&self, value: u32, tid: i32, bytes: &mut [u8]) -> Result<u32, i32> {
        let call = Call {
            callback: self.callback,
            value,
            windows_tid: self.windows_tid,
            buffer: u32::try_from(bytes.as_mut_ptr().expose_provenance())
                .map_err(|_| STATUS_UNSUCCESSFUL)?,
            length: u32::try_from(bytes.len()).map_err(|_| STATUS_UNSUCCESSFUL)?,
        };
        let mut reply = Reply {
            value: 0,
            linux_tid: 0,
        };
        let status = stack::on_wine(|| unsafe {
            let mut result = ptr::null();
            let mut len = 0;
            let status = KeUserModeCallback(
                NT_USER_CALL_DISPATCH_CALLBACK,
                &call,
                size_of::<Call>() as u32,
                &mut result,
                &mut len,
            );
            if status != 0 {
                return status;
            }
            if result.is_null() || len as usize != size_of::<Reply>() {
                return STATUS_UNSUCCESSFUL;
            }
            // The result belongs to the guest callback stack. Copy it immediately.
            reply = result.read_unaligned();
            0
        });
        if status != 0 {
            return Err(status);
        }
        if tid <= 0 || reply.linux_tid != tid as u32 || unsafe { gettid() } != tid {
            return Err(STATUS_UNSUCCESSFUL);
        }
        Ok(reply.value)
    }
}

unsafe extern "C" fn nested(args: *mut c_void) -> i32 {
    stack::on_app(|| {
        let args = args.cast::<Reply>();
        let mut reply = args.read_unaligned();
        match app::callback(reply.value) {
            Ok(value) => {
                reply.value = value;
                reply.linux_tid = gettid() as u32;
                args.write_unaligned(reply);
                0
            }
            Err(status) => status,
        }
    })
}
