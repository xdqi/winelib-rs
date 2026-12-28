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
mod typed;
#[allow(
    non_snake_case,
    non_camel_case_types,
    dead_code,
    clippy::upper_case_acronyms
)]
mod guest {
    include!(env!("WINELIB_GUEST_LAYOUTS"));
}
use arena::Arena;
use guest::{Ptr32, BLOB, SYSTEMTIME};
use stack::STATUS_UNSUCCESSFUL;
use typed::WowBox;

#[repr(C)]
struct Startup {
    callback: u64,
    windows_tid: u32,
    exit_code: i32,
}

#[repr(C)]
struct Call {
    callback: u64,
    packet: Ptr32<Packet>,
    windows_tid: u32,
}

// The custom protocol embeds an SDK record with an actual guest pointer.
#[repr(C)]
struct Packet {
    data: BLOB,
    value: u32,
    product: u32,
    time: Ptr32<SYSTEMTIME>,
}

#[repr(C)]
struct Reply {
    value: u32,
    linux_tid: u32,
}

const _: () = {
    assert!(size_of::<Startup>() == 16 && size_of::<Call>() == 16 && size_of::<Reply>() == 8);
    assert!(std::mem::offset_of!(Call, packet) == 8);
    assert!(size_of::<Packet>() == 20 && std::mem::align_of::<Packet>() == 4);
    assert!(std::mem::offset_of!(Packet, product) == 12);
    assert!(std::mem::offset_of!(Packet, time) == 16);
    assert!(size_of::<BLOB>() == 8 && std::mem::offset_of!(BLOB, pBlobData) == 4);
    assert!(size_of::<SYSTEMTIME>() == 16 && std::mem::align_of::<SYSTEMTIME>() == 2);
    assert!(std::mem::offset_of!(SYSTEMTIME, wMilliseconds) == 14);
};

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
    fn call_pe32(
        &self,
        arena: &Arena<'_>,
        value: u32,
        tid: i32,
        bytes: &mut [u8],
    ) -> Result<u32, i32> {
        let length = u32::try_from(bytes.len()).map_err(|_| STATUS_UNSUCCESSFUL)?;
        let buffer = Ptr32::try_from_slice(bytes).ok_or(STATUS_UNSUCCESSFUL)?;
        // Start with an impossible time so an omitted or partial write cannot pass.
        let sentinel = SYSTEMTIME {
            wYear: u16::MAX,
            wMonth: u16::MAX,
            wDayOfWeek: u16::MAX,
            wDay: u16::MAX,
            wHour: u16::MAX,
            wMinute: u16::MAX,
            wSecond: u16::MAX,
            wMilliseconds: u16::MAX,
        };
        let mut time = WowBox::new_in(sentinel, arena).ok_or(stack::STATUS_NO_MEMORY)?;
        let time_ptr = time.as_mut_ptr32();
        let mut packet = WowBox::new_in(
            Packet {
                data: BLOB {
                    cbSize: length,
                    pBlobData: buffer,
                },
                value,
                product: 0,
                time: time_ptr,
            },
            arena,
        )
        .ok_or(stack::STATUS_NO_MEMORY)?;
        // Keep the packet, output and byte buffer live for the entire synchronous call.
        let call = Call {
            callback: self.callback,
            packet: packet.as_mut_ptr32(),
            windows_tid: self.windows_tid,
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
        if packet.product != value * 3
            || packet.value != value
            || packet.data.cbSize != length
            || packet.data.pBlobData.as_ptr() != bytes.as_mut_ptr()
            || packet.time.addr() != time_ptr.addr()
        {
            eprintln!("Invalid PE32 update to the shared packet");
            return Err(STATUS_UNSUCCESSFUL);
        }
        // For the probe inputs 7..=70, the UTC date is Thursday, 1970-01-01.
        // Each step advances the clock by one second and one millisecond.
        let step = value as u16;
        let expected = [1970, 1, 4, 1, 0, step / 60, step % 60, step];
        let actual = [
            time.wYear,
            time.wMonth,
            time.wDayOfWeek,
            time.wDay,
            time.wHour,
            time.wMinute,
            time.wSecond,
            time.wMilliseconds,
        ];
        if actual != expected {
            eprintln!("FileTimeToSystemTime: expected {expected:?}, got {actual:?}");
            return Err(STATUS_UNSUCCESSFUL);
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
