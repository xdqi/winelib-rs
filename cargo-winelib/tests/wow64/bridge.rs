//! Unix entry points and a synchronous PE32 call on the original Wine stack.
use std::ffi::c_void;
use std::mem::{size_of, size_of_val};
use std::ptr;

#[cfg(not(all(
    target_arch = "x86_64",
    target_os = "linux",
    target_pointer_width = "64"
)))]
compile_error!("requires Linux x86-64");

mod app;
mod arena;
mod calls;
#[cfg(dll)]
mod dll;
mod lowmem;
#[cfg(mixed)]
mod mixed;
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
use guest::{Ptr32, BLOB, FILETIME, SYSTEMTIME};
use stack::STATUS_UNSUCCESSFUL;
use typed::WowBox;

#[repr(C)]
struct Startup {
    callback: u64,
    api_callback: u64,
    windows_tid: u32,
    exit_code: i32,
    #[cfg(mixed)]
    native_callback: u64,
    #[cfg(dll)]
    dll_callback: u64,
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
#[derive(Clone, Copy)]
struct Reply {
    value: u32,
    linux_tid: u32,
}

const _: () = {
    assert!(size_of::<guest::Wow64Reply>() == 16);
    assert!(size_of::<Startup>() == if cfg!(any(mixed, dll)) { 32 } else { 24 });
    assert!(size_of::<Call>() == 16 && size_of::<Reply>() == 8);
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
        args: *const c_void,
        len: u32,
        result: *mut *const c_void,
        result_len: *mut u32,
    ) -> i32;
    fn gettid() -> i32;
}

type Entry = unsafe extern "C" fn(*mut c_void) -> i32;

#[no_mangle]
pub static __wine_unix_call_wow64_funcs: [Entry; 2 + cfg!(dll) as usize] = [
    start,
    nested,
    #[cfg(dll)]
    dll::callback,
];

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

// SAFETY: the caller must supply a valid callback frame and a matching,
// plain-data reply type. The guest result pointer expires on re-entry.
unsafe fn invoke<R: Copy, T: ?Sized>(args: &T) -> Result<R, i32> {
    let len = u32::try_from(size_of_val(args)).map_err(|_| STATUS_UNSUCCESSFUL)?;
    let mut reply = None;
    let status = stack::on_wine(|| {
        let mut result = ptr::null();
        let mut result_len = 0;
        let status = KeUserModeCallback(
            NT_USER_CALL_DISPATCH_CALLBACK,
            ptr::from_ref(args).cast(),
            len,
            &mut result,
            &mut result_len,
        );
        if status != 0 {
            return status;
        }
        if result.is_null() || result_len as usize != size_of::<R>() {
            return STATUS_UNSUCCESSFUL;
        }
        reply = Some(result.cast::<R>().read_unaligned());
        0
    });
    if status != 0 {
        return Err(status);
    }
    reply.ok_or(STATUS_UNSUCCESSFUL)
}

impl Startup {
    fn api(&self) -> guest::Wow64<impl Fn(&[u64]) -> Result<guest::Wow64Reply, i32>> {
        guest::Wow64::new(self.api_callback, self.windows_tid, |words| unsafe {
            invoke(words)
        })
    }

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
        // FILETIME counts 100 ns ticks. Advance 1001 ms per unit from 1970 UTC.
        let ticks = 116444736000000000u64 + 10010000 * u64::from(value);
        let mut file = WowBox::new_in(
            FILETIME {
                dwLowDateTime: ticks as u32,
                dwHighDateTime: (ticks >> 32) as u32,
            },
            arena,
        )
        .ok_or(stack::STATUS_NO_MEMORY)?;
        let api = self.api();
        let product = unsafe { api.MulDiv(value as i32, 3, 1)? }.value;
        if product != value as i32 * 3 {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let mut packet = WowBox::new_in(
            Packet {
                data: BLOB {
                    cbSize: length,
                    pBlobData: buffer,
                },
                value,
                product: product as u32,
                time: time_ptr,
            },
            arena,
        )
        .ok_or(stack::STATUS_NO_MEMORY)?;
        // Both directions use generated wrappers and live, disjoint low-memory objects.
        let converted = unsafe { api.FileTimeToSystemTime(file.as_mut_ptr32(), packet.time)? };
        if converted.value == 0 {
            eprintln!("FileTimeToSystemTime failed: {}", converted.last_error);
            return Err(STATUS_UNSUCCESSFUL);
        }
        *file = FILETIME::default();
        let back = unsafe { api.SystemTimeToFileTime(packet.time, file.as_mut_ptr32())? };
        if back.value == 0
            || (u64::from(file.dwHighDateTime) << 32 | u64::from(file.dwLowDateTime)) != ticks
        {
            return Err(STATUS_UNSUCCESSFUL);
        }
        // Keep the packet, output and byte buffer live for the entire synchronous call.
        let call = Call {
            callback: self.callback,
            packet: packet.as_mut_ptr32(),
            windows_tid: self.windows_tid,
        };
        let reply: Reply = unsafe { invoke(&call)? };
        if packet.product != value * 6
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
