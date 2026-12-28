//! A single synchronous Wine test thread, before the first PE64 sample load.
mod mapping;
mod native;

use super::{gettid, invoke, stack, Arena, Ptr32, Startup, WowBox, FILETIME, SYSTEMTIME};
use native::Plan;
use stack::{STATUS_NO_MEMORY, STATUS_UNSUCCESSFUL as FAILED};
use std::ffi::CStr;

#[repr(C)]
#[derive(Clone, Copy)]
struct Info {
    base: u64,
    exports: [u64; 2],
    code_page: u32,
    ui_export: u32,
    version: [u8; 32],
}

const _: () = assert!(std::mem::size_of::<Info>() == 64);

pub struct Ready<'a>(&'a Startup);

// The PE32 fixture accepts only inspect, initialize and sample requests.
fn request(windows: &Startup, op: u32, a: u64, b: u64) -> [u64; 4] {
    [
        windows.native_callback,
        (u64::from(op) << 32) | u64::from(windows.windows_tid),
        a,
        b,
    ]
}

pub fn initialize(windows: &Startup) -> Result<Ready<'_>, i32> {
    // SAFETY: the mixed PE32 launcher supplies this callback and returns a copy
    // of the version string and two independently resolved PE64 addresses.
    let info: Info = unsafe { invoke(&request(windows, 0, 0, 0))? };
    let version = CStr::from_bytes_until_nul(&info.version)
        .ok()
        .and_then(|v| v.to_str().ok())
        .ok_or(FAILED)?;
    let plan = Plan::detect(version, info.ui_export == 1).ok_or_else(|| {
        eprintln!("Unsupported Wine version or UI export mismatch: {version:?}");
        FAILED
    })?;
    if info.code_page != 0 || info.ui_export > 1 {
        return Err(FAILED);
    }
    let init = mapping::initializers(plan, info.base, info.exports).ok_or_else(|| {
        eprintln!("No verified PE64 ntdll COFF initializers; refusing mixed calls");
        0xc000007au32 as i32
    })?;
    // SAFETY: resolve the complete plan before changing any state. These private
    // functions return void. Check observable effects, not a leftover register.
    let words = request(windows, 1, init.actctx.unwrap_or(0), init.locale);
    let [acp, default_bytes, ui_status, ui_bytes]: [u32; 4] = unsafe { invoke(&words)? };
    if acp == 0 || default_bytes == 0 || !plan.check_ui(ui_status, ui_bytes) {
        eprintln!("Invalid {plan:?} locale: ACP={acp}, default={default_bytes}, UI={ui_status:#x}/{ui_bytes}");
        return Err(FAILED);
    }
    println!("WoW64 mixed: Wine {version}, plan={plan:?}, ACP={acp}");
    Ok(Ready(windows))
}

impl Ready<'_> {
    pub fn check(&self, arena: &Arena<'_>, tid: i32, round: u32) -> Result<(), i32> {
        let api = self.0.api();
        let mut stamp = WowBox::new_in(u64::MAX, arena).ok_or(STATUS_NO_MEMORY)?;
        let mut time = WowBox::new_in(SYSTEMTIME::default(), arena).ok_or(STATUS_NO_MEMORY)?;
        let mut back = WowBox::new_in(FILETIME::default(), arena).ok_or(STATUS_NO_MEMORY)?;
        let address = stamp.as_mut_ptr32().addr();
        if round == 0 {
            println!("WoW64 mixed: shared FILETIME={address:#x}");
        }
        for sample in 0..2u64 {
            *stamp = u64::MAX;
            *time = SYSTEMTIME::default();
            *back = FILETIME::default();
            let words = request(self.0, 2, (u64::from(round) << 32) | sample, address.into());
            // SAFETY: all three low-memory owners stay live and disjoint. PE64 writes
            // one FILETIME, then PE32 reads those same eight bytes synchronously.
            let reply: [u64; 2] = unsafe { invoke(&words)? };
            if reply != [u64::from(address), *stamp]
                || *stamp == u64::MAX
                || *stamp <= 116444736000000000
            {
                return Err(FAILED);
            }
            let converted = unsafe {
                api.FileTimeToSystemTime(Ptr32::from_addr(address), time.as_mut_ptr32())?
            };
            let inverse =
                unsafe { api.SystemTimeToFileTime(time.as_mut_ptr32(), back.as_mut_ptr32())? };
            let got = (u64::from(back.dwHighDateTime) << 32) | u64::from(back.dwLowDateTime);
            // SYSTEMTIME has only millisecond precision.
            if converted.value != 1
                || inverse.value != 1
                || got != *stamp / 10_000 * 10_000
                || unsafe { gettid() } != tid
            {
                return Err(FAILED);
            }
        }
        Ok(())
    }
}
