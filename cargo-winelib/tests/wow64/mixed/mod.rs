//! Optional PE64 samples reached through a test-only PE32 export.
mod mapping;
mod native;

use crate::{
    dll::Owner,
    win::{self, mem},
};
use native::Plan;
use std::ffi::CStr;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Info {
    base: u64,
    exports: [u64; 2],
    code_page: u32,
    ui_export: u32,
    version: [u8; 32],
}
const _: () = assert!(size_of::<Info>() == 64);

// The test EXE writes exactly one Info, four u32s or two u64s, respectively.
unsafe fn request<T: Copy + Default>(owner: &Owner, op: u32, a: u64, b: u64) -> T {
    let mut out = mem::new(T::default()).unwrap();
    assert_eq!(
        unsafe { owner.test_native(op, a, b, (&raw mut *out).cast()) },
        0
    );
    *out
}

pub fn check(owner: &Owner) {
    let info: Info = unsafe { request(owner, 0, 0, 0) };
    let version = CStr::from_bytes_until_nul(&info.version)
        .unwrap()
        .to_str()
        .unwrap();
    let plan = Plan::detect(version, info.ui_export == 1).expect("unsupported Wine UI export");
    assert!(info.code_page == 0 && info.ui_export <= 1);
    let init = mapping::initializers(plan, info.base, info.exports)
        .expect("no verified PE64 ntdll COFF initializers; refusing mixed calls");
    let [acp, default_bytes, ui_status, ui_bytes]: [u32; 4] =
        unsafe { request(owner, 1, init.actctx.unwrap_or(0), init.locale) };
    assert!(acp != 0 && default_bytes != 0 && plan.check_ui(ui_status, ui_bytes));
    println!("WoW64 mixed: Wine {version}, plan={plan:?}, ACP={acp}");
    let tid = unsafe { win::GetCurrentThreadId() };
    for round in 0..64u64 {
        let mut stamp = mem::new(u64::MAX).unwrap();
        let mut time = mem::new(win::SYSTEMTIME::default()).unwrap();
        let mut back = mem::new(win::FILETIME::default()).unwrap();
        let address = (&raw mut *stamp).expose_provenance() as u64;
        if round == 0 {
            println!("WoW64 mixed: shared FILETIME={address:#x}");
        }
        for sample in 0..2u64 {
            *stamp = u64::MAX;
            // PE64 writes a FILETIME; PE32 reads the same eight bytes.
            let reply: [u64; 2] = unsafe { request(owner, 2, (round << 32) | sample, address) };
            assert_eq!(reply, [address, *stamp]);
            assert!(*stamp != u64::MAX && *stamp > 116444736000000000);
            unsafe {
                assert_eq!(
                    win::FileTimeToSystemTime((&raw const *stamp).cast(), &mut *time),
                    1
                );
                assert_eq!(win::SystemTimeToFileTime(&*time, &mut *back), 1);
                assert_eq!(win::GetCurrentThreadId(), tid);
            }
            let got = (u64::from(back.dwHighDateTime) << 32) | u64::from(back.dwLowDateTime);
            assert_eq!(got, *stamp / 10_000 * 10_000);
        }
    }
}
