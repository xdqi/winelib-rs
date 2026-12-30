//! Use the same PE32 Rust DLL and contract as the native i386 check.
use super::{gettid, invoke, stack, Arena, Startup, WowBox};
use stack::STATUS_UNSUCCESSFUL;
use std::{cell::Cell, ffi::c_void};

#[allow(dead_code, non_camel_case_types, non_snake_case)]
mod binding {
    include!(env!("WINELIB_DLL_BINDINGS"));
}
use binding::winelib_error::{Error, Execution, NtStatus, Win32Error};
use binding::{Ptr32, Row, Sample, Text, Wow64, Wow64Reply};

impl From<Error> for i32 {
    fn from(error: Error) -> Self {
        eprintln!("DLL probe failed: {error}");
        STATUS_UNSUCCESSFUL
    }
}

pub(super) unsafe extern "C" fn callback(data: *mut c_void) -> i32 {
    stack::on_app(|| unsafe { binding::dispatch_callback(data) })
}

pub(super) fn check(startup: &Startup, arena: &Arena<'_>, tid: i32) -> Result<(), i32> {
    const PATH: &str = r"Z:\app\i386-windows\sample_provider.dll";
    const INVALID: i32 = 0xc000000d_u32 as i32;
    let name = "sample_provider.dll\0".encode_utf16().collect::<Vec<_>>();
    let mut wide = WowBox::new_in([0u16; 32], arena)?;
    wide[..name.len()].copy_from_slice(&name);
    let name = super::Ptr32::try_from_slice(&mut wide[..])?;
    let loaded = || unsafe {
        startup
            .api()
            .GetModuleHandleW(name)
            .map(|r| !r.value.is_null())
    };
    // Record one valid close packet and one real call. Replaying with a
    // different module id exercises PE32 ownership checks independently of Rust.
    let corrupt = Cell::new(false);
    let close = Cell::new([0u64; 3]);
    let last_call = Cell::new([0u64; 6]);
    let wrong_callback = Cell::new(false);
    let lose_reply = Cell::new(false);
    let wine = Wow64::new(startup.dll_callback, startup.windows_tid, |words| unsafe {
        if words.len() == 3 {
            close.set(words.try_into().unwrap());
        }
        if words.len() == 6 {
            last_call.set(words.try_into().unwrap());
        }
        if wrong_callback.replace(false) {
            // Force a trampoline for a callback which the caller did not supply.
            // The Rust frame must reject this and the error must reach the host.
            let mut bad = words.to_vec();
            bad[4] = 1;
            return invoke::<Wow64Reply, _>(&bad[..]);
        }
        if corrupt.replace(false) {
            let mut bad = words.to_vec();
            bad[3] |= 1 << 32;
            return invoke::<Wow64Reply, _>(&bad[..]);
        }
        if lose_reply.replace(false) {
            let _: Wow64Reply = invoke(words)?;
            return Err(INVALID);
        }
        invoke(words)
    });
    // SAFETY: all DLL calls are synchronous. The path points at the staged
    // fixture, and all data remains in live, disjoint guest allocations.
    unsafe {
        if loaded()?
            || !matches!(Sample::load(&wine, "bad\0path"), Err(Error::InvalidPath))
            || !matches!(
                Sample::load(&wine, r"Z:\app\absent.dll"),
                Err(Error::Module(Win32Error(126)))
            )
            || !matches!(
                Sample::load(&wine, "kernel32.dll"),
                Err(Error::MissingExport {
                    name: "visit_v1",
                    code: Win32Error(127)
                })
            )
        {
            eprintln!("unexpected initial DLL state or load errors");
            return Err(STATUS_UNSUCCESSFUL);
        }
        let load = || {
            Sample::load(&wine, PATH).map_err(|e| {
                eprintln!("PE32 DLL load: {e:?}");
                STATUS_UNSUCCESSFUL
            })
        };
        let api = load()?;
        let other = load()?;
        drop(other);
        if !loaded()? || !api.has_scale_v1() || api.has_scale_v2() || api.scale_v2(2, 3)?.is_some()
        {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let mut text = WowBox::new_in(*b"abc", arena)?;
        let mut row = WowBox::new_in(
            Row {
                tag: 9,
                score: 1.5,
                name: Text {
                    data: Ptr32::try_from_slice(&mut text[..])?,
                    len: 3,
                },
            },
            arena,
        )?;
        let ptr = Ptr32::try_from_ptr(&raw mut *row)?;
        let mut cookie = WowBox::new_in(0u32, arena)?;
        let cookie_ptr = Ptr32::from_addr(cookie.as_mut_ptr32().addr());
        println!("WoW64 DLL: row={:#x}", ptr.addr());
        corrupt.set(true);
        let rejected = api.visit_v1(ptr, None, Ptr32::null()).err();
        if rejected != Some(Error::Rejected(NtStatus(INVALID)))
            || rejected.unwrap().execution() != Execution::NotExecuted
            || api.visit_v1(ptr, None, Ptr32::null())?.value != 17
        {
            return Err(STATUS_UNSUCCESSFUL);
        }
        wrong_callback.set(true);
        let failed = api.visit_v1(ptr, None, Ptr32::null()).err();
        // The PE32 trampoline returned zero and the real provider added one.
        if !matches!(
            failed,
            Some(Error::CallbackFailed {
                status: NtStatus(INVALID),
                value: 1,
                last_error: 0x1234_abcd,
            })
        ) || failed.unwrap().execution() != Execution::Returned
        {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let good = last_call.get();
        // Simulate losing the reply after the DLL ran the observer. The client
        // cannot use the status to claim rejection or silently retry the call.
        let visits = Cell::new(0);
        let visit = |_, _| {
            visits.set(visits.get() + 1);
            12
        };
        lose_reply.set(true);
        let lost = api.visit_v1(ptr, Some(&visit), Ptr32::null()).err();
        if lost != Some(Error::Transport(NtStatus(INVALID)))
            || lost.unwrap().execution() != Execution::Unknown
            || visits.get() != 1
        {
            return Err(STATUS_UNSUCCESSFUL);
        }
        println!("WoW64 DLL: rejected, returned and unknown distinguished for 0xc000000d");
        let rejected = |words: &[u64]| {
            let tag = (words[1] >> 32) as u32;
            let expected = if words[1] as u32 != startup.windows_tid {
                Error::WrongThread(NtStatus(INVALID))
            } else {
                Error::Rejected(NtStatus(INVALID))
            };
            invoke::<Wow64Reply, _>(words)
                .ok()
                .and_then(|r| r.checked(tag, false).err())
                == Some(expected)
        };
        for word in [1, 2, 4] {
            let mut bad = good;
            bad[word] = match word {
                1 => bad[word] ^ 1,
                2 => close.get()[2], // already closed instance
                _ => 2,              // invalid callback marker
            };
            if !rejected(&bad) {
                return Err(STATUS_UNSUCCESSFUL);
            }
        }
        let mut in_flight_close = close.get();
        in_flight_close[2] = good[2];
        if in_flight_close[2] == close.get()[2] || !rejected(&good[..5]) {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let count = Cell::new(0);
        let observer = |arg: Ptr32<c_void>, view: Ptr32<Row>| {
            if gettid() != tid
                || arg.addr() != cookie_ptr.addr()
                || view.addr() != ptr.addr()
                || view.try_with_ref(|row| {
                    row.name.data.try_with_slice(row.name.len, |s| s == b"abc")
                }) != Ok(Ok(true))
                || startup.api().GetCurrentThreadId().map(|r| r.value) != Ok(startup.windows_tid)
            {
                return -1;
            }
            if count.get() == 0 && !rejected(&in_flight_close) {
                return -4;
            }
            let scaled = api.scale_v1(0x4000_0000_0000_0001, 3);
            if scaled.ok().flatten().map(|r| r.value) != Some(0xc000_0000_0000_0003u64 as i64) {
                return -2;
            }
            let inner = api.visit_v1(view, Some(&|_, _| -8), Ptr32::null());
            if inner.map(|r| (r.value, r.last_error)) != Ok((-7, 0x1234_abcd)) {
                return -3;
            }
            count.set(count.get() + 1);
            *arg.as_ptr().cast::<u32>() += 1;
            12
        };
        for _ in 0..64 {
            if api.visit_v1(ptr, Some(&observer), cookie_ptr)?.value != 13 || gettid() != tid {
                return Err(STATUS_UNSUCCESSFUL);
            }
        }
        if count.get() != 64 || *cookie != 64 {
            return Err(STATUS_UNSUCCESSFUL);
        }
        api.close()?;
        if loaded()? {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let next = load()?;
        if !rejected(&good) || next.visit_v1(ptr, None, Ptr32::null())?.value != 17 {
            return Err(STATUS_UNSUCCESSFUL);
        }
        drop(next);
        if loaded()? {
            return Err(STATUS_UNSUCCESSFUL);
        }

        // Use a separate DLL to observe rollback and retention on the same lookup error.
        let missing = r"Z:\app\i386-windows\missing.dll";
        let mut missing_name = WowBox::new_in([0u16; 12], arena)?;
        for (unit, slot) in "missing.dll".encode_utf16().zip(missing_name.iter_mut()) {
            *slot = unit;
        }
        let missing_name = super::Ptr32::try_from_slice(&mut missing_name[..])?;
        let missing_loaded = || {
            startup
                .api()
                .GetModuleHandleW(missing_name)
                .map(|r| !r.value.is_null())
        };
        let expected = Error::MissingExport {
            name: "visit_v1",
            code: Win32Error(127),
        };
        if missing_loaded()?
            || Sample::load(&wine, missing).err() != Some(expected)
            || missing_loaded()?
            || Sample::load_resident(&wine, missing).err() != Some(expected)
            || !missing_loaded()?
        {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let resident = Sample::load_resident(&wine, PATH)?;
        if resident.visit_v1(ptr, None, Ptr32::null())?.value != 17 {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let retired = last_call.get();
        resident.close()?;
        if !loaded()? || !rejected(&retired) {
            return Err(STATUS_UNSUCCESSFUL);
        }
        println!("WoW64 DLL: resident close, stale ID and partial load verified");
    }
    println!("WoW64 DLL: 64 nested callbacks, dynamic exports and unload verified");
    Ok(())
}
