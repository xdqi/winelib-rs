//! Use the same PE32 Rust DLL and contract as the native i386 check.
use super::{gettid, invoke, stack, Arena, Startup, WowBox};
use stack::{STATUS_NO_MEMORY, STATUS_UNSUCCESSFUL};
use std::{cell::Cell, ffi::c_void};

#[allow(dead_code, non_camel_case_types, non_snake_case)]
mod binding {
    include!(env!("WINELIB_DLL_BINDINGS"));
}
use binding::{LoadError, Ptr32, Row, Sample, Text, Wow64, Wow64Reply};

pub(super) unsafe extern "C" fn callback(data: *mut c_void) -> i32 {
    stack::on_app(|| unsafe { binding::dispatch_callback(data) })
}

pub(super) fn check(startup: &Startup, arena: &Arena<'_>, tid: i32) -> Result<(), i32> {
    const PATH: &str = r"Z:\app\i386-windows\sample_provider.dll";
    const INVALID: i32 = 0xc000000d_u32 as i32;
    let name = "sample_provider.dll\0".encode_utf16().collect::<Vec<_>>();
    let mut wide = WowBox::new_in([0u16; 32], arena).ok_or(STATUS_NO_MEMORY)?;
    wide[..name.len()].copy_from_slice(&name);
    let name = super::Ptr32::try_from_slice(&mut wide[..]).ok_or(STATUS_UNSUCCESSFUL)?;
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
        invoke(words)
    });
    // SAFETY: all DLL calls are synchronous. The path points at the staged
    // fixture, and all data remains in live, disjoint guest allocations.
    unsafe {
        if loaded()?
            || !matches!(
                Sample::load(&wine, "bad\0path"),
                Err(LoadError::InvalidPath)
            )
            || !matches!(
                Sample::load(&wine, r"Z:\app\absent.dll"),
                Err(LoadError::Module(126))
            )
            || !matches!(
                Sample::load(&wine, "kernel32.dll"),
                Err(LoadError::MissingExport {
                    name: "visit_v1",
                    code: 127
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
        let mut text = WowBox::new_in(*b"abc", arena).ok_or(STATUS_NO_MEMORY)?;
        let mut row = WowBox::new_in(
            Row {
                tag: 9,
                score: 1.5,
                name: Text {
                    data: Ptr32::try_from_slice(&mut text[..]).ok_or(STATUS_UNSUCCESSFUL)?,
                    len: 3,
                },
            },
            arena,
        )
        .ok_or(STATUS_NO_MEMORY)?;
        let ptr = Ptr32::try_from_ptr(&raw mut *row).ok_or(STATUS_UNSUCCESSFUL)?;
        let mut cookie = WowBox::new_in(0u32, arena).ok_or(STATUS_NO_MEMORY)?;
        let cookie_ptr = Ptr32::from_addr(cookie.as_mut_ptr32().addr());
        println!("WoW64 DLL: row={:#x}", ptr.addr());
        corrupt.set(true);
        if !matches!(api.visit_v1(ptr, None, Ptr32::null()), Err(INVALID))
            || api.visit_v1(ptr, None, Ptr32::null())?.value != 17
        {
            return Err(STATUS_UNSUCCESSFUL);
        }
        wrong_callback.set(true);
        if !matches!(api.visit_v1(ptr, None, Ptr32::null()), Err(INVALID)) {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let good = last_call.get();
        for word in [1, 2, 4] {
            let mut bad = good;
            bad[word] = match word {
                1 => bad[word] ^ 1,
                2 => close.get()[2], // already closed instance
                _ => 2,              // invalid callback marker
            };
            if !matches!(invoke::<Wow64Reply, _>(&bad), Err(INVALID)) {
                return Err(STATUS_UNSUCCESSFUL);
            }
        }
        let mut in_flight_close = close.get();
        in_flight_close[2] = good[2];
        if in_flight_close[2] == close.get()[2]
            || !matches!(invoke::<Wow64Reply, _>(&good[..5]), Err(INVALID))
        {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let count = Cell::new(0);
        let observer = |arg: Ptr32<c_void>, view: Ptr32<Row>| {
            if gettid() != tid
                || arg.addr() != cookie_ptr.addr()
                || view.addr() != ptr.addr()
                || (*view.as_ptr()).name.len != 3
                || *(*view.as_ptr()).name.data.as_ptr() != b'a'
                || startup.api().GetCurrentThreadId().map(|r| r.value) != Ok(startup.windows_tid)
            {
                return -1;
            }
            if count.get() == 0
                && !matches!(invoke::<Wow64Reply, _>(&in_flight_close), Err(INVALID))
            {
                return -4;
            }
            let scaled = api.scale_v1(0x4000_0000_0000_0001, 3);
            if scaled.ok().flatten().map(|r| r.value) != Some(0xc000_0000_0000_0003u64 as i64) {
                return -2;
            }
            let inner = api.visit_v1(view, Some(&|_, _| -8), Ptr32::null());
            if inner.map(|r| r.value) != Ok(-7) {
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
        if !matches!(invoke::<Wow64Reply, _>(&good), Err(INVALID))
            || next.visit_v1(ptr, None, Ptr32::null())?.value != 17
        {
            return Err(STATUS_UNSUCCESSFUL);
        }
        drop(next);
        if loaded()? {
            return Err(STATUS_UNSUCCESSFUL);
        }
    }
    println!("WoW64 DLL: 64 nested callbacks, dynamic exports and unload verified");
    Ok(())
}
