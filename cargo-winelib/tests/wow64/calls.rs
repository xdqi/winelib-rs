//! Exercise the generated methods, including failed calls, on the real PE32 thread.
use super::arena::Arena;
use super::guest::{Ptr32, Wow64, Wow64Reply};
use super::stack::STATUS_UNSUCCESSFUL;
use super::typed::WowBox;
use super::winelib_error::{Error, NtStatus};
use super::{invoke, Startup};

const INVALID_PARAMETER: i32 = 0xc000000d_u32 as i32;

pub fn check(startup: &Startup, arena: &Arena<'_>) -> Result<(), i32> {
    let api = startup.api();
    // Keep the real callback, but corrupt the length, TID, tag or address.
    // All four requests must fail before GetProcessId, then a valid one must work.
    let test = |change: fn(&mut Vec<u64>)| {
        Wow64::new(startup.api_callback, startup.windows_tid, move |words| {
            let mut request = words.to_vec();
            change(&mut request);
            unsafe { invoke::<Wow64Reply, _>(&request[..]) }
        })
    };
    let process = unsafe { api.GetCurrentProcess()?.value };
    let bad = NtStatus(INVALID_PARAMETER);
    for (result, expected) in unsafe {
        [
            test(|w| w.truncate(2)).GetProcessId(process),
            test(|w| w[1] ^= 1).GetProcessId(process),
            test(|w| w[1] &= u64::from(u32::MAX)).GetProcessId(process),
            test(|w| w[2] |= 1 << 32).GetProcessId(process),
        ]
    }
    .into_iter()
    .zip([
        Error::Rejected(bad),
        Error::WrongThread(bad),
        Error::ProtocolMismatch,
        Error::Rejected(bad),
    ]) {
        if result.err() != Some(expected) {
            return Err(STATUS_UNSUCCESSFUL);
        }
    }
    // SAFETY: all calls are synchronous on the original thread. The pseudo-handle
    // is used only in this process; the two buffers are disjoint and live.
    unsafe {
        let pid = api.GetProcessId(process)?.value;
        let high = 0x8100_0000_0000_0000;
        if process.addr() != u32::MAX
            || pid == 0
            || pid != api.GetCurrentProcessId()?.value
            || api.GetCurrentThreadId()?.value != startup.windows_tid
            || api.MulDiv(-21, 4, 2)?.value != -42
            || api.VerSetConditionMask(high, 1, 1)?.value != high | 1
            || api.SetLastError(0xdead_beef)?.last_error != 0xdead_beef
        {
            eprintln!("WoW64 bindgen: scalar, thread, handle or last-error mismatch");
            return Err(STATUS_UNSUCCESSFUL);
        }

        let mut input = WowBox::new_in([0x41i8, -30, -126, -84], arena)?;
        let mut output = WowBox::new_in([0xffffu16; 3], arena)?;
        let src = Ptr32::try_from_slice(&mut input[..])?;
        let dst = Ptr32::try_from_slice(&mut output[..])?;
        // A zero input length fails at the Win32 layer, not at the transport.
        let bad = api.MultiByteToWideChar(65001, 0, src, 0, Ptr32::null(), 0)?;
        let count = api.MultiByteToWideChar(65001, 0, src, 4, Ptr32::null(), 0)?;
        let written = api.MultiByteToWideChar(65001, 0, src, 4, dst, 2)?;
        if bad.value != 0
            || bad.last_error != 87
            || count.value != 2
            || written.value != 2
            || *output != [0x41, 0x20ac, 0xffff]
        {
            eprintln!(
                "MultiByteToWideChar: error={}, count={}, written={}, output={:?}",
                bad.last_error, count.value, written.value, *output
            );
            return Err(STATUS_UNSUCCESSFUL);
        }
    }
    println!("WoW64 bindgen: scalar, handle, buffer, last-error and rejection checks passed");
    Ok(())
}
