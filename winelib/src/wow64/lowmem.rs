//! One Wine-managed allocation, borrowed synchronously by PE32.
use super::winelib_error::{Error, NtStatus};
use super::{stack, STATUS_UNSUCCESSFUL};
use std::{mem::size_of, ptr, slice};

const CURRENT_PROCESS: isize = -1;
const SYSTEM_EMULATION_BASIC_INFORMATION: u32 = 62;
const MEMORY_BASIC_INFORMATION: u32 = 0;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_FREE: u32 = 0x10000;
const MEM_TOP_DOWN: u32 = 0x100000;
const PAGE_READWRITE: u32 = 4;

// The Unix ntdll exports use the native x86-64 layout, even for WoW64 queries.
#[repr(C)]
#[derive(Default)]
struct SystemBasicInfo {
    reserved: [u32; 6],
    granularity: usize,
    lowest: usize,
    highest: usize,
    affinity: usize,
    processors: u8,
}

#[repr(C)]
#[derive(Default)]
struct MemoryBasicInfo {
    base: usize,
    allocation_base: usize,
    allocation_protect: u32,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
}

const _: () = assert!(size_of::<SystemBasicInfo>() == 64 && size_of::<MemoryBasicInfo>() == 48);

unsafe extern "C" {
    fn NtQuerySystemInformation(
        class: u32,
        info: *mut SystemBasicInfo,
        len: u32,
        used: *mut u32,
    ) -> i32;
    fn NtAllocateVirtualMemory(
        process: isize,
        base: *mut *mut u8,
        zero_bits: usize,
        size: *mut usize,
        flags: u32,
        protect: u32,
    ) -> i32;
    fn NtFreeVirtualMemory(process: isize, base: *mut *mut u8, size: *mut usize, flags: u32)
        -> i32;
    fn NtQueryVirtualMemory(
        process: isize,
        address: *const u8,
        class: u32,
        info: *mut MemoryBasicInfo,
        len: usize,
        used: *mut usize,
    ) -> i32;
}

fn release(base: *mut u8, verify: bool) -> i32 {
    stack::on_wine(|| unsafe {
        let mut address = base;
        let mut size = 0;
        let status = NtFreeVirtualMemory(CURRENT_PROCESS, &mut address, &mut size, MEM_RELEASE);
        // Only the isolated probe expects the region to stay free after
        // release. A concurrent allocator could immediately reuse the address.
        if status != 0 || !verify {
            return status;
        }
        // Query by address only; never dereference the released pointer.
        let mut info = MemoryBasicInfo::default();
        let mut used = 0;
        let status = NtQueryVirtualMemory(
            CURRENT_PROCESS,
            base,
            MEMORY_BASIC_INFORMATION,
            &mut info,
            size_of::<MemoryBasicInfo>(),
            &mut used,
        );
        if status != 0 {
            return status;
        }
        if used != size_of::<MemoryBasicInfo>() || info.state != MEM_FREE {
            return STATUS_UNSUCCESSFUL;
        }
        0
    })
}

/// Both results of an arena operation, after the mapping release was attempted.
#[must_use = "check both the operation and the cleanup result"]
#[derive(Debug)]
pub struct ArenaOutcome<T, E> {
    /// The closure's return value, unchanged even if releasing the mapping failed.
    pub result: Result<T, E>,
    /// `Err(Error::Release(status))` if the mapping could not be released.
    pub cleanup: Result<(), Error>,
}

/// Preserve the original single-result policy for both convenience methods.
pub fn with_arena<T, E: From<Error>>(
    len: u32,
    trace: bool,
    use_arena: impl FnOnce(&super::arena::Arena<'_>) -> Result<T, E>,
) -> Result<T, E> {
    into_result(with_arena_outcome(len, trace, use_arena))
}

fn into_result<T, E: From<Error>>(outcome: Result<ArenaOutcome<T, E>, Error>) -> Result<T, E> {
    let outcome = outcome.map_err(|error| match error {
        Error::InvalidMappingAndRelease(status) => {
            eprintln!("{}", Error::Release(status));
            Error::InvalidPointer
        }
        other => other,
    })?;
    match (outcome.result, outcome.cleanup) {
        (result, Ok(())) => result,
        (Ok(_), Err(cleanup)) => Err(cleanup.into()),
        (Err(primary), Err(cleanup)) => {
            eprintln!("{cleanup}");
            Err(primary)
        }
    }
}

/// The arena and all its blocks borrow the mapping. The closure cannot return them.
pub fn with_arena_outcome<T, E>(
    len: u32,
    trace: bool,
    use_arena: impl FnOnce(&super::arena::Arena<'_>) -> Result<T, E>,
) -> Result<ArenaOutcome<T, E>, Error> {
    if len == 0 {
        return Err(Error::InvalidLayout);
    }
    let mut info = SystemBasicInfo::default();
    let mut base = ptr::null_mut();
    let mut size = len as usize;
    let status = stack::on_wine(|| unsafe {
        let status = NtQuerySystemInformation(
            SYSTEM_EMULATION_BASIC_INFORMATION,
            &mut info,
            size_of::<SystemBasicInfo>() as u32,
            ptr::null_mut(),
        );
        if status != 0 {
            return status;
        }
        if info.highest == 0 || info.highest > u32::MAX as usize {
            return STATUS_UNSUCCESSFUL;
        }
        // Match Wine's WoW64 mask. Top-down placement exercises bit 31 on LAA images.
        let zero_bits = info.highest | 0x7fff_ffff;
        NtAllocateVirtualMemory(
            CURRENT_PROCESS,
            &mut base,
            zero_bits,
            &mut size,
            MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN,
            PAGE_READWRITE,
        )
    });
    if status != 0 {
        return Err(Error::Map(NtStatus(status)));
    }

    // Check the entire page-rounded mapping, not just the address we narrow to u32.
    let result = if !base.is_null()
        && base.addr() >= info.lowest
        && size >= len as usize
        && base
            .addr()
            .checked_add(size - 1)
            .is_some_and(|last| last <= info.highest)
    {
        if trace {
            println!(
                "WoW64 buffer: base={base:p} limit={:#x} bytes={len} mapped={size}",
                info.highest
            );
        }
        // The arena owns the exclusive borrow until every guest call has returned.
        let storage = unsafe { slice::from_raw_parts_mut(base.cast(), len as usize) };
        Some(use_arena(&super::arena::Arena::new(storage)))
    } else {
        None
    };
    // Release exactly once, including after validation or closure failure.
    let status = release(base, trace);
    if trace && status == 0 {
        println!("WoW64 buffer: MEM_FREE verified");
    }
    finish(result, status)
}

fn finish<T, E>(result: Option<Result<T, E>>, status: i32) -> Result<ArenaOutcome<T, E>, Error> {
    let Some(result) = result else {
        return Err(match status {
            0 => Error::InvalidPointer,
            code => Error::InvalidMappingAndRelease(NtStatus(code)),
        });
    };
    let cleanup = match status {
        0 => Ok(()),
        code => Err(Error::Release(NtStatus(code))),
    };
    Ok(ArenaOutcome { result, cleanup })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAILED: i32 = 0xc000000d_u32 as i32;

    #[test]
    fn release_does_not_erase_the_closure_result() {
        for result in [Ok(13), Err(Error::ArenaExhausted)] {
            for status in [0, FAILED] {
                let outcome = finish(Some(result), status).unwrap();
                let cleanup = if status == 0 {
                    Ok(())
                } else {
                    Err(Error::Release(NtStatus(FAILED)))
                };
                assert_eq!(outcome.result, result);
                assert_eq!(outcome.cleanup, cleanup);
                assert_eq!(
                    into_result(Ok(outcome)),
                    result.and_then(|v| cleanup.map(|()| v))
                );
            }
        }
    }

    #[test]
    fn invalid_mapping_never_produces_a_closure_result() {
        let invalid = |status| finish::<(), Error>(None, status);
        assert_eq!(invalid(0).unwrap_err(), Error::InvalidPointer);
        assert_eq!(
            invalid(FAILED).unwrap_err(),
            Error::InvalidMappingAndRelease(NtStatus(FAILED))
        );
        assert_eq!(into_result(invalid(FAILED)), Err(Error::InvalidPointer));
    }
}
