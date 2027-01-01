//! Only local anonymous reserve/commit and whole-view release are permitted
//! here. These are Linux SysV exports, not calls through the Windows dispatcher.

use crate::{Error, NtStatus, Result};
use std::{cell::Cell, ffi::c_void, ptr};

pub(super) const GRANULARITY: usize = 0x10000;
/// 47-bit Windows `HighestUserAddress` inclusive ceiling (`0x7fff_ffff_0000 - 1`).
pub(super) const WIN64_USER_LIMIT: usize = 0x7fff_fffe_ffff;
const PAGE: usize = 4096;
const CURRENT_PROCESS: isize = -1;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_TOP_DOWN: u32 = 0x100000;
const PAGE_READWRITE: u32 = 4;
const MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS: u64 = 1;

#[repr(C)]
pub(super) struct MemAddressRequirements {
    pub(super) lowest: *mut c_void,
    pub(super) highest: *mut c_void,
    pub(super) alignment: usize,
}

#[repr(C)]
pub(super) struct MemExtendedParameter {
    pub(super) kind: u64,
    pub(super) pointer: *mut c_void,
}

const _: () = {
    assert!(size_of::<MemAddressRequirements>() == 3 * size_of::<usize>());
    assert!(size_of::<MemExtendedParameter>() == 16);
    assert!(align_of::<MemExtendedParameter>() == 8);
    assert!(core::mem::offset_of!(MemExtendedParameter, kind) == 0);
    assert!(core::mem::offset_of!(MemExtendedParameter, pointer) == 8);
};

type Allocate = unsafe extern "C" fn(
    isize,
    *mut *mut u8,
    *mut usize,
    u32,
    u32,
    *mut MemExtendedParameter,
    u32,
) -> i32;
type Free = unsafe extern "C" fn(isize, *mut *mut u8, *mut usize, u32) -> i32;
type CurrentTeb = unsafe extern "C" fn() -> *mut u8;

pub(super) struct Vm {
    pub(super) lowest: usize,
    pub(super) limit: usize,
    pub(super) alloc: Allocate,
    pub(super) free: Free,
    pub(super) teb: CurrentTeb,
}

fn checked_limit_for(limit: usize, max: usize, low31: bool) -> Result<usize> {
    if !(GRANULARITY..=max).contains(&limit)
        || !limit
            .checked_add(1)
            .is_some_and(|end| end.is_multiple_of(GRANULARITY))
    {
        return Err(Error::InvalidPointer);
    }
    Ok(if low31 {
        limit.min(i32::MAX as usize)
    } else {
        limit
    })
}

pub(super) fn checked_limit(limit: usize) -> Result<usize> {
    let max = if cfg!(all(
        target_arch = "aarch64",
        winelib_memory = "mixed",
        not(winelib_target = "wow64")
    )) {
        WIN64_USER_LIMIT
    } else {
        u32::MAX as usize
    };
    checked_limit_for(limit, max, cfg!(winelib_memory = "low31"))
}

impl Vm {
    pub(super) fn load(lowest: usize, limit: usize) -> Result<Self> {
        let lowest = lowest
            .max(GRANULARITY)
            .checked_next_multiple_of(GRANULARITY)
            .ok_or(Error::InvalidPointer)?;
        if lowest >= limit {
            return Err(Error::InvalidPointer);
        }
        // SAFETY: resolve against the already loaded Unix module only. Keep
        // this reference for the lifetime of the process, including late frees.
        unsafe {
            let module = libc::dlopen(c"ntdll.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD);
            if module.is_null() {
                return Err(Error::ProtocolMismatch);
            }
            macro_rules! symbol {
                ($name:expr, $ty:ty) => {{
                    let address = libc::dlsym(module, $name.as_ptr());
                    if address.is_null() {
                        return Err(Error::ProtocolMismatch);
                    }
                    std::mem::transmute::<*mut c_void, $ty>(address)
                }};
            }
            Ok(Self {
                lowest,
                limit,
                alloc: symbol!(c"NtAllocateVirtualMemoryEx", Allocate),
                free: symbol!(c"NtFreeVirtualMemory", Free),
                teb: symbol!(c"NtCurrentTeb", CurrentTeb),
            })
        }
    }

    pub(super) fn map_ex(&self, bytes: usize) -> Result<(*mut u8, usize)> {
        let available = self.limit.checked_add(1).map_or_else(
            || (self.limit - self.lowest).saturating_add(1),
            |end| end.saturating_sub(self.lowest),
        );
        if bytes == 0 || bytes > available {
            return Err(Error::InvalidLayout);
        }
        // A tracing hook may itself allocate. It can use existing segments,
        // but must not recursively request another refill or mapping.
        thread_local! { static MAPPING: Cell<bool> = const { Cell::new(false) }; }
        if MAPPING.replace(true) {
            return Err(Error::AllocationFailed);
        }
        let mut base = ptr::null_mut();
        let mut size = bytes;
        let mut requirements = MemAddressRequirements {
            lowest: ptr::without_provenance_mut(self.lowest),
            highest: ptr::without_provenance_mut(self.limit),
            alignment: GRANULARITY,
        };
        let mut parameter = MemExtendedParameter {
            kind: MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS,
            pointer: ptr::from_mut(&mut requirements).cast(),
        };
        // Top-down placement exercises bit 31 when permitted. Pass the exact
        // inclusive ceiling via MEM_ADDRESS_REQUIREMENTS (ZeroBits masks round
        // up to 0x7fffffff/0xffffffff and can overshoot HighestUserAddress on
        // Wine 10/11), and still validate the actual result below.
        let status = unsafe {
            (self.alloc)(
                CURRENT_PROCESS,
                &mut base,
                &mut size,
                MEM_TOP_DOWN | MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
                &mut parameter,
                1,
            )
        };
        MAPPING.set(false);
        if status != 0 {
            return Err(Error::Map(NtStatus(status)));
        }
        if base.addr() < self.lowest
            || !base.addr().is_multiple_of(GRANULARITY)
            || size < bytes
            || !size.is_multiple_of(PAGE)
            || base
                .addr()
                .checked_add(size - 1)
                .is_none_or(|last| last > self.limit)
        {
            if !base.is_null() {
                unsafe { self.discard(base, size) };
            }
            return Err(Error::InvalidPointer);
        }
        Ok((base, size))
    }

    /// Release an unpublished view, accounting separately for cleanup failures.
    pub(super) unsafe fn discard(&self, base: *mut u8, bytes: usize) {
        if !unsafe { self.release(base) } {
            super::stats::record_discard_failure(bytes);
        }
    }

    /// Consume a whole mapping exactly once. Never query its state after the
    /// call: another thread could already own a new view at the same address.
    pub(super) unsafe fn release(&self, original: *mut u8) -> bool {
        let mut base = original;
        let mut size = 0;
        let status = unsafe { (self.free)(CURRENT_PROCESS, &mut base, &mut size, MEM_RELEASE) };
        if status != 0 {
            super::stats::record_release_failure();
            // Neither return the region to a pool nor enqueue an uncertain
            // release. Report without stdio locks, heap allocation or panic.
            use std::fmt::{self, Write};
            struct Stderr;
            impl Write for Stderr {
                fn write_str(&mut self, s: &str) -> fmt::Result {
                    unsafe { libc::write(2, s.as_ptr().cast(), s.len()) };
                    Ok(())
                }
            }
            let _ = writeln!(Stderr, "winelib: NtFreeVirtualMemory({original:p}) failed ({status:#x}); mapping quarantined");
            return false;
        }
        true
    }

    pub(super) fn preserve(&self) -> LastError {
        // SAFETY: NtCurrentTeb returns the invoking thread's TEB64 or null on
        // an unattached pthread. Save the real ABI slots, never a reply or a
        // dispatch-scoped cache. See Wine winternl.h TEB64 and TEB32.
        unsafe {
            let teb = (self.teb)();
            let mut saved = LastError {
                native: None,
                guest: None,
            };
            if !teb.is_null() {
                saved.native = Some(Slot::read(teb.add(0x68)));
                #[cfg(any(winelib_target = "wow64", winelib_target = "dual"))]
                {
                    let offset = teb.add(0x180c).cast::<i32>().read(); // WowTebOffset
                    if offset != 0 {
                        saved.guest = Some(Slot::read(teb.offset(offset as isize).add(0x34)));
                    }
                }
            }
            saved
        }
    }
}

pub(super) struct LastError {
    native: Option<Slot>,
    guest: Option<Slot>,
}

struct Slot(*mut u32, u32);

impl Slot {
    unsafe fn read(address: *mut u8) -> Self {
        let ptr = address.cast::<u32>();
        Self(ptr, unsafe { ptr.read_volatile() })
    }
}

impl Drop for LastError {
    fn drop(&mut self) {
        for Slot(address, value) in self.native.iter().chain(&self.guest) {
            // SAFETY: no thread handoff, detach or Windows dispatch occurs
            // within the guard. Restore only across implicit allocator work.
            unsafe { address.write_volatile(*value) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_limit_for_32bit() {
        let max = u32::MAX as usize;
        for valid in [0x7ffe_ffff, 0x7fff_ffff, 0xffff_ffff] {
            assert_eq!(checked_limit_for(valid, max, false).unwrap(), valid);
        }
        for invalid in [
            0,
            GRANULARITY,
            0x7ffe_1234,
            1usize << 32,
            0x1_0000_ffff,
            WIN64_USER_LIMIT,
            usize::MAX,
        ] {
            assert!(matches!(
                checked_limit_for(invalid, max, false),
                Err(Error::InvalidPointer)
            ));
        }
    }

    #[test]
    fn checked_limit_for_low31_clamps() {
        let max = u32::MAX as usize;
        assert_eq!(
            checked_limit_for(0x7ffe_ffff, max, true).unwrap(),
            0x7ffe_ffff
        );
        assert_eq!(
            checked_limit_for(0xfffe_ffff, max, true).unwrap(),
            0x7fff_ffff
        );
        assert_eq!(
            checked_limit_for(0xffff_ffff, max, true).unwrap(),
            0x7fff_ffff
        );
    }

    #[test]
    fn checked_limit_for_47bit() {
        for valid in [
            0x7fff_ffff,
            0xffff_ffff,
            0x0000_7fff_fffe_ffff,
            0x0000_0001_0000_ffff,
        ] {
            assert_eq!(
                checked_limit_for(valid, WIN64_USER_LIMIT, false).unwrap(),
                valid
            );
        }
        for invalid in [
            0x0000_7fff_ffff_ffff,
            0x0000_7fff_fffe_1234,
            0x0000_aaaa_0000_ffff,
            usize::MAX,
        ] {
            assert!(matches!(
                checked_limit_for(invalid, WIN64_USER_LIMIT, false),
                Err(Error::InvalidPointer)
            ));
        }
    }
}
