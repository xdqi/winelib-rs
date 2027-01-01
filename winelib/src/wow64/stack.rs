//! Synchronous stack switching on one Linux x86-64 Wine thread.
use std::arch::naked_asm;
use std::cell::Cell;
use std::ffi::c_void;
use std::ptr;

pub(super) const STATUS_UNSUCCESSFUL: i32 = 0xc0000001_u32 as i32;
const PAGE: usize = 4096; // Linux x86-64 base page size
const STACK: usize = 8 * 1024 * 1024;
pub(crate) const MAPPING: usize = STACK + 2 * PAGE;
const PROT_NONE: i32 = 0;
const PROT_READ_WRITE: i32 = 3;
#[cfg(target_os = "macos")]
const MAP_PRIVATE_ANONYMOUS: i32 = 0x0002 | 0x1000;
#[cfg(not(target_os = "macos"))]
const MAP_PRIVATE_ANONYMOUS: i32 = 0x02 | 0x20;
pub(super) const STATUS_NO_MEMORY: i32 = 0xc0000017_u32 as i32;

unsafe extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    fn munmap(addr: *mut u8, len: usize) -> i32;
}

#[derive(Clone, Copy)]
struct Pair {
    low: usize,
    high: usize,
    // The other side's last suspended call, not the top of its whole stack.
    other: *mut u8,
}

thread_local! {
    static ACTIVE: Cell<Option<Pair>> = const { Cell::new(None) };
}

pub fn contains(bytes: &[u8]) -> bool {
    ACTIVE.get().is_some_and(|pair| {
        let range = bytes.as_ptr_range();
        range.start.addr() >= pair.low && range.end.addr() <= pair.high
    })
}

/// Called once on Wine's Unix-call stack. Never unmap while executing on the mapping.
pub fn run(main: impl FnOnce() -> i32) -> i32 {
    if ACTIVE.get().is_some() {
        return STATUS_UNSUCCESSFUL;
    }
    unsafe {
        let base = mmap(
            ptr::null_mut(),
            MAPPING,
            PROT_NONE,
            MAP_PRIVATE_ANONYMOUS,
            -1,
            0,
        );
        if base.addr() == usize::MAX {
            return STATUS_NO_MEMORY;
        }
        let status = run_on(base, main);
        if munmap(base, MAPPING) != 0 {
            // The job may already have run. Never replace its result with a
            // failed-start indication, nor retry an uncertain unmap.
            unsafe extern "C" {
                fn write(fd: i32, data: *const c_void, len: usize) -> isize;
            }
            let message = b"winelib: failed to release application stack\n";
            write(2, message.as_ptr().cast(), message.len());
        }
        status
    }
}

/// # Safety
/// The caller owns a fresh, page-aligned mapping of MAPPING bytes. Neither
/// the guard pages nor the stack may be freed until this function returns.
pub(crate) unsafe fn run_on(base: *mut u8, main: impl FnOnce() -> i32) -> i32 {
    if ACTIVE.get().is_some() {
        return STATUS_UNSUCCESSFUL;
    }
    if mprotect(base, PAGE, PROT_NONE) != 0
        || mprotect(base.add(PAGE + STACK), PAGE, PROT_NONE) != 0
    {
        return STATUS_NO_MEMORY;
    }
    let low = base.add(PAGE);
    if mprotect(low, STACK, PROT_READ_WRITE) != 0 {
        return STATUS_NO_MEMORY;
    }
    let top = low.add(STACK);
    ACTIVE.set(Some(Pair {
        low: low.addr(),
        high: top.addr(),
        other: top,
    }));
    let status = on_app(main);
    ACTIVE.set(None);
    status
}

pub fn on_app(f: impl FnOnce() -> i32) -> i32 {
    switch(true, f)
}

pub fn on_wine(f: impl FnOnce() -> i32) -> i32 {
    switch(false, f)
}

fn switch<F: FnOnce() -> i32>(to_app: bool, f: F) -> i32 {
    let Some(pair) = ACTIVE.get() else {
        return STATUS_UNSUCCESSFUL;
    };
    let target = pair.other.addr();
    if (pair.low..=pair.high).contains(&target) != to_app {
        return STATUS_UNSUCCESSFUL;
    }

    unsafe extern "C" fn enter<F: FnOnce() -> i32>(data: *mut c_void, suspended: *mut u8) -> i32 {
        let mut pair = ACTIVE.get().unwrap();
        pair.other = suspended;
        ACTIVE.set(Some(pair));
        let f = &mut *data.cast::<Option<F>>();
        f.take().unwrap()()
    }

    // The closure lives on the suspended stack until the synchronous call returns.
    let mut task = Some(f);
    let status = unsafe { call(pair.other, enter::<F>, (&raw mut task).cast()) };
    ACTIVE.set(Some(pair));
    status
}

// SysV: the saved frame pointer marks the next free stack boundary, aligned to 16.
// A normal call/ret pair preserves the red zone rules and the shadow return stack.
// No unwinding or non-local exit across this boundary.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn call(
    top: *mut u8,
    entry: unsafe extern "C" fn(*mut c_void, *mut u8) -> i32,
    data: *mut c_void,
) -> i32 {
    naked_asm!(
        "push rbp",
        "mov rbp, rsp",
        "mov rsp, rdi",
        "mov rax, rsi",
        "mov rdi, rdx",
        "mov rsi, rbp",
        "call rax",
        "mov rsp, rbp",
        "pop rbp",
        "ret",
    )
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn call(
    top: *mut u8,
    entry: unsafe extern "C" fn(*mut c_void, *mut u8) -> i32,
    data: *mut c_void,
) -> i32 {
    naked_asm!(
        "stp x29, x30, [sp, #-16]!",
        "mov x29, sp",
        "mov sp, x0",
        "mov x3, x1",
        "mov x0, x2",
        "mov x1, x29",
        "blr x3",
        "mov sp, x29",
        "ldp x29, x30, [sp], #16",
        "ret",
    )
}
