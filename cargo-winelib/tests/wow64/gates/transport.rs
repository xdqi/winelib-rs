//! Interpose at the link boundary of this fixture only. The PE dispatcher,
//! live TID checks, pinning, reply decoder and generated owners are unchanged.
use std::{cell::Cell, ffi::c_void};
use winelib::{wow64, Error, Execution};

#[derive(Clone, Copy, PartialEq)]
pub enum Fault {
    None,
    WrongTid,
    Lost,
    Malformed,
}
thread_local! {
    static FAULT: Cell<Fault> = const { Cell::new(Fault::None) };
    static LAST: Cell<(usize, u32, u64)> = const { Cell::new((0, 0, 0)) };
}

pub fn arm(fault: Fault) {
    FAULT.set(fault);
}

pub fn last() -> (usize, u32, u64) {
    LAST.get()
}

#[no_mangle]
unsafe extern "C" fn __wrap_KeUserModeCallback(
    index: u32,
    args: *const c_void,
    len: u32,
    reply: *mut *const c_void,
    reply_len: *mut u32,
) -> i32 {
    unsafe extern "C" {
        fn __real_KeUserModeCallback(
            index: u32,
            args: *const c_void,
            len: u32,
            reply: *mut *const c_void,
            reply_len: *mut u32,
        ) -> i32;
    }
    let fault = FAULT.replace(Fault::None);
    let mut copy;
    let mut input = args;
    if len == 24 {
        copy = args.cast::<[u64; 3]>().read_unaligned();
        LAST.set((last().0 + 1, (copy[1] >> 32) as u32, copy[2]));
        if fault == Fault::WrongTid {
            copy[1] ^= 1;
            input = (&raw const copy).cast();
        }
    }
    let status = __real_KeUserModeCallback(index, input, len, reply, reply_len);
    if status == 0 {
        match fault {
            Fault::Lost => return 0xc0000001u32 as i32,
            Fault::Malformed => *reply_len = 0,
            _ => (),
        }
    }
    status
}

// Exercise the actual PE32 retirement slot without duplicating an owning
// Rust value. `tag` came from a successful close, `id` from a zero() call.
pub fn reject(tag: u32, id: u64, wrong_tid: bool) {
    if wrong_tid {
        arm(Fault::WrongTid);
    }
    let e = unsafe { wow64::exchange(1, tag, &mut [0, 0, id]) }.unwrap_err();
    assert_eq!(e.execution(), Execution::NotExecuted);
    if wrong_tid {
        assert!(matches!(e, Error::WrongThread(_)));
    } else {
        assert!(matches!(e, Error::Rejected(_)));
    }
}
