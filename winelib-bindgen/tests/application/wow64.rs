//! A recording dispatch boundary, with no live PE32 address space or callback
//! table. Null inputs are valid; no invented non-null address is dereferenced.
extern crate self as winelib;
pub use runtime::__macros;
pub use runtime::{abi, abi_at, error, fatal, matches_selection, ConstPtr32, Ptr32};
use std::{cell::Cell, ffi::c_void, ptr};
use wow64::{Callback32, Handle, Handle32};

const DLL_PATH: &str = "Z:\\sample-\u{1f31f}.dll";
thread_local! { static STEP: Cell<usize> = const { Cell::new(0) }; }
pub mod thread {
    pub fn require() {}
    pub fn require_wow64() {}
    pub fn active() -> bool {
        true
    }
    pub fn active_wow64() -> bool {
        true
    }
}
pub mod wow64 {
    pub use runtime::wow64::*;
    pub unsafe fn exchange(slot: usize, tag: u32, words: &mut [u64]) -> runtime::Result<Reply> {
        let step = super::STEP.get();
        let value = match (step, slot, &words[2..]) {
            (0, 1, [2, 65]) => (2u64 << 32) | 42,
            (1, 1, [42]) => 0,
            (2, 1, [42, 0xffff_ffff, 0, 0xffff_ffff, u64::MAX, 0]) => 0xffff_ffff,
            (3, 1, [42, 0, 0]) => 0xb100_0000,
            (4, 0, [0xffff_fffd, 1, 0xffff_ffff, 0xffff_ffff_b100_0000]) => 0xffff_ffff_b100_0000,
            (5, 0, []) => 0xffff_ffff,
            (6, 0, [0xffff_ffff]) => 7,
            (7, 0, [0, 0]) => 0x7000_0000,
            (8, 0, [a, 4, 2]) if *a == (-21i64) as u64 => (-42i64) as u64,
            (9, 0, [0xdead_beef]) => 0,
            (10, 0, [0xff11_2233, 0, 3, 0]) => 3,
            (11, 0, [0, 0]) => 1,
            (12, 0, [0x8100_0000_0000_0000, 1, 1]) => 0x8100_0000_0000_0001,
            (13, 1, [42]) => 1,
            (14, 2, [len, packed @ ..]) => {
                let path = packed
                    .iter()
                    .flat_map(|word| (0..4).map(move |i| (word >> (16 * i)) as u16));
                let expected = super::DLL_PATH.encode_utf16().chain([0]);
                assert_eq!(*len as usize, expected.clone().count());
                assert_eq!(packed.len(), (*len as usize).div_ceil(4));
                assert!(path.take(*len as usize).eq(expected));
                (1u64 << 32) | 75
            }
            (15, 2, [75, a, u64::MAX]) if *a == (-5i64) as u64 => u64::MAX,
            (16 | 17, 2, [75]) => 0,
            (18, 2, [75]) => 1,
            _ => panic!("unexpected dispatch {step} / {slot}: {words:x?}"),
        };
        super::STEP.set(step + 1);
        Ok(Reply {
            tag,
            value,
            ..Default::default()
        })
    }
}
include!("winelib.rs");

#[runtime::callback]
fn visit(h: api::Process, _: api::Buffer, _: usize, _: isize) -> api::Process {
    h
}
#[runtime::callback]
fn wrong(_: *mut c_void, _: *mut c_void, _: usize, _: isize) -> Handle {
    Handle::null()
}
type Hook = Callback32<fn(Handle, *mut c_void, usize, isize) -> Handle>;
type Record = api::Record;
const _: api::Handler = visit;
const _: unsafe fn(&api::Engine, *const Ptr32<u32>, *mut ConstPtr32<u32>) -> *const u32 =
    api::Engine::read;
const _: unsafe fn(Handle, u32, usize, isize) -> isize = windows::SendMessageW;
const _: unsafe fn(Handle, i32, isize) -> isize = windows::SetWindowLongPtrW;
const _: unsafe fn(Handle, i32) -> usize = windows::GetClassLongPtrW;
const _: unsafe fn(Handle, *mut c_void, u32, *mut u32, *mut windows::OVERLAPPED) -> i32 =
    windows::ReadFile;
const _: unsafe fn(*mut windows::SYSTEMTIME) = windows::GetSystemTime;
const _: unsafe fn(u32) = windows::SetLastError;
const _: unsafe fn() -> u32 = windows::GetLastError;
const _: fn(api::Handler) -> Hook = api::Required::__winelib_abi_required;
const _: fn(*mut Hook) -> Ptr32<Hook> = Record::__winelib_abi_output;
const _: fn([api::Maybe; 2]) -> [Hook; 2] = Record::__winelib_abi_hooks;
const _: fn(
    Option<wow64::Token<fn(Handle, u32, usize, isize) -> isize>>,
) -> Callback32<fn(Handle, u32, usize, isize) -> isize> =
    windows::WNDCLASSEXW::__winelib_abi_lpfnWndProc;
const _: () = assert!(core::mem::size_of::<Record>() == 68);

fn main() {
    fn shared<T: Send + Sync + 'static>() {}
    shared::<api::Engine>();
    let dll = unsafe { api::Engine::load("A").unwrap() };
    let handle = Handle(usize::MAX);
    let data = ptr::null_mut();
    let size = u32::MAX as usize;
    if let Some(case) = std::env::args().nth(1) {
        unsafe {
            match case.as_str() {
                "buffer" => {
                    dll.call(handle, usize::MAX as _, 0, 0, None);
                }
                "size" => {
                    dll.call(handle, data, size + 1, 0, None);
                }
                "delta" => {
                    dll.call(handle, data, 0, 0xb100_0000, None);
                }
                "handle" => {
                    dll.call(Handle(size + 1), data, 0, 0, None);
                }
                "field" => {
                    Record::__winelib_abi_data(usize::MAX as _);
                }
                "callback" => {
                    api::Required::__winelib_abi_required(visit);
                }
                _ => unreachable!(),
            }
        }
        panic!("no rejection");
    }
    let mut order = vec![];
    let record = abi!(Record {
        size: struct_size!(),
        header: api::Header {
            size: struct_size!(),
            length: {
                order.push(1);
                size
            }
        },
        owner: {
            order.push(2);
            handle
        },
        data,
        addresses: [ptr::null(); 2],
        lengths: [[0, 1], [size, 2]],
        delta: i32::MIN as isize,
        hook: None,
        hooks: [None; 2],
        output: ptr::null_mut(),
        value: api::Value {
            handle: Handle(0xffff_fffe)
        },
    });
    assert_eq!(order, [1, 2]);
    assert_eq!(
        (record.size, record.header.size, record.header.length),
        (68, 8, u32::MAX)
    );
    assert_eq!(record.owner, Handle32(u32::MAX));
    assert_eq!(record.delta, i32::MIN);
    assert_eq!(record.lengths, [[0, 1], [u32::MAX, 2]]);
    assert_eq!(unsafe { record.value.handle }, Handle32(0xffff_fffe));
    assert!(record.hooks.iter().all(|h| h.is_null()));
    let _: [ConstPtr32<Ptr32<u32>>; 2] = record.addresses;
    let h: Handle32 = abi(handle);
    assert_eq!(h, record.owner);
    unsafe {
        assert_eq!(dll.missing(), None);
        assert_eq!(dll.zero(), Some(0));
        assert_eq!(dll.call(handle, data, size, -1, None), Handle(size));
        assert_eq!(dll.read(ptr::null(), ptr::null_mut()).addr(), 0xb100_0000);
        let delta = 0xb100_0000u32 as i32 as isize;
        assert_eq!(
            windows::SendMessageW(Handle(usize::MAX - 2), 1, size, delta),
            delta
        );
        assert_eq!(windows::GetProcessId(windows::GetCurrentProcess()), 7);
        let proc: Callback32<fn() -> i32> = windows::GetProcAddress(Handle::null(), ptr::null());
        assert_eq!(proc.addr(), 0x7000_0000);
        assert_eq!(windows::MulDiv(-21, 4, 2), -42);
        windows::SetLastError(0xdead_beef);
        assert_eq!(windows::send(Handle(0xff11_2233), ptr::null(), 3, 0), 3);
        assert_eq!(
            windows::FileTimeToSystemTime(ptr::null(), ptr::null_mut()),
            1
        );
        let high = 0x8100_0000_0000_0000;
        assert_eq!(windows::VerSetConditionMask(high, 1, 1), high | 1);
    }
    dll.close().unwrap();
    unsafe {
        let scalar = scalar::Scalar::load(DLL_PATH).unwrap();
        assert_eq!(scalar.wide(-5, u64::MAX), u64::MAX);
        scalar.__load();
        assert_eq!(scalar.__load_(), Some(()));
        scalar.close().unwrap();
    }
    assert_eq!(STEP.get(), 19);
}
