//! Round trips on the same generated ABI and low owners as applications.
use crate::{
    dll::Owner,
    win::{self, mem},
};
use std::hint::black_box;

const FRAME: usize = 2 << 20;
const ROUNDS: u32 = 64;

#[winelib::callback]
fn nested_frame(value: u32) -> u32 {
    let mut frame = [0x5au8; FRAME];
    black_box(&mut frame);
    assert!(frame.iter().step_by(4096).all(|&b| b == 0x5a));
    assert_eq!(
        unsafe { win::GetCurrentThreadId() },
        winelib::startup_thread_id()
    );
    value * 2
}

#[inline(never)]
pub fn run(owner: &Owner) {
    let mut frame = [0xa5u8; FRAME];
    let left = mem::vec![0x1bu8; 64].unwrap();
    let right = mem::vec![0x2cu8; 64].unwrap();
    unsafe {
        let process = win::GetCurrentProcess();
        assert_eq!(win::GetProcessId(process), win::GetCurrentProcessId());
        assert_eq!(win::MulDiv(-21, 4, 2), -42);
        let high = 0x8100_0000_0000_0000;
        assert_eq!(win::VerSetConditionMask(high, 1, 1), high | 1);
        let src = mem::cstr("A€").unwrap();
        let mut dst = mem::vec![0xffffu16; 3].unwrap();
        assert_eq!(
            win::MultiByteToWideChar(65001, 0, src.as_ptr().cast(), 0, std::ptr::null_mut(), 0),
            0
        );
        assert_eq!(win::GetLastError(), 87);
        assert_eq!(
            win::MultiByteToWideChar(65001, 0, src.as_ptr().cast(), 4, std::ptr::null_mut(), 0),
            2
        );
        assert_eq!(
            win::MultiByteToWideChar(65001, 0, src.as_ptr().cast(), 4, dst.as_mut_ptr(), 2),
            2
        );
        assert_eq!(&*dst, &[0x41, 0x20ac, 0xffff]);
    }
    for i in 0..ROUNDS {
        black_box(&mut frame);
        let mut bytes = mem::vec![0u8; 8193].unwrap();
        assert!(bytes.iter().all(|&b| b == 0));
        let value = i + 7;
        let pattern = |index: usize| (index ^ (index >> 8) ^ value as usize) as u8;
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = pattern(index);
        }
        let ticks = 116444736000000000u64 + 10010000 * u64::from(value);
        let mut file = mem::new(win::FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        })
        .unwrap();
        let mut time = mem::new(win::SYSTEMTIME::default()).unwrap();
        unsafe {
            assert_eq!(win::FileTimeToSystemTime(&*file, &mut *time), 1);
            *file = win::FILETIME::default();
            assert_eq!(win::SystemTimeToFileTime(&*time, &mut *file), 1);
            assert_eq!(
                (u64::from(file.dwHighDateTime) << 32) | u64::from(file.dwLowDateTime),
                ticks
            );
            let step = value as u16;
            assert_eq!(
                [
                    time.wYear,
                    time.wMonth,
                    time.wDayOfWeek,
                    time.wDay,
                    time.wHour,
                    time.wMinute,
                    time.wSecond,
                    time.wMilliseconds
                ],
                [1970, 1, 4, 1, 0, step / 60, step % 60, step]
            );
            let result = owner.round_trip(bytes.as_mut_ptr(), bytes.len(), value, nested_frame);
            assert_eq!(result + 5, 6 * i + 51);
        }
        assert!(bytes
            .iter()
            .enumerate()
            .all(|(j, &b)| b == pattern(j) ^ 0xa5));
        assert_eq!(&*left, &[0x1b; 64]);
        assert_eq!(&*right, &[0x2c; 64]);
        assert!(frame.iter().step_by(4096).all(|&b| b == 0xa5));
    }
    println!("Rust main: {ROUNDS} WoW64 round trips passed with two live 2 MiB frames");
}
