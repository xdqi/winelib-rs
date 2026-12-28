//! The application owns the loop, the callback implementation and the exit code.
use super::{lowmem, stack, Startup, STATUS_UNSUCCESSFUL};
use std::hint::black_box;

const FRAME: usize = 2 * 1024 * 1024;
const ROUNDS: u32 = 64;

// Both live frames exceed Wine 12's entire 1 MiB internal stack. Escape their
// addresses and touch every page so optimized builds exercise the real storage.
#[inline(never)]
pub fn run(windows: &Startup, tid: i32) -> Result<i32, i32> {
    let mut frame = [0xa5; FRAME];
    if !stack::contains(&frame) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    // The last byte is on the third page. Only the descriptor travels in the call.
    lowmem::with_buffer(8193, |bytes| {
        for i in 0..ROUNDS {
            black_box(&mut frame);
            let value = i + 7;
            let pattern = |index: usize| (index ^ (index >> 8) ^ value as usize) as u8;
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = pattern(index);
            }
            // Rust +7, PE32 MulDiv by 3, nested Rust *2, PE32 +4, Rust +5.
            let result = windows.call_pe32(value, tid, bytes)?.wrapping_add(5);
            if let Some(index) = bytes
                .iter()
                .enumerate()
                .position(|(j, &b)| b != (pattern(j) ^ 0xa5))
            {
                eprintln!("Round {i} failed: shared byte {index} did not match");
                return Err(STATUS_UNSUCCESSFUL);
            }
            if result != 6 * i + 51 || frame.iter().step_by(4096).any(|&b| b != 0xa5) {
                eprintln!("Round {i} failed: result={result} or suspended stack corrupted");
                return Err(STATUS_UNSUCCESSFUL);
            }
        }
        Ok(())
    })?;
    println!("WoW64 buffer: {ROUNDS} in-place PE32 read/write checks passed");
    println!("Rust main: {ROUNDS} WoW64 round trips passed with two live 2 MiB frames");
    Ok(0)
}

#[inline(never)]
pub fn callback(value: u32) -> Result<u32, i32> {
    let mut frame = [0x5a; FRAME];
    black_box(&mut frame);
    if !stack::contains(&frame) || frame.iter().step_by(4096).any(|&b| b != 0x5a) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(value.wrapping_mul(2))
}
