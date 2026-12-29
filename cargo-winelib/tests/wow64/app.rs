//! The application owns the loop, the callback implementation and the exit code.
use super::stack::STATUS_NO_MEMORY;
use super::{lowmem, stack, Startup, STATUS_UNSUCCESSFUL};
use std::alloc::Layout;
use std::hint::black_box;

const FRAME: usize = 2 * 1024 * 1024;
const ROUNDS: u32 = 64;
const CAPACITY: u32 = 64 * 1024;

// Both live frames exceed Wine 12's entire 1 MiB internal stack. Escape their
// addresses and touch every page so optimized builds exercise the real storage.
#[inline(never)]
pub fn run(windows: &Startup, tid: i32) -> Result<i32, i32> {
    let mut frame = [0xa5; FRAME];
    if !stack::contains(&frame) {
        return Err(STATUS_UNSUCCESSFUL);
    }
    lowmem::with_arena(CAPACITY, true, |arena| {
        super::calls::check(windows, arena)?;
        #[cfg(dll)]
        super::dll::check(windows, arena, tid)?;
        #[cfg(mixed)]
        let native = super::mixed::initialize(windows)?;
        // Keep both neighbors live while repeatedly recycling an interior block.
        let guard = Layout::new::<[u8; 64]>();
        let payload = Layout::from_size_align(8193, 64).unwrap();
        let whole = Layout::array::<u8>(CAPACITY as usize).unwrap();
        let mut left = arena.alloc_zeroed(guard).ok_or(STATUS_NO_MEMORY)?;
        let slot = arena.alloc_zeroed(payload).ok_or(STATUS_NO_MEMORY)?;
        let mut right = arena.alloc_zeroed(guard).ok_or(STATUS_NO_MEMORY)?;
        let address = slot.as_ptr().addr();
        if address != left.as_ptr().addr() + left.len()
            || address % payload.align() != 0
            || address + slot.len() != right.as_ptr().addr()
        {
            return Err(STATUS_UNSUCCESSFUL);
        }
        left.fill(0x1b);
        right.fill(0x2c);
        drop(slot);
        if arena.alloc_zeroed(whole).is_some() {
            return Err(STATUS_UNSUCCESSFUL);
        }

        for i in 0..ROUNDS {
            black_box(&mut frame);
            let mut bytes = arena.alloc_zeroed(payload).ok_or(STATUS_NO_MEMORY)?;
            if bytes.as_ptr().addr() != address || bytes.iter().any(|&b| b != 0) {
                eprintln!("Round {i} failed: allocation was not reused and cleared");
                return Err(STATUS_UNSUCCESSFUL);
            }
            #[cfg(mixed)]
            native.check(arena, tid, i)?;
            let value = i + 7;
            let pattern = |index: usize| (index ^ (index >> 8) ^ value as usize) as u8;
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = pattern(index);
            }
            // Rust +7, PE32 MulDiv by 3, nested Rust *2, PE32 +4, Rust +5.
            let result = windows
                .call_pe32(arena, value, tid, &mut bytes)?
                .wrapping_add(5);
            if let Some(index) = bytes
                .iter()
                .enumerate()
                .position(|(j, &b)| b != (pattern(j) ^ 0xa5))
            {
                eprintln!("Round {i} failed: shared byte {index} did not match");
                return Err(STATUS_UNSUCCESSFUL);
            }
            if *left != [0x1b; 64] || *right != [0x2c; 64] {
                eprintln!("Round {i} failed: adjacent allocation corrupted");
                return Err(STATUS_UNSUCCESSFUL);
            }
            if result != 6 * i + 51 || frame.iter().step_by(4096).any(|&b| b != 0xa5) {
                eprintln!("Round {i} failed: result={result} or suspended stack corrupted");
                return Err(STATUS_UNSUCCESSFUL);
            }
        }
        drop((left, right));
        let full = arena.alloc_zeroed(whole).ok_or(STATUS_NO_MEMORY)?;
        if full.iter().any(|&b| b != 0) {
            return Err(STATUS_UNSUCCESSFUL);
        }
        println!(
            "WoW64 arena: reused {address:#x} for {ROUNDS} rounds, reclaimed {} bytes",
            full.len()
        );
        Ok(())
    })?;
    println!("WowBox: {ROUNDS} typed PE32 packet updates passed");
    println!("WowBox: {ROUNDS} FileTimeToSystemTime outputs verified");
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
