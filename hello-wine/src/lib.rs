#[allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]
mod windows {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

fn read_time() -> u32 {
    let mut time = windows::SYSTEMTIME::default();
    let tid = unsafe {
        windows::GetSystemTime(&mut time);
        windows::GetCurrentThreadId()
    };
    assert!(time.wYear > 2000 && tid != 0);
    let boxed = Box::new(tid);
    println!(
        "hello-wine: linux-pid={} wine-tid={tid} utc-year={} image={:p} stack={:p} heap={:p}",
        std::process::id(),
        time.wYear,
        c"hello".as_ptr(),
        &time,
        &*boxed
    );
    #[cfg(any(winelib_memory = "low31", winelib_memory = "low32"))]
    {
        let limit = if cfg!(winelib_memory = "low31") {
            i32::MAX as usize
        } else {
            u32::MAX as usize
        };
        assert!(c"hello".as_ptr().addr() <= limit);
        assert!(std::ptr::addr_of!(time).addr() <= limit);
        assert!(std::ptr::addr_of!(*boxed).addr() <= limit);
        // A low global allocation keeps its origin when a plain Linux worker
        // grows it across the direct-mapping threshold.
        let mut buffer = vec![42u8; 32];
        let buffer = std::thread::spawn(move || {
            buffer.try_reserve_exact(2 << 20).unwrap();
            buffer
        })
        .join()
        .unwrap();
        assert!(buffer.as_ptr().addr() + buffer.capacity() - 1 <= limit);
        assert_eq!(buffer, [42; 32]);
    }
    // Native calls do not narrow foreign pointers, even with a low Rust heap.
    let high = std::thread::spawn(|| Box::new(*b"foreign\0"))
        .join()
        .unwrap();
    assert_eq!(unsafe { windows::lstrlenA(high.as_ptr()) }, 7);
    tid
}

#[winelib::main]
fn main() {
    let owner = read_time();
    assert_eq!(winelib::startup_thread_id(), owner);
    let worker = winelib::thread::spawn(read_time);
    assert_ne!(owner, worker.join().unwrap());
}

#[cfg(test)]
mod wine_tests {
    #[winelib::test]
    fn startup_thread() {
        assert!(winelib::thread::active());
        assert_ne!(unsafe { super::windows::GetCurrentThreadId() }, 0);
    }
}
