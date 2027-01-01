//! A paired application. Stage sample_provider.dll with --dll for the shared
//! binding, synchronous re-entry and Windows last-error checks.
use std::{
    cell::Cell,
    ffi::c_void,
    ptr,
    sync::{Arc, Barrier},
};
use windows::mem;
use winelib::{wow64::Handle, ConstPtr32};

struct Visit<'a> {
    dll: &'a sample::Sample,
    barrier: &'a Barrier,
    tid: u32,
    row: *const sample::Row,
}
thread_local! {
    static VISIT: Cell<*const Visit<'static>> = const { Cell::new(ptr::null()) };
    static TIMER: Cell<u32> = const { Cell::new(0) };
}

#[winelib::callback]
fn timer(_: Handle, _: u32, _: usize, _: u32) {
    TIMER.set(unsafe { windows::GetCurrentThreadId() });
}

#[winelib::callback]
fn window_proc(window: Handle, message: u32, wparam: usize, lparam: isize) -> isize {
    if message == 0x8001 {
        assert_eq!(wparam, u32::MAX as usize);
        assert_eq!(lparam, 0xb100_0000u32 as i32 as isize);
        return lparam;
    }
    // SAFETY: pass the window's own message back to the matching default procedure.
    unsafe { windows::DefWindowProcW(window, message, wparam, lparam) }
}

fn check_timer() -> winelib::Result<()> {
    let class_name = mem::wstr("ImeHostWindow")?;
    let instance = unsafe { windows::GetModuleHandleW(ptr::null()) };
    let wc = mem::new(winelib::abi!(windows::WNDCLASSEXW {
        cbSize: struct_size!(),
        hInstance: instance,
        lpfnWndProc: Some(window_proc),
        lpszClassName: class_name.as_ptr(),
        ..Default::default()
    }))?;
    assert_eq!(wc.cbSize, 48);
    assert!(!wc.lpfnWndProc.is_null());
    let mut message = mem::new(windows::MSG::default())?;
    // SAFETY: the entry is static and uses no borrowed registration state.
    unsafe {
        assert_ne!(windows::RegisterClassExW(&*wc), 0);
        let window = windows::CreateWindowExW(
            0,
            class_name.as_ptr(),
            ptr::null(),
            0,
            0,
            0,
            0,
            0,
            Handle((-3isize) as usize), // HWND_MESSAGE, not a data address
            Handle::null(),
            instance,
            ptr::null_mut(),
        );
        assert!(!window.is_null());
        let signed = 0xb100_0000u32 as i32 as isize;
        assert_eq!(
            windows::SendMessageW(window, 0x8001, u32::MAX as usize, signed),
            signed
        );
        assert_ne!(windows::DestroyWindow(window), 0);
        assert_ne!(windows::UnregisterClassW(class_name.as_ptr(), instance), 0);
        let id = windows::SetTimer(Handle::null(), 0, 10, Some(timer));
        assert_ne!(id, 0);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while TIMER.get() == 0 && std::time::Instant::now() < until {
            if windows::PeekMessageW(&mut *message, Handle::null(), 0x113, 0x113, 1) != 0 {
                windows::DispatchMessageW(&*message);
            } else {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        assert_ne!(windows::KillTimer(Handle::null(), id), 0);
    }
    assert_eq!(TIMER.get(), winelib::startup_thread_id());
    Ok(())
}

#[winelib::callback]
unsafe fn inner(_: *mut c_void, _: *const sample::Row) -> i32 {
    -8
}

#[winelib::callback]
unsafe fn observe(_: *mut c_void, view: *const sample::Row) -> i32 {
    // SAFETY: visit_v1 calls synchronously on this thread, while Visit is live.
    let scope = unsafe { &*VISIT.get() };
    assert_eq!(scope.row, view);
    unsafe {
        assert_eq!(windows::GetLastError(), 0x6666);
        assert_eq!(windows::GetCurrentThreadId(), scope.tid);
        let (data, len) = ConstPtr32::try_from_ptr(view)
            .unwrap()
            .try_with_ref(|r| (r.name.data, r.name.len))
            .unwrap();
        assert!(data.try_with_slice(len, |s| s == b"abc").unwrap());
        scope.barrier.wait();
        assert_eq!(
            scope.dll.scale_v1(0x4000_0000_0000_0001, 3),
            Some(0xc000_0000_0000_0003u64 as i64)
        );
        assert_eq!(scope.dll.visit_v1(view, Some(inner), ptr::null_mut()), -7);
        windows::SetLastError(0x7777);
    }
    drop(mem::new(42).unwrap());
    drop(mem::vec![0u8; 1 << 20].unwrap());
    assert!(mem::vec![1u8; 1usize<<32].is_err());
    12
}

fn exercise(dll: &sample::Sample, barrier: &Barrier) -> winelib::Result<u32> {
    let text = mem::cstr("abc")?;
    let row = mem::new(winelib::abi!(sample::Row {
        tag: 9,
        score: 1.5,
        name: sample::Text {
            data: text.as_ptr(),
            len: text.len()
        }
    }))?;
    let tid = unsafe { windows::GetCurrentThreadId() };
    let state = Visit {
        dll,
        barrier,
        tid,
        row: &*row,
    };
    println!("WoW64 row={:p}", state.row);
    VISIT.set(ptr::from_ref(&state).cast());
    // SAFETY: the DLL only borrows the row and its bytes until return.
    unsafe {
        assert_eq!(dll.scale_v1(0, 9), Some(0));
        assert_eq!(dll.scale_v2(0, 9), None);
        assert_eq!(dll.visit_v1(&*row, None, ptr::null_mut()), 17);
        for _ in 0..64 {
            windows::SetLastError(0x5555);
            assert_eq!(dll.visit_v1(&*row, Some(observe), ptr::null_mut()), 13);
            assert_eq!(windows::GetLastError(), 0x8888);
        }
    }
    VISIT.set(ptr::null());
    Ok(tid)
}

fn sample_dll_path() -> Option<std::path::PathBuf> {
    let mut dirs = Vec::new();
    if let Some(paths) = std::env::var_os("WINEDLLPATH") {
        dirs.extend(std::env::split_paths(&paths));
    }
    dirs.push(std::path::PathBuf::from("/app"));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            dirs.push(dir.to_path_buf());
        }
    }
    dirs.into_iter()
        .map(|dir| dir.join("i386-windows/sample_provider.dll"))
        .find(|path| path.is_file())
}

fn load_sample() -> winelib::Result<sample::Sample> {
    let path = sample_dll_path().expect("staged sample_provider.dll");
    let unix = path.to_str().expect("UTF-8 sample_provider.dll path");
    let win = format!("Z:{}", unix.replace('/', "\\"));
    unsafe { sample::Sample::load(&win) }
}

#[winelib::main]
fn main() -> winelib::Result<()> {
    let mut time = mem::new(windows::SYSTEMTIME::default())?;
    unsafe {
        windows::GetSystemTime(&mut *time);
        assert!(time.wYear > 2000);
        assert_eq!(windows::GetCurrentThreadId(), winelib::startup_thread_id());
        assert_eq!(windows::MulDiv(14, 9, 3), 42);
        let process = windows::GetCurrentProcess();
        assert_eq!(process.0, u32::MAX as usize);
        assert_eq!(
            windows::GetProcessId(process),
            windows::GetCurrentProcessId()
        );
    }
    check_timer()?;
    #[cfg(any(winelib_memory = "low31", winelib_memory = "low32"))]
    unsafe {
        let mut local = windows::SYSTEMTIME::default();
        windows::GetSystemTime(&mut local);
        let heap = Box::new(*b"ordinary\0");
        assert_eq!(windows::lstrlenA(heap.as_ptr()), 8);
        assert_eq!(windows::lstrlenA(c"literal".as_ptr().cast()), 7);
        println!(
            "WoW64 image={:p} stack={:p} heap={:p}",
            c"literal".as_ptr(),
            &local,
            &*heap
        );
    }
    println!("WoW64 system calls passed");
    if sample_dll_path().is_none() {
        return Ok(());
    }
    let dll = Arc::new(load_sample()?);
    let barrier = Arc::new(Barrier::new(2));
    let other = dll.clone();
    let rendezvous = barrier.clone();
    let worker = winelib::thread::spawn(move || exercise(&other, &rendezvous));
    let tid = exercise(&dll, &barrier)?;
    assert_ne!(worker.join().unwrap()?, tid);
    Arc::into_inner(dll).unwrap().close()?;
    let from_worker = winelib::thread::spawn(load_sample).join().unwrap()?;
    assert_eq!(unsafe { from_worker.scale_v1(14, 3) }, Some(42));
    from_worker.close()?;
    println!("WoW64 nested callbacks passed (64 rounds)");
    Ok(())
}

#[cfg(test)]
mod wine_tests {
    #[winelib::test]
    fn startup_thread() {
        assert!(winelib::thread::active());
        let scope = winelib::memory::wow64::MemoryScope::start();
        let data = super::mem::new(17u32).unwrap();
        assert_eq!(*data, 17);
        drop(data);
        assert!(scope.finish().allocations >= 1);
        assert_eq!(
            unsafe { super::windows::GetCurrentThreadId() },
            winelib::startup_thread_id()
        );
    }
}
