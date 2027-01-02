use super::api;
use api::mem;
use api::sys::com::{
    self, IObjectArray, IObjectCollection, IPersist, ISequentialStream, IStream, Interface,
};
use std::{
    cell::Cell,
    ffi::c_void,
    ptr,
    rc::Rc,
    sync::{Arc, Barrier},
};

mod sub;

api::on_win32! {
    type Slot = winelib::Ptr32<c_void>;
    fn unpack(p: Slot) -> *mut c_void {
        p.as_ptr()
    }
    fn close_dll(dll: api::sample::Sample) -> winelib::Result<()> {
        dll.close()
    }
    unsafe fn check_row_text(view: *const api::sample::Row) {
        let (data, len) = winelib::ConstPtr32::try_from_ptr(view)
            .unwrap()
            .try_with_ref(|r| (r.name.data, r.name.len))
            .unwrap();
        assert!(data.try_with_slice(len, |s| s == b"abc").unwrap());
    }
}

api::on_win64! {
    type Slot = *mut c_void;
    fn unpack(p: Slot) -> *mut c_void {
        p
    }
    fn close_dll(dll: api::sample::Sample) -> winelib::Result<()> {
        drop(dll);
        Ok(())
    }
    unsafe fn check_row_text(view: *const api::sample::Row) {
        let r = unsafe { &*view };
        let bytes = unsafe { core::slice::from_raw_parts(r.name.data, r.name.len) };
        assert_eq!(bytes, b"abc");
    }
}

api::on_aarch64! {
    type Slot = *mut c_void;
    fn unpack(p: Slot) -> *mut c_void {
        p
    }
    fn close_dll(dll: api::sample::Sample) -> winelib::Result<()> {
        drop(dll);
        Ok(())
    }
    unsafe fn check_row_text(view: *const api::sample::Row) {
        let r = unsafe { &*view };
        let bytes = unsafe { core::slice::from_raw_parts(r.name.data, r.name.len) };
        assert_eq!(bytes, b"abc");
    }
}

const E_POINTER: i32 = 0x80004003u32 as i32;
const E_INVALIDARG: i32 = 0x80070057u32 as i32;
const E_NOTIMPL: i32 = 0x80004001u32 as i32;

struct Visit<'a> {
    dll: &'a api::sample::Sample,
    barrier: &'a Barrier,
    tid: u32,
    row: *const api::sample::Row,
}

thread_local! {
    static VISIT: Cell<*const Visit<'static>> = const { Cell::new(ptr::null()) };
}

#[api::callback]
unsafe fn inner(_: *mut c_void, _: *const api::sample::Row) -> i32 {
    -8
}

#[api::callback]
unsafe fn observe(_: *mut c_void, view: *const api::sample::Row) -> i32 {
    let scope = unsafe { &*VISIT.get() };
    assert_eq!(scope.row, view);
    unsafe {
        assert_eq!(api::sys::GetLastError(), 0x6666);
        assert_eq!(api::sys::GetCurrentThreadId(), scope.tid);
        check_row_text(view);
        scope.barrier.wait();
        assert_eq!(
            scope.dll.scale_v1(0x4000_0000_0000_0001, 3),
            Some(0xc000_0000_0000_0003u64 as i64)
        );
        assert_eq!(scope.dll.visit_v1(view, Some(inner), ptr::null_mut()), -7);
        api::sys::SetLastError(0x7777);
    }
    12
}

#[winelib::implement(com::IObjectCollection, com::IPersist)]
struct Collection {
    thread: u32,
    item: IStream,
    destroyed: Rc<Cell<bool>>,
}

impl Drop for Collection {
    fn drop(&mut self) {
        assert!(!self.destroyed.replace(true));
    }
}

impl com::IObjectCollection_Impl for Collection {
    fn GetCount(&self) -> com::Result<u32> {
        assert_eq!(unsafe { api::sys::GetCurrentThreadId() }, self.thread);
        Ok(1)
    }
    unsafe fn GetAt(&self, index: u32, iid: *const api::sys::GUID, out: *mut Slot) -> i32 {
        if out.is_null() {
            return E_POINTER;
        }
        *out = Slot::default();
        if index != 0 {
            return E_INVALIDARG;
        }
        if iid.is_null() {
            return E_POINTER;
        }
        unsafe { api::sys::IUnknown_QueryInterface(self.item.as_raw(), iid, out) }
    }
    fn AddFromArray(&self, _source: Option<&IObjectArray>) -> com::Result<()> {
        Ok(())
    }
    unsafe fn AddObject(&self, _: *mut c_void) -> i32 {
        E_NOTIMPL
    }
    unsafe fn RemoveObjectAt(&self, _: u32) -> i32 {
        E_NOTIMPL
    }
    unsafe fn Clear(&self) -> i32 {
        E_NOTIMPL
    }
}

impl com::IPersist_Impl for Collection {
    unsafe fn GetClassID(&self, out: *mut api::sys::GUID) -> i32 {
        if out.is_null() {
            return E_POINTER;
        }
        *out = api::sys::GUID::default();
        E_NOTIMPL
    }
}

impl com::IObjectArray_Impl for Collection {
    fn GetCount(&self) -> com::Result<u32> {
        unreachable!()
    }
    unsafe fn GetAt(&self, _: u32, _: *const api::sys::GUID, _: *mut Slot) -> i32 {
        unreachable!()
    }
}

const DESCRIPTION: &[u16] = &[b'd' as u16, b'u' as u16, b'a' as u16, b'l' as u16];

#[winelib::implement(com::IErrorInfo)]
struct ErrorInfo;

impl com::IErrorInfo_Impl for ErrorInfo {
    unsafe fn GetGUID(&self, out: *mut api::sys::GUID) -> i32 {
        if out.is_null() {
            return E_POINTER;
        }
        *out = api::sys::GUID::default();
        0
    }
    fn GetDescription(&self) -> com::Result<com::BSTR> {
        unsafe { com::BSTR::from_wide(DESCRIPTION) }
    }
    fn GetSource(&self) -> com::Result<com::BSTR> {
        unsafe { com::BSTR::from_wide(&[]) }
    }
    fn GetHelpFile(&self) -> com::Result<com::BSTR> {
        Ok(unsafe { com::BSTR::from_raw(ptr::null_mut()) })
    }
    unsafe fn GetHelpContext(&self, out: *mut u32) -> i32 {
        if out.is_null() {
            return E_POINTER;
        }
        *out = 0;
        0
    }
}

fn check_com() -> winelib::Result<()> {
    let tid = unsafe { api::sys::GetCurrentThreadId() };
    let hr = unsafe { api::sys::CoInitializeEx(ptr::null_mut(), 2) }; // COINIT_APARTMENTTHREADED
    assert!(hr == 0 || hr == 1, "CoInitializeEx failed: {hr:#x}");

    let mut slot = mem::new(Slot::default())?;
    let hr = unsafe { api::sys::CreateStreamOnHGlobal(Default::default(), 1, &mut *slot) };
    assert_eq!(hr, 0, "CreateStreamOnHGlobal failed: {hr:#x}");
    let stream = unsafe { IStream::from_raw(unpack(*slot)) }.unwrap();
    let seq = stream.cast::<ISequentialStream>().unwrap();
    let payload = mem::vec![b'd'; 8]?;
    let mut written = mem::new(0u32)?;
    let hr = unsafe {
        api::sys::ISequentialStream_Write(
            seq.as_raw(),
            payload.as_ptr().cast(),
            payload.len() as u32,
            &mut *written,
        )
    };
    assert_eq!(hr, 0);
    assert_eq!(*written, 8);
    drop(seq);

    let destroyed = Rc::new(Cell::new(false));
    let root = unsafe {
        com::Builder::new(Collection {
            thread: tid,
            item: stream,
            destroyed: destroyed.clone(),
        })
        .unwrap()
        .build()
        .unwrap()
    };
    let col = root.cast::<IObjectCollection>().unwrap();
    assert_eq!(unsafe { col.GetCount() }.unwrap(), 1);
    let persist = col.cast::<IPersist>().unwrap();
    let mut guid = mem::new(api::sys::GUID::default())?;
    assert_eq!(
        unsafe { api::sys::IPersist_GetClassID(persist.as_raw(), &mut *guid) },
        E_NOTIMPL
    );
    let arr = col.cast::<IObjectArray>().unwrap();
    assert_eq!(unsafe { arr.GetCount() }.unwrap(), 1);
    drop(arr);
    drop(persist);
    drop(col);
    drop(root);
    assert!(destroyed.get());

    // BSTR roundtrip via reverse COM implementation
    let err_obj = unsafe { com::Builder::new(ErrorInfo).unwrap().build().unwrap() };
    let info = err_obj.cast::<com::IErrorInfo>().unwrap();
    let desc = unsafe { info.GetDescription() }.unwrap();
    let empty = unsafe { info.GetSource() }.unwrap();
    let null = unsafe { info.GetHelpFile() }.unwrap();
    drop(info);
    drop(err_obj);
    assert_eq!(desc.as_wide(), DESCRIPTION);
    assert_eq!(
        unsafe { api::sys::SysStringByteLen(desc.as_wide().as_ptr().cast_mut()) },
        (DESCRIPTION.len() * 2) as u32
    );
    assert!(empty.is_empty() && null.is_empty());
    drop(desc);
    drop(empty);
    drop(null);

    unsafe { api::sys::CoUninitialize() };
    Ok(())
}

fn exercise_dll(dll: &api::sample::Sample, barrier: &Barrier) -> winelib::Result<u32> {
    let text = mem::cstr("abc")?;
    let row = mem::new(winelib::abi!(api::sample::Row {
        tag: 9,
        score: 1.5,
        name: api::sample::Text {
            data: text.as_ptr(),
            len: text.len()
        }
    }))?;
    let tid = unsafe { api::sys::GetCurrentThreadId() };
    let state = Visit {
        dll,
        barrier,
        tid,
        row: &*row,
    };
    println!("DUAL row={:p}", state.row);
    VISIT.set(ptr::from_ref(&state).cast());
    unsafe {
        assert_eq!(dll.scale_v1(0, 9), Some(0));
        assert_eq!(dll.scale_v2(0, 9), None);
        assert_eq!(dll.visit_v1(&*row, None, ptr::null_mut()), 17);
        for _ in 0..64 {
            api::sys::SetLastError(0x5555);
            assert_eq!(dll.visit_v1(&*row, Some(observe), ptr::null_mut()), 13);
            assert_eq!(api::sys::GetLastError(), 0x8888);
        }
    }
    VISIT.set(ptr::null());
    Ok(tid)
}

pub fn run(payload: String, sample_dll: Option<String>) -> winelib::Result<()> {
    let main_tid = unsafe { api::sys::GetCurrentThreadId() };
    assert_eq!(main_tid, winelib::startup_thread_id());
    assert_ne!(unsafe { api::sys::GetCurrentProcessId() }, 0);
    assert_eq!(unsafe { api::sys::MulDiv(14, 9, 3) }, 42);
    assert_ne!(sub::side_probe(), 0);

    use api::sys::params::*;
    let mut path_buf = [0xffffu16; 1024];
    let len = unsafe { GetModuleFileNameW(None, &mut path_buf)? };
    assert_eq!(path_buf.last(), Some(&0xffff));
    let name = mem::wstr("kernel32.dll")?;
    let mut low = mem::vec![0u16; 1024]?;
    // SAFETY: kernel32 and the process image remain loaded for the entire test.
    unsafe {
        let kernel = GetModuleHandleW("kernel32.dll")?;
        assert!(!kernel.is_null());
        assert_eq!(kernel, GetModuleHandleW(&name)?);
        let image = GetModuleHandleW(None)?;
        assert!(!image.is_null());
        assert_eq!(GetModuleFileNameW(Some(image), &mut low)?, len);
        assert_eq!(&low[..len as usize], &path_buf[..len as usize]);
        assert_eq!(GetModuleFileNameW(None, &mut [0; 2])?, 2);
        assert_eq!(api::sys::GetLastError(), 122);
        assert_eq!(
            GetModuleFileNameW(None, &mut []),
            Err(winelib::Error::InvalidLayout)
        );
        assert_eq!(
            GetModuleHandleW("bad\0name"),
            Err(winelib::Error::InteriorNul)
        );
        assert!(GetModuleHandleW("winelib-absent-module.dll")?.is_null());
        assert_eq!(api::sys::GetLastError(), 126);
        let mut code = 0;
        assert_ne!(
            GetExitCodeProcess(api::sys::GetCurrentProcess(), &mut code)?,
            0
        );
        assert_eq!(code, 259); // STILL_ACTIVE
        assert_eq!(StrCmpW("kernel32.dll", &name)?, 0);
        assert_eq!(StrCmpIW("KERNEL32.DLL", &name)?, 0);
        // Model a conversion that uses Windows before the second input fails.
        struct Clobber;
        impl From<Clobber> for mem::WideInput<'static> {
            fn from(_: Clobber) -> Self {
                unsafe { api::sys::SetLastError(777) };
                Self::Text("first")
            }
        }
        api::sys::SetLastError(456);
        assert_eq!(
            StrCmpW(Clobber, "bad\0second"),
            Err(winelib::Error::InteriorNul)
        );
        assert_eq!(api::sys::GetLastError(), 456);
        assert_ne!(UrlIsW("file:///example", 3)?, 0); // URLIS_FILEURL
        let needed = GetCurrentDirectoryW(None)?;
        assert!(needed > 1);
        let mut cwd = vec![0u16; needed as usize];
        assert_eq!(GetCurrentDirectoryW(Some(&mut cwd))?, needed - 1);
        assert_eq!(
            GetCurrentDirectoryW(Some(&mut [])),
            Err(winelib::Error::InvalidLayout)
        );
        let data = [1, 2, 0, 3, 4];
        let mut hash = [0xff; 10];
        assert_eq!(HashData(&data, &mut hash[..8])?, 0);
        let mut expected = mem::vec![0u8; 8]?;
        let mut input = mem::vec![0u8; 5]?;
        input.copy_from_slice(&data);
        assert_eq!(
            api::sys::HashData(input.as_ptr(), 5, expected.as_mut_ptr(), 8),
            0
        );
        assert_eq!(&hash[..8], &expected[..]);
        assert_eq!(hash[8..], [0xff; 2]);
        assert_eq!(HashData(&[], &mut hash), Err(winelib::Error::InvalidLayout));
    }
    assert!(len > 0 && (len as usize) < path_buf.len());
    let mod_path = String::from_utf16_lossy(&path_buf[..len as usize]);

    // Check low-memory guarantees when constrained.
    let stack_local = 0x1234_5678u64;
    let heap_val = Box::new(0x8765_4321u64);
    let fn_addr = run as *const () as usize;
    let stack_addr = (&stack_local as *const u64) as usize;
    let heap_addr = (&*heap_val as *const u64) as usize;
    #[cfg(winelib_memory = "low31")]
    {
        let limit = 1usize << 31;
        assert!(fn_addr < limit, "code above 2 GiB: {fn_addr:#x}");
        assert!(stack_addr < limit, "stack above 2 GiB: {stack_addr:#x}");
        assert!(heap_addr < limit, "heap above 2 GiB: {heap_addr:#x}");
    }
    #[cfg(winelib_memory = "low32")]
    {
        let limit = 1usize << 32;
        assert!(fn_addr < limit, "code above 4 GiB: {fn_addr:#x}");
        assert!(stack_addr < limit, "stack above 4 GiB: {stack_addr:#x}");
        assert!(heap_addr < limit, "heap above 4 GiB: {heap_addr:#x}");
    }
    println!(
        "DUAL addrs code={fn_addr:#x} stack={stack_addr:#x} heap={heap_addr:#x} mod={mod_path}"
    );

    // Worker thread check (including low-memory stack guarantee when constrained).
    let worker_tid = winelib::thread::spawn(|| {
        let local = 0x55aa_1234u64;
        let _worker_stack = (&local as *const u64) as usize;
        #[cfg(winelib_memory = "low31")]
        assert!(
            _worker_stack < (1usize << 31),
            "worker stack above 2 GiB: {_worker_stack:#x}"
        );
        #[cfg(winelib_memory = "low32")]
        assert!(
            _worker_stack < (1usize << 32),
            "worker stack above 4 GiB: {_worker_stack:#x}"
        );
        unsafe { api::sys::GetCurrentThreadId() }
    })
    .join()
    .unwrap();
    assert_ne!(worker_tid, 0);
    assert_ne!(worker_tid, main_tid);

    if let Ok(prefix) = std::env::var("WINEPREFIX") {
        let ready = std::path::Path::new(&prefix).is_dir();
        println!("DUAL prefix={prefix} ready={ready}");
    }

    // COM projection + reverse implementation + BSTR.
    check_com()?;

    // Custom DLL + 64-round nested callbacks across main + worker threads.
    let mut dll_ok = false;
    if let Some(dll_path) = sample_dll {
        let dll = Arc::new(unsafe { api::sample::Sample::load(&dll_path) }?);
        let barrier = Arc::new(Barrier::new(2));
        let other = dll.clone();
        let rendezvous = barrier.clone();
        let worker = winelib::thread::spawn(move || exercise_dll(&other, &rendezvous));
        let tid = exercise_dll(&dll, &barrier)?;
        assert_ne!(worker.join().unwrap()?, tid);
        close_dll(Arc::into_inner(dll).unwrap())?;
        dll_ok = true;
    } else {
        // Still report an ABI-owned allocation address so LAA tests can verify address placement.
        let marker = mem::new(42u32)?;
        println!("DUAL row={:p}", &*marker);
    }

    let launched = match winelib::launched_target() {
        None => "none",
        Some(winelib::Backend::Win64) => "win64",
        Some(winelib::Backend::Wow64) => "wow64",
        #[cfg(target_arch = "aarch64")]
        Some(winelib::Backend::Aarch64) => "aarch64",
    };
    let memory = if cfg!(winelib_memory = "low31") {
        "low31"
    } else if cfg!(winelib_memory = "low32") {
        "low32"
    } else {
        "mixed"
    };
    println!(
        "DUAL PASS abi={} width={} memory={} launched={} payload={} dll={}",
        sub::label(),
        api::POINTER_WIDTH,
        memory,
        launched,
        payload,
        dll_ok
    );
    Ok(())
}
