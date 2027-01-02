//! Each STA owns a Wine memory stream and a Rust object with two COM faces.
mod automation;
use std::{cell::Cell, ffi::c_void, ptr, rc::Rc};
use w::com::{
    self, IObjectArray, IObjectCollection, IPersist, ISequentialStream, IStream, IUnknown,
    Interface,
};

#[cfg(not(winelib_target = "wow64"))]
#[allow(
    dead_code,
    non_snake_case,
    non_upper_case_globals,
    non_camel_case_types,
    clippy::upper_case_acronyms,
    clippy::type_complexity
)]
mod w {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

#[cfg(winelib_target = "wow64")]
type Slot = winelib::Ptr32<c_void>;
#[cfg(not(winelib_target = "wow64"))]
type Slot = *mut c_void;
fn unpack(p: Slot) -> *mut c_void {
    #[cfg(winelib_target = "wow64")]
    return p.as_ptr();
    #[cfg(not(winelib_target = "wow64"))]
    p
}
const E_POINTER: i32 = 0x80004003u32 as i32;
const E_INVALIDARG: i32 = 0x80070057u32 as i32;
const E_NOTIMPL: i32 = 0x80004001u32 as i32;
const E_NOINTERFACE: i32 = 0x80004002u32 as i32;

#[winelib::implement(com::IObjectCollection, com::IPersist)]
struct Collection {
    thread: u32,
    item: IStream,
    nested: Cell<bool>,
    calls: Cell<u32>,
    destroyed: Rc<Cell<bool>>,
}
impl Drop for Collection {
    fn drop(&mut self) {
        assert!(!self.destroyed.replace(true));
    }
}
impl com::IObjectCollection_Impl for Collection {
    fn GetCount(&self) -> com::Result<u32> {
        assert_eq!(unsafe { w::GetCurrentThreadId() }, self.thread);
        if self.nested.get() {
            self.calls.set(self.calls.get() + 1);
        }
        Ok(1)
    }
    unsafe fn GetAt(&self, index: u32, iid: *const w::GUID, out: *mut Slot) -> i32 {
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
        w::IUnknown_QueryInterface(self.item.as_raw(), iid, out)
    }
    fn AddFromArray(&self, src: Option<&IObjectArray>) -> com::Result<()> {
        let src = src.ok_or(E_POINTER)?;
        // Reenter the same implementation via its inherited, borrowed face.
        assert!(!self.nested.replace(true));
        let count = unsafe { src.GetCount() };
        self.nested.set(false);
        assert_eq!(count, Ok(1));
        Err(E_NOTIMPL) // No mutations on this read-only test collection.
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
    unsafe fn GetClassID(&self, out: *mut w::GUID) -> i32 {
        if out.is_null() {
            return E_POINTER;
        }
        *out = w::GUID::default();
        E_NOTIMPL
    }
}
// The same object cannot register both a derived face and its base.
impl com::IObjectArray_Impl for Collection {
    fn GetCount(&self) -> com::Result<u32> {
        unreachable!()
    }
    unsafe fn GetAt(&self, _: u32, _: *const w::GUID, _: *mut Slot) -> i32 {
        unreachable!()
    }
}

unsafe fn roundtrip(thread: u32) {
    let mut slot = w::mem::new(Slot::default()).unwrap();
    assert_eq!(
        w::CreateStreamOnHGlobal(Default::default(), 1, &mut *slot),
        0
    );
    let item = IStream::from_raw(unpack(*slot)).unwrap();
    let identity = item.cast::<IUnknown>().unwrap();
    let destroyed = Rc::new(Cell::new(false));
    let mut builder = com::Builder::new(Collection {
        thread,
        item,
        nested: Cell::default(),
        calls: Cell::default(),
        destroyed: destroyed.clone(),
    })
    .unwrap();
    assert_eq!(builder.add::<IObjectArray>(), Err(E_INVALIDARG));
    assert_eq!(builder.add::<IPersist>(), Err(E_INVALIDARG));
    let root = builder.build().unwrap();
    let persist = root.cast::<IPersist>().unwrap();
    assert_ne!(root.as_raw(), persist.as_raw());
    // The policy applies to our Rust allocations, not arbitrary Wine objects
    // such as the external stream or Automation strings.
    #[cfg(any(winelib_memory = "low31", winelib_memory = "low32"))]
    {
        let limit = if cfg!(winelib_memory = "low31") {
            i32::MAX as usize
        } else {
            u32::MAX as usize
        };
        assert!(c"com".as_ptr().addr() <= limit);
        assert!(ptr::addr_of!(root).addr() <= limit);
        assert!(ptr::from_ref(&*root).addr() <= limit);
        assert!(root.as_raw().addr() <= limit);
        assert!(persist.as_raw().addr() <= limit);
    }
    assert_eq!(root.reference_count(), 2);
    {
        let collection = persist.cast::<IObjectCollection>().unwrap();
        let array = collection.cast::<IObjectArray>().unwrap();
        assert_eq!(array.cast::<IUnknown>().unwrap().as_raw(), root.as_raw());
        assert_eq!(array.cast::<IStream>().err(), Some(E_NOINTERFACE));
        assert_eq!(collection.GetCount(), Ok(1));
        assert_eq!(collection.AddFromArray(None), Err(E_POINTER));
        for _ in 0..16 {
            assert_eq!(collection.AddFromArray(Some(&array)), Err(E_NOTIMPL));
        }
        assert_eq!(root.calls.get(), 16);
        assert_eq!(root.reference_count(), 4);
        let iid = w::mem::new(ISequentialStream::IID).unwrap();
        *slot = winelib::abi(root.as_raw());
        assert_eq!(
            w::IObjectArray_GetAt(array.as_raw(), 1, &*iid, &mut *slot),
            E_INVALIDARG
        );
        assert!(unpack(*slot).is_null());
        assert_eq!(
            w::IObjectArray_GetAt(array.as_raw(), 0, &*iid, &mut *slot),
            0
        );
        let stream = ISequentialStream::from_raw(unpack(*slot)).unwrap();
        assert_eq!(
            stream.cast::<IUnknown>().unwrap().as_raw(),
            identity.as_raw()
        );
        let data = w::mem::new(42u32).unwrap();
        let mut written = w::mem::new(0u32).unwrap();
        assert_eq!(
            w::ISequentialStream_Write(
                stream.as_raw(),
                ptr::from_ref(&*data).cast(),
                4,
                &mut *written
            ),
            0
        );
        assert_eq!(*written, 4);
    }
    assert_eq!(root.reference_count(), 2);
    let expected = root.as_raw();
    drop(root);
    assert!(!destroyed.get());
    assert_eq!(persist.cast::<IUnknown>().unwrap().as_raw(), expected);
    let mut clsid = w::mem::new(IPersist::IID).unwrap();
    assert_eq!(
        w::IPersist_GetClassID(persist.as_raw(), &mut *clsid),
        E_NOTIMPL
    );
    assert_eq!(clsid.data1, 0);
    drop(persist);
    assert!(destroyed.get());
}

// Exercise BOOL input conversion and preservation of a noncanonical true result.
#[winelib::implement(com::ITfUIElement)]
struct Visibility(Cell<i32>);

impl com::ITfUIElement_Impl for Visibility {
    fn Show(&self, visible: bool) -> com::Result<()> {
        self.0.set(if visible { -1 } else { 0 });
        Ok(())
    }
    fn IsShown(&self) -> com::Result<i32> {
        Ok(self.0.get())
    }
    fn GetDescription(&self) -> com::Result<com::BSTR> {
        Err(E_NOTIMPL)
    }
    unsafe fn GetGUID(&self, _: *mut w::GUID) -> i32 {
        E_NOTIMPL
    }
}

fn apartment() -> u32 {
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            unsafe { w::CoUninitialize() };
        }
    }
    unsafe {
        let thread = w::GetCurrentThreadId();
        assert!(matches!(w::CoInitializeEx(ptr::null_mut(), 2), 0 | 1));
        let _apartment = Apartment;
        roundtrip(thread);
        automation::check();
        let root = com::Builder::new(Visibility(Cell::new(0)))
            .unwrap()
            .build()
            .unwrap();
        let element = root.cast::<com::ITfUIElement>().unwrap();
        element.Show(true).unwrap();
        assert_eq!(element.IsShown(), Ok(-1));
        element.Show(false).unwrap();
        assert_eq!(element.IsShown(), Ok(0));
        thread
    }
}

#[winelib::main]
fn main() {
    let startup = apartment();
    assert_eq!(startup, winelib::startup_thread_id());
    let worker = winelib::thread::spawn(apartment).join().unwrap();
    assert_ne!(worker, startup);
    println!(
        "COM PASS backend={} memory={} slot={} apartments=2 nested=32 written=8 destroyed=2 bstr=ok",
        env!("WINELIB_APP_TARGET"),
        env!("WINELIB_APP_MEMORY"),
        size_of::<Slot>()
    );
}
