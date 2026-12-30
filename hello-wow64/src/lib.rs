//! Only Rust is needed on the application side. Add the sample provider with
//! `--dll` to exercise a scoped PE32 callback and a nested call on this thread.
use winelib::{Ptr32, Wow64};

impl From<(Ptr32<u8>, u32)> for sample::Text {
    fn from((data, len): (Ptr32<u8>, u32)) -> Self {
        Self { data, len }
    }
}

struct Host<'a> {
    windows: windows::Binding<'a>,
    dll: sample::Sample<'a>,
}

fn load_sample(wine: &Wow64) -> winelib::Result<Host<'_>> {
    // SAFETY: load only the matching, trusted PE32 test provider staged with --dll.
    let dll = unsafe { sample::Sample::load(wine, r"Z:\app\i386-windows\sample_provider.dll") }?;
    Ok(Host {
        windows: windows::bind(wine),
        dll,
    })
}

#[winelib::main(wow64)]
fn main(wine: &Wow64) -> winelib::Result<()> {
    let windows = windows::bind(wine);
    let thread = std::thread::current().id();
    // SAFETY: the two system calls use only integer arguments.
    unsafe {
        assert_eq!(
            windows.GetCurrentThreadId()?.value,
            wine.current_thread_id()
        );
        assert_eq!(windows.MulDiv(14, 9, 3)?.value, 42);
    }
    println!("WoW64 system calls passed");
    if !std::path::Path::new("/app/i386-windows/sample_provider.dll").is_file() {
        return Ok(());
    }
    let Host { windows, dll } = load_sample(wine)?;
    assert!(!dll.has_scale_v2());
    let outcome = wine.with_arena_outcome(65536, |arena| -> winelib::Result<()> {
        let text = arena.str("abc")?;
        let row = arena.alloc(sample::Row {
            tag: 9,
            score: 1.5,
            name: text.view(),
        })?;
        let ptr = row.as_ptr32();
        println!("WoW64 row={:#x}", ptr.addr());
        // SAFETY: the DLL borrows the row, its text and both observers only
        // for the duration of each synchronous call. The cookie is unused.
        unsafe {
            let observe = |_, view: Ptr32<sample::Row>| {
                assert_eq!(std::thread::current().id(), thread);
                assert_eq!(
                    windows.GetCurrentThreadId().unwrap().value,
                    wine.current_thread_id()
                );
                assert_eq!(view.addr(), ptr.addr());
                // Finish reading the provider's view before re-entering the DLL.
                let (data, len) = view.try_with_ref(|r| (r.name.data, r.name.len)).unwrap();
                assert!(data.try_with_slice(len, |s| s == b"abc").unwrap());
                assert_eq!(
                    dll.scale_v1(0x4000_0000_0000_0001, 3).unwrap().value,
                    0xc000_0000_0000_0003u64 as i64
                );
                let nested = dll.visit_v1(view, Some(&|_, _| -8), Ptr32::null()).unwrap();
                assert_eq!(nested.value, -7);
                12
            };
            for _ in 0..64 {
                assert_eq!(dll.visit_v1(ptr, Some(&observe), Ptr32::null())?.value, 13);
            }
        }
        Ok(())
    })?;
    if let Err(error) = &outcome.cleanup {
        eprintln!("Arena cleanup after the DLL calls: {error}");
    }
    outcome.result?;
    outcome.cleanup?;
    dll.close()?;
    println!("WoW64 nested callbacks passed (64 rounds)");
    Ok(())
}
