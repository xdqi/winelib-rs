use std::{env, sync::Arc, thread, time::Duration};

// Attribute proc macros cannot receive out-of-line `mod` items on stable
// Rust, so wrap the file in an inline module expanded after ABI selection.
macro_rules! engine_mod {
    () => {
        mod imp {
            include!("engine/mod.rs");
        }
        pub use imp::*;
    };
}

#[winelib::for_abi(win32, win64, aarch64)]
mod engine {
    engine_mod!();
}

#[winelib::main]
fn main() -> winelib::Launch {
    println!("DUAL_MAIN_ENTERED");
    let mut mode = None::<&'static str>;
    let mut exit_code = None::<i32>;
    let mut sample_dll = None::<String>;
    let mut cross_call = false;
    let mut spawn_leak = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--win64" => mode = Some("win64"),
            "--wow64" => mode = Some("wow64"),
            "--aarch64" => mode = Some("aarch64"),
            "--exit" => {
                let code = args
                    .next()
                    .expect("missing --exit code")
                    .parse::<i32>()
                    .expect("invalid --exit code");
                exit_code = Some(code);
            }
            "--sample-dll" => {
                sample_dll = Some(args.next().expect("missing --sample-dll path"));
            }
            "--set-prefix" => {
                let path = args.next().expect("missing --set-prefix path");
                // SAFETY: pre-Wine selection is single-threaded.
                unsafe { env::set_var("WINEPREFIX", path) };
            }
            "--set-libdir" => {
                let path = args.next().expect("missing --set-libdir path");
                // SAFETY: pre-Wine selection is single-threaded.
                unsafe { env::set_var("WINE_LIBDIR", path) };
            }
            "--cross-call" => cross_call = true,
            "--spawn-leak" => spawn_leak = true,
            _ => {}
        }
    }

    if let Some(code) = exit_code {
        return winelib::Launch::exit(code);
    }

    if spawn_leak {
        let ready = Arc::new(std::sync::Barrier::new(2));
        let signal = ready.clone();
        thread::spawn(move || {
            signal.wait();
            thread::sleep(Duration::from_secs(5));
        });
        ready.wait();
    }

    match mode {
        Some("win64") => {
            let payload = String::from("moved-payload-64");
            winelib::Launch::win64(move || -> winelib::Result<()> {
                if cross_call {
                    let _ = unsafe { win32::sys::GetCurrentThreadId() };
                    return Ok(());
                }
                engine::win64::run(payload, sample_dll)
            })
        }
        Some("wow64") => {
            let payload = String::from("moved-payload-32");
            winelib::Launch::wow64(move || -> winelib::Result<()> {
                if cross_call {
                    let _ = unsafe { win64::sys::GetCurrentThreadId() };
                    return Ok(());
                }
                engine::win32::run(payload, sample_dll)
            })
        }
        #[cfg(target_arch = "aarch64")]
        Some("aarch64") => {
            let payload = String::from("moved-payload-a64");
            winelib::Launch::aarch64(move || -> winelib::Result<()> {
                if cross_call {
                    let _ = unsafe { win64::sys::GetCurrentThreadId() };
                    return Ok(());
                }
                engine::aarch64::run(payload, sample_dll)
            })
        }
        _ => {
            eprintln!("dual-check: specify --win64, --wow64, --aarch64 or --exit <code>");
            winelib::Launch::exit(2)
        }
    }
}

#[cfg(test)]
mod wine_tests {
    #[winelib::test]
    fn startup_thread() {
        assert!(winelib::thread::active());
        assert_ne!(winelib::startup_thread_id(), 0);
        match std::env::var("WINELIB_TEST_BACKEND").unwrap().as_str() {
            "win64" => assert!(winelib::thread::active_native()),
            "wow64" => assert!(winelib::thread::active_wow64()),
            #[cfg(target_arch = "aarch64")]
            "aarch64" => assert!(winelib::thread::active_aarch64()),
            other => panic!("unexpected backend: {other}"),
        }
    }

    #[winelib::test]
    #[ignore]
    fn intentional_failure() -> Result<(), &'static str> {
        Err("intentional test failure")
    }
}
