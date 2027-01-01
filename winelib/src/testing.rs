//! Support for the application-only test entry emitted by winelib-macros.
use std::sync::{Mutex, OnceLock};

static HEAD: Mutex<Option<&Case>> = Mutex::new(None);

pub struct Case {
    name: &'static str,
    ignored: bool,
    invoke: fn() -> i32,
    next: OnceLock<Option<&'static Case>>,
}

impl Case {
    pub const fn new(name: &'static str, ignored: bool, invoke: fn() -> i32) -> Self {
        Self {
            name,
            ignored,
            invoke,
            next: OnceLock::new(),
        }
    }

    // Constructors may run before Wine initializes low memory. Link only
    // static nodes here; allocate and execute user code inside run().
    pub fn register(&'static self) {
        let mut head = HEAD.lock().unwrap();
        if self.next.set(*head).is_ok() {
            *head = Some(self);
        }
    }
}

#[cfg(winelib_target = "dual")]
pub fn launch() -> crate::Launch {
    match std::env::var("WINELIB_TEST_BACKEND").as_deref() {
        Ok("wow64") => crate::Launch::wow64(run),
        #[cfg(target_arch = "aarch64")]
        Ok("aarch64") => crate::Launch::aarch64(run),
        _ => crate::Launch::win64(run),
    }
}

pub fn run() -> i32 {
    let filter = std::env::var("WINELIB_TEST_FILTER").unwrap_or_default();
    let mode = std::env::var("WINELIB_TEST_MODE").unwrap_or_default();
    let exact = std::env::var("WINELIB_TEST_EXACT").as_deref() == Ok("1");
    let skip = std::env::var("WINELIB_TEST_SKIP").unwrap_or_default();
    let listing = std::env::var("WINELIB_TEST_LIST").unwrap_or_default();
    let matches = |name: &str, pattern: &str| {
        if exact {
            name == pattern
        } else {
            name.contains(pattern)
        }
    };
    let mut cases = Vec::new();
    let mut next = *HEAD.lock().unwrap();
    if next.is_none() {
        eprintln!("no #[winelib::test] cases registered");
        return 1;
    }
    while let Some(case) = next {
        if (filter.is_empty() || matches(case.name, &filter))
            && !skip.lines().any(|p| matches(case.name, p))
        {
            cases.push(case);
        }
        next = *case.next.get().unwrap();
    }
    cases.sort_by_key(|case| case.name);
    if exact && !filter.is_empty() && cases.is_empty() {
        eprintln!("no Wine test named {filter}");
        return 1;
    }
    let (mut passed, mut failed, mut ignored) = (0, 0, 0);
    for case in cases {
        let selected = mode == "include-ignored" || case.ignored == (mode == "ignored");
        if listing == "1" {
            if mode.is_empty() || selected {
                println!("{}: test", case.name);
            }
        } else if !selected {
            ignored += 1;
        } else if listing == "discover" {
            println!("winelib-case: {}", case.name);
        } else {
            eprintln!("running {}", case.name);
            if matches!(std::panic::catch_unwind(case.invoke), Ok(0)) {
                passed += 1;
            } else {
                eprintln!("FAILED {}", case.name);
                failed += 1;
            }
        }
    }
    if listing == "discover" {
        println!("winelib-discovery-complete");
    } else if listing != "1" {
        println!("test result: {passed} passed; {failed} failed; {ignored} skipped");
    }
    i32::from(failed != 0)
}
