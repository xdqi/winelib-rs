//! Validate the paired build-script API in an isolated Cargo environment.
use std::{env, fs, process::Command};
use winelib_bindgen::{builder, wow64_app, Target};

fn generate(case: &str) {
    let mut binding = builder();
    match case {
        "system" => {
            binding.filters([
                "BLOB",
                "Windows.Win32.MulDiv",
                "SetLastError",
                "GetCurrentProcess",
                "GetWindowLongPtrW",
                "GetWindowLongW",
                "FileTimeToSystemTime",
                "VerSetConditionMask",
                "send",
            ]);
        }
        "load" | "load_resident" | "close" | "sample" => {
            binding
                .abi(&format!(
                    r#"pub type F = unsafe extern "system" fn();
                       pub mod exports {{ pub use super::F as {case}; }}"#
                ))
                .dynamic_library_name("Sample");
            if case == "sample" {
                binding.optional("typo");
            }
        }
        _ => {
            binding.filter(case);
        }
    }
    wow64_app().bindings("api", &binding).write();
}

#[test]
fn validates_calls_before_replacing_the_pair() {
    if let Ok(case) = env::var("WINELIB_GENERATOR_CASE") {
        return generate(&case);
    }
    let dir = env::temp_dir().join(format!("wow64-calls-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let run = |case: &str, target: Target| {
        Command::new(env::current_exe().unwrap())
            .args([
                "--nocapture",
                "--exact",
                "validates_calls_before_replacing_the_pair",
            ])
            .env("WINELIB_GENERATOR_CASE", case)
            .env("OUT_DIR", &dir)
            .env("TARGET", target.triple())
            .env("WINELIB_TARGET", "wow64")
            .env_remove("WINELIB_MEMORY")
            .output()
            .unwrap()
    };
    let pair = || {
        [
            "winelib.rs",
            "winelib/bridge.h",
            "winelib/bridge.libs",
            "winelib/slot0.rs",
            "winelib/slot0.pe32.h",
            "winelib/slot0.pe32.libs",
        ]
        .map(|name| fs::read_to_string(dir.join(name)).unwrap())
    };
    let ok = run("system", Target::X86_64);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let before = pair();
    let [_, _, libs, rust, header, slot_libs] = &before;
    assert_eq!(header.matches("    case ").count(), 8);
    assert_eq!(header.matches("GetWindowLongW(").count(), 2);
    assert!(header.contains("FileTimeToSystemTime(") && header.contains("NtCallbackReturn("));
    assert_eq!(libs, "-lkernel32\n-luser32\n-lws2_32\n");
    assert_eq!(slot_libs, libs);
    assert_eq!(
        fs::read(dir.join("winelib/slot0.imports.txt")).unwrap(),
        b""
    );
    assert!(rust.contains("pub struct BLOB") && !rust.contains("extern \""));
    assert!(run("system", Target::X86_64).status.success());
    assert_eq!(pair(), before);
    for (case, target, message) in [
        ("system", Target::I386, "incompatible with Rust TARGET"),
        ("WSADATA", Target::X86_64, "at least one Win32 function"),
        (
            "WindowFromPoint",
            Target::X86_64,
            "unsupported WoW64 value type POINT",
        ),
        (
            "RtlVirtualUnwind2",
            Target::X86_64,
            "missing RtlVirtualUnwind2",
        ),
        ("load", Target::X86_64, "export load conflicts"),
        (
            "load_resident",
            Target::X86_64,
            "export load_resident conflicts",
        ),
        ("close", Target::X86_64, "export close conflicts"),
        ("sample", Target::X86_64, "typo"),
    ] {
        let result = run(case, target);
        let output = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && output.contains(message),
            "{case}: {output}"
        );
        assert_eq!(pair(), before);
    }
    fs::remove_dir_all(dir).unwrap();
}
