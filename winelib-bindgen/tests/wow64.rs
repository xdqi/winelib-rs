//! Exercise generated ELF64 code with a recording transport. The actual PE32
//! dispatcher is built and run in cargo-winelib/tests/wow64/run.sh.
use std::{env, fs, process::Command};
use winelib_bindgen::{builder, Target};

#[test]
fn generates_paired_calls_and_marshals_guest_values() {
    let dir = env::temp_dir().join(format!("wow64-calls-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let out = dir.join("api.rs");
    let mut gen = builder();
    gen.wow64().target(Target::X86_64).output(&out).filters([
        "BLOB",
        "Windows.Win32.MulDiv",
        "SetLastError",
        "GetCurrentProcess",
        "GetWindowLongPtrW",
        "GetWindowLongW",
        "FileTimeToSystemTime",
        "VerSetConditionMask",
        "send", // Also guard against a transport helper shadowing Winsock.
    ]);
    assert!(gen.write());
    assert!(!gen.write());
    let header = fs::read_to_string(out.with_extension("pe32.h")).unwrap();
    assert_eq!(header.matches("    case ").count(), 8);
    assert_eq!(header.matches("GetWindowLongW(").count(), 2);
    assert!(header.contains("FileTimeToSystemTime(") && header.contains("NtCallbackReturn("));
    assert_eq!(
        fs::read_to_string(out.with_extension("pe32.libs")).unwrap(),
        "-lkernel32\n-luser32\n-lws2_32\n"
    );
    assert_eq!(
        fs::read_to_string(out.with_extension("imports.txt")).unwrap(),
        ""
    );
    let rust = fs::read_to_string(&out).unwrap();
    assert!(rust.contains("pub struct BLOB") && !rust.contains("extern \""));
    let check = dir.join("check.rs");
    fs::write(
        &check,
        r#"
        #![allow(nonstandard_style)]
        include!("api.rs");
        use winelib_error::Result;
        const _: Result<()> = Ok(());
        fn main() {
            assert_eq!(core::mem::size_of::<Wow64Reply>(), 24);
            let api = Wow64::new(0xff001234, 37, |words| {
                assert_eq!(words[0], 0xff001234);
                assert_eq!(words[1] as u32, 37);
                let tag = (words[1] >> 32) as u32;
                let value = match &words[2..] {
                    [] => 0xffff_ffff,
                    [0xdeadbeef] => 0,
                    [0xff112233, 0xf0001234, 3, 0] => 3,
                    [0xf0001234, 0xff000008] => 1,
                    [a, 4, 2] if *a == (-21i64) as u64 => (-42i64) as u64,
                    [0x8100_0000_0000_0000, 1, 1] => 0x8100_0000_0000_0001,
                    other => panic!("bad arguments: {:x?}", other),
                };
                Ok(Wow64Reply { tag, value, last_error: 87, ..Default::default() })
            });
            unsafe {
                assert_eq!(api.GetCurrentProcess().unwrap().value.addr(), u32::MAX);
                let result = api.MulDiv(-21, 4, 2).unwrap();
                assert_eq!((result.value, result.last_error), (-42, 87));
                assert_eq!(api.SetLastError(0xdeadbeef).unwrap().value, ());
                let buf = Ptr32::<i8>::from_addr(0xf0001234);
                assert_eq!(api.send(0xff112233, buf, 3, 0).unwrap().value, 3);
                let file = Ptr32::<FILETIME>::from_addr(0xf0001234);
                let time = Ptr32::<SYSTEMTIME>::from_addr(0xff000008);
                assert_eq!(api.FileTimeToSystemTime(file, time).unwrap().value, 1);
                let high = 0x8100_0000_0000_0000;
                assert_eq!(api.VerSetConditionMask(high, 1, 1).unwrap().value, high | 1);
                let wrong = Wow64::new(1, 2, |w| Ok(Wow64Reply {
                    tag: (w[1] >> 32) as u32 ^ 1, value: 1, ..Default::default()
                }));
                assert_eq!(wrong.MulDiv(1, 1, 1).err(), Some(winelib_error::Error::ProtocolMismatch));
                let failed = Wow64::new(1, 2, |_| Err(-42));
                assert_eq!(failed.MulDiv(1, 1, 1).err(), Some(winelib_error::Error::Transport(winelib_error::NtStatus(-42))));
            }
        }
    "#,
    )
    .unwrap();
    let exe = dir.join("check");
    let status = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args([
            "--edition=2018",
            "-Dwarnings",
            "--target",
            Target::X86_64.triple(),
        ])
        .arg(&check)
        .arg("-o")
        .arg(&exe)
        .status()
        .unwrap();
    assert!(status.success());
    assert!(Command::new(exe).status().unwrap().success());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_rejects_unsupported_calls_before_replacing_the_pair() {
    let dir = env::temp_dir().join(format!("wow64-cli-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let out = dir.join("api.rs");
    let run = |opts: &[&str], name: &str| {
        Command::new(env!("CARGO_BIN_EXE_winelib-bindgen"))
            .arg("--wow64")
            .args(opts)
            .arg("--out")
            .arg(&out)
            .arg(name)
            .output()
            .unwrap()
    };
    assert!(run(&[], "MulDiv").status.success());
    let pair =
        || ["rs", "pe32.h", "pe32.libs"].map(|ext| fs::read(out.with_extension(ext)).unwrap());
    let before = pair();
    for (opts, name, message) in [
        (&["--target", "i386"][..], "MulDiv", "Linux x86-64 consumer"),
        (&["--guest32"][..], "MulDiv", "usage:"),
        (&[][..], "WSADATA", "at least one Win32 function"),
        (
            &[][..],
            "WindowFromPoint",
            "unsupported WoW64 value type POINT",
        ),
        (&[][..], "EnumWindows", "EnumWindows: unsupported WoW64"),
        (&[][..], "RtlVirtualUnwind2", "missing RtlVirtualUnwind2"),
    ] {
        let result = run(opts, name);
        assert!(!result.status.success(), "{name}");
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(error.contains(message), "{name}: {error}");
        assert_eq!(pair(), before);
    }
    fs::remove_dir_all(dir).unwrap();
}
