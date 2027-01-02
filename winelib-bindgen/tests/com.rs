//! Offline acceptance and rejection controls for the paired COM experiment.
mod support;
use std::{
    env, fs,
    path::Path,
    process::{Command, Output},
};
use winelib_bindgen::{builder, wow64_app};

fn generate(dir: &Path, case: &str) -> Output {
    Command::new(env::current_exe().unwrap())
        .args(["--exact", "named_com_slots", "--nocapture"])
        .env("COM_BINDGEN_TEST_CASE", case)
        .env("TARGET", support::runtime_triple())
        .env("WINELIB_TARGET", "wow64")
        .env("WINELIB_MEMORY", "mixed")
        .env("OUT_DIR", dir)
        .output()
        .unwrap()
}

#[test]
fn named_com_slots() {
    if let Ok(case) = env::var("COM_BINDGEN_TEST_CASE") {
        let mut b = builder();
        b.filter("CoCreateInstance");
        match case.as_str() {
            "ok" => b
                .com_interface(
                    "msctf.h",
                    "ITfSource",
                    &["QueryInterface", "AddRef", "Release", "AdviseSink"],
                    false,
                )
                .com_interface("msctf.h", "ITfThreadMgrEventSink", &[], true)
                .com_interface("msctf.h", "ITfKeyEventSink", &["OnKeyDown"], true)
                .com_interface("msctf.h", "ITfUIElementSink", &[], true)
                .com_interface(
                    "msctf.h",
                    "ITfThreadMgrEx",
                    &["ActivateEx", "Deactivate", "Release"],
                    true,
                )
                .com_interface("textstor.h", "ITextStoreACP", &["GetSelection"], true)
                .com_interface("msctf.h", "ITfContext", &["GetSelection"], false),
            "metadata" => b
                .com_interface(
                    "dbgeng.h",
                    "IDebugSystemObjects2",
                    &["GetNumberThreads"],
                    false,
                )
                .com_interface("vswriter.h", "IVssWMDependency", &["Release"], false)
                .com_interface("oleidl.h", "IViewObject", &["Unfreeze"], false),
            "missing" => b.com_interface("msctf.h", "ITfSource", &["NoSuchMethod"], false),
            "header" => b.com_interface("../msctf.h", "ITfSource", &["AdviseSink"], false),
            "missing-base" => {
                b.com_interface("msctf.h", "ITfThreadMgrEx", &["NoSuchBaseMethod"], false)
            }
            "duplicate" => b
                .com_interface("msctf.h", "ITfSource", &["AdviseSink"], false)
                .com_interface("msctf.h", "ITfSource", &["UnadviseSink"], false),
            "duplicate-method" => {
                b.com_interface("msctf.h", "ITfSource", &["Release", "Release"], false)
            }
            _ => unreachable!(),
        };
        return wow64_app().bindings("com", &b).write();
    }
    let dir = env::temp_dir().join(format!("paired-com-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let ok = generate(&dir, "ok");
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let read = |file: &str| fs::read_to_string(dir.join("winelib").join(file)).unwrap();
    let rust = read("slot0.rs");
    let pe = read("slot0.pe32.h");
    assert!(
        !rust.contains("ITfSource_UnadviseSink") && !read("bridge.libs").contains("winelib_com")
    );
    for check in [
        "->lpVtbl->AdviseSink(",
        "offsetof(ITfSourceVtbl, QueryInterface) == 0",
        "offsetof(ITfSourceVtbl, AddRef) == 4",
        "offsetof(ITfSourceVtbl, Release) == 8",
        "offsetof(ITfSourceVtbl, AdviseSink) == 12",
        "sizeof(ITfThreadMgrEventSinkVtbl) == 32",
        "offsetof(ITfKeyEventSinkVtbl, OnKeyDown) == 24",
        "(uint32_t)words[4], (int32_t)words[5]",
        "offsetof(ITfThreadMgrExVtbl, Release) == 8",
        "offsetof(ITfThreadMgrExVtbl, ActivateEx) == 56",
        "offsetof(ITfThreadMgrExVtbl, Deactivate) == 16",
        "sizeof(ITfThreadMgrExVtbl) == 64",
        "offsetof(ITextStoreACPVtbl, GetSelection) == 32",
        "sizeof(TS_SELECTION_ACP) == 16",
        "sizeof(TF_SELECTION) == 12",
        "offsetof(TF_SELECTIONSTYLE, fInterimChar) == 4",
        "sizeof(TS_STATUS) == 8",
    ] {
        assert!(pe.contains(check), "missing {check}");
    }
    for check in [
        "abi_at::<u32, _>(arg2, \"ITfKeyEventSink_OnKeyDown.arg2\")",
        "abi_at::<i32, _>(arg3, \"ITfKeyEventSink_OnKeyDown.arg3\")",
        "pub unsafe fn ITfSource_AdviseSink",
        "pub unsafe fn ITfSource_Release",
        "pub unsafe fn ITfThreadMgrEx_Release",
        "pub struct ITfUIElementSink_Vtbl",
        "pub struct ITextStoreACP_Vtbl",
        "pub struct ITfThreadMgrEx_Vtbl",
        "pub base__: IUnknown_Vtbl",
        "pub range: Ptr32<core::ffi::c_void>",
        "*mut TS_SELECTION_ACP",
        "*mut ::winelib::wow64::Handle32",
    ] {
        assert!(rust.contains(check), "missing {check}");
    }
    for (case, message) in [
        ("missing", "unknown methods"),
        ("header", "invalid COM selection"),
        ("missing-base", "unknown methods"),
        ("duplicate", "invalid COM selection"),
        ("duplicate-method", "duplicate COM method"),
    ] {
        let result = generate(&dir, case);
        let diagnostic = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && diagnostic.contains(message),
            "{case}: {diagnostic}"
        );
        assert_eq!(rust, read("slot0.rs"));
        assert_eq!(pe, read("slot0.pe32.h"));
    }
    let result = generate(&dir, "metadata");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let pe = read("slot0.pe32.h");
    for check in [
        "offsetof(IDebugSystemObjects2Vtbl, GetNumberThreads) == 36",
        "offsetof(IVssWMDependencyVtbl, Release) == 8",
        "offsetof(IViewObjectVtbl, Unfreeze) == 24",
    ] {
        assert!(pe.contains(check), "missing {check}");
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "requires the i686 MinGW SDK"]
fn sdk_rejects_wrong_com_offsets() {
    let dir = env::temp_dir().join(format!("paired-com-sdk-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let output = generate(&dir, "ok");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::write(
        dir.join("check.c"),
        "#include <windows.h>\n#include \"winelib/bridge.h\"\n",
    )
    .unwrap();
    let mut cc = Command::new(support::mingw32_gcc());
    cc.current_dir(&dir).args([
        "-std=c11",
        "-fsyntax-only",
        "-Wall",
        "-Wextra",
        "-Werror",
        "check.c",
    ]);
    assert!(cc.status().unwrap().success());
    let header = dir.join("winelib/slot0.pe32.h");
    let pe = fs::read_to_string(&header).unwrap();
    for (field, wrong, message) in [
        (
            "ITfThreadMgrExVtbl, Deactivate) == 16",
            "ITfThreadMgrExVtbl, Deactivate) == 20",
            "ITfThreadMgrEx.Deactivate slot",
        ),
        (
            "TF_SELECTION, style) == 4",
            "TF_SELECTION, style) == 8",
            "TF_SELECTION.style",
        ),
        (
            "TF_SELECTIONSTYLE, fInterimChar) == 4",
            "TF_SELECTIONSTYLE, fInterimChar) == 0",
            "TF_SELECTIONSTYLE.fInterimChar",
        ),
    ] {
        assert!(pe.contains(field));
        fs::write(&header, pe.replace(field, wrong)).unwrap();
        let bad = cc.output().unwrap();
        let diagnostic = String::from_utf8_lossy(&bad.stderr);
        assert!(
            !bad.status.success() && diagnostic.contains(message),
            "{field}: {diagnostic}"
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn shared_owners() {
    if let Ok(case) = env::var("COM_OWNER_TEST_CASE") {
        let mut b = builder();
        b.filter("CoCreateInstance")
            .com_interface(
                "objectarray.h",
                "IObjectArray",
                &["GetCount", "GetAt"],
                true,
            )
            .com_interface(
                "objectarray.h",
                "IObjectCollection",
                &["GetCount", "AddRef"],
                false,
            );
        if case != "missing-unknown" {
            b.com_interface(
                "unknwn.h",
                "IUnknown",
                &["QueryInterface", "AddRef", "Release"],
                false,
            );
        }
        let getter = ("IObjectArray", "GetCount");
        match case.as_str() {
            "wrong" => b.com_projection(&[("IObjectArray", "GetAt")]),
            "duplicate" => b.com_projection(&[getter, getter]),
            "absent" => b.com_projection(&[("IObjectCollection", "Clear")]),
            _ => b.com_projection(&[getter, ("IObjectCollection", "GetCount")]),
        };
        match case.as_str() {
            "hidden" => b.com_interface("d2d1_1.h", "ID2D1DeviceContext", &["Release"], false),
            "ambiguous" => {
                b.com_interface("d2d1_1.h", "ID2D1DeviceContext", &["DrawBitmap"], false)
            }
            "ambiguous-sink" => b.com_interface("d2d1_1.h", "ID2D1DeviceContext", &[], true),
            "zero-iid" => b
                .com_interface("vsbackup.h", "IVssWMDependency", &[], true)
                .com_interface("vsbackup.h", "IVssWMFiledesc", &[], false)
                .com_implement(&["IVssWMDependency"]),
            "reverse" => b.com_implement(&["IObjectArray"]),
            "not-sink" => b.com_implement(&["IObjectCollection"]),
            "repeat" => b.com_implement(&["IObjectArray", "IObjectArray"]),
            _ => &mut b,
        };
        if env::var("WINELIB_TARGET").unwrap() == "wow64" {
            wow64_app().bindings("w", &b).write();
        } else {
            b.write();
        }
        return;
    }
    let dir = env::temp_dir().join(format!("projected-com-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let generate = |target: &str, case: &str| {
        Command::new(env::current_exe().unwrap())
            .args(["--exact", "shared_owners", "--nocapture"])
            .env("COM_OWNER_TEST_CASE", case)
            .env(
                "TARGET",
                if target == "i386" {
                    "i686-unknown-linux-gnu"
                } else {
                    support::runtime_triple()
                },
            )
            .env("WINELIB_TARGET", target)
            .env_remove("WINELIB_MEMORY")
            .env("OUT_DIR", &dir)
            .output()
            .unwrap()
    };
    let read = |file: &str| fs::read_to_string(dir.join(file)).unwrap();
    for (target, abi) in [("wow64", ""), ("i386", "stdcall"), ("x86_64", "win64")] {
        // The native x64 iteration is compiled below, including all unused
        // ID2D1DeviceContext slots that hide ID2D1RenderTarget methods.
        let output = generate(target, "hidden");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let code = if target == "wow64" {
            let pe = read("winelib/slot0.pe32.h");
            assert!(pe.contains("offsetof(IObjectCollectionVtbl, GetCount) == 12"));
            assert!(pe.contains("->lpVtbl->GetCount("));
            read("winelib/slot0.rs")
        } else if target == "x86_64" && cfg!(target_os = "macos") {
            // macOS x86_64 generates the paired PE64 COM bridge.
            let code = read("bindings.rs");
            assert!(code.contains("pub unsafe fn IObjectArray_GetCount"));
            assert!(code.contains("::winelib::wow64::exchange("));
            assert!(!code.contains("Ptr32") && !code.contains("winelib_com"));
            assert!(!read("bindings.imports.txt").contains("winelib_com"));
            code
        } else {
            let code = read("bindings.rs");
            assert!(code.contains(&format!("unsafe extern \"{abi}\" fn")));
            assert!(code.contains("((*vt).GetCount)(arg0, arg1)"));
            assert!(code.contains("((*vt).base__.AddRef)(arg0)"));
            assert!(!code.contains("Ptr32") && !code.contains("winelib_com"));
            assert!(!read("bindings.imports.txt").contains("winelib_com"));
            code
        };
        assert!(code.contains("out_u32!(IObjectArray, GetCount, IObjectArray_GetCount)"));
        assert!(code.contains("out_u32!(IObjectCollection, GetCount, IObjectCollection_GetCount)"));
    }
    let good = read("bindings.rs");
    for target in ["x86_64", "wow64"] {
        for case in ["ambiguous", "ambiguous-sink"] {
            let result = generate(target, case);
            let diag = String::from_utf8_lossy(&result.stderr);
            assert!(
                !result.status.success()
                    && diag.contains("ambiguous COM method ID2D1DeviceContext."),
                "{diag}"
            );
        }
        let result = generate(target, "zero-iid");
        let diagnostic = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && diagnostic.contains("zero IID for IVssWMDependency"),
            "{diagnostic}"
        );
    }
    for case in ["missing-unknown", "wrong", "duplicate", "absent"] {
        let result = generate("x86_64", case);
        let msg = if case == "missing-unknown" {
            "requires IUnknown"
        } else {
            "unique selected HRESULT"
        };
        assert!(!result.status.success() && String::from_utf8_lossy(&result.stderr).contains(msg));
        assert_eq!(good, read("bindings.rs"));
    }
    if cfg!(not(target_os = "macos")) {
        fs::write(dir.join("check.rs"), include_str!("com/native.rs")).unwrap();
        let mut rustc = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
        rustc
            .current_dir(&dir)
            .args(["--edition=2021", "-Dwarnings", "check.rs"]);
        assert!(rustc.status().unwrap().success());
        assert!(Command::new(dir.join("check")).status().unwrap().success());
        let bad = rustc
            .args(["--cfg", "reject_threads", "--emit=metadata"])
            .output()
            .unwrap();
        let diag = String::from_utf8_lossy(&bad.stderr);
        assert!(
            !bad.status.success()
                && diag.contains("cannot be sent")
                && diag.contains("cannot be shared"),
            "{diag}"
        );
    }
    for case in ["not-sink", "repeat"] {
        let result = generate("x86_64", case);
        assert!(
            !result.status.success()
                && String::from_utf8_lossy(&result.stderr).contains("unique reverse table")
        );
        assert_eq!(good, read("bindings.rs"));
    }
    for target in ["wow64", "i386", "x86_64"] {
        let output = generate(target, "reverse");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let code = read(if target == "wow64" {
            "winelib/slot0.rs"
        } else {
            "bindings.rs"
        });
        assert!(
            code.contains("pub trait IObjectArray_Impl")
                && code.contains("fn __com_IObjectArray_GetAt")
        );
        assert!(!code.contains("pub trait IObjectCollection_Impl"));
    }
    if cfg!(not(target_os = "macos")) {
        reverse_fixture(&dir);
    }
    fs::remove_dir_all(dir).unwrap();
}

// Exercise the actual attribute and callback ABI with only the Wine thread
// entry stubbed. This is deliberately independent of system COM availability.
fn runtime_fixture(dir: &Path, source: &str) -> Command {
    fs::write(dir.join("reverse.rs"), source).unwrap();
    let mut rustc = support::runtime_rustc(dir, "reverse.rs", "x86_64");
    assert!(rustc.status().unwrap().success());
    assert!(Command::new(dir.join("reverse"))
        .status()
        .unwrap()
        .success());
    rustc
}

fn reverse_fixture(dir: &Path) {
    let mut rustc = runtime_fixture(dir, include_str!("com/reverse.rs"));
    // The thread guard terminates the calling process, not just the worker.
    let wrong = Command::new(dir.join("reverse"))
        .current_dir(dir)
        .arg("wrong-thread")
        .output()
        .unwrap();
    use std::os::unix::process::ExitStatusExt;
    let diagnostic = String::from_utf8_lossy(&wrong.stderr);
    // An ordinary panic in the control must not pass for the runtime's abort.
    const SIGABRT: i32 = 6; // Linux x86/x86-64
    assert!(
        wrong.status.signal() == Some(SIGABRT)
            && diagnostic.contains("winelib: COM callback on a different apartment thread"),
        "{}: {diagnostic}",
        wrong.status
    );
    let bad = rustc
        .args(["--cfg", "missing_method", "--emit=metadata"])
        .output()
        .unwrap();
    let diag = String::from_utf8_lossy(&bad.stderr);
    assert!(
        !bad.status.success()
            && diag.contains("not all trait items implemented")
            && diag.contains("GetAt"),
        "{diag}"
    );
}

fn grouped(case: &str) -> winelib_bindgen::Bindgen {
    use winelib_bindgen::ComReturn::U32;
    let mut b = builder();
    match case {
        "group-first" => b
            .com("objidl.h", "IStream", |i| i)
            .com("unknwn.h", "IUnknown", |i| i),
        "group-last" => b
            .com("unknwn.h", "IUnknown", |i| i)
            .com("objidl.h", "IStream", |i| i),
        "group-mixed-first" | "group-mixed-last" => {
            if case == "group-mixed-first" {
                b.com("objidl.h", "IPersistStream", |i| i.s_ok(&["Load"]));
            }
            b.com_interface("ocidl.h", "IPersistStreamInit", &["Load"], false)
                .com_typed(
                    "IPersistStreamInit",
                    &[("Load", winelib_bindgen::ComReturn::Status)],
                );
            if case == "group-mixed-last" {
                b.com("objidl.h", "IPersistStream", |i| i.s_ok(&["Load"]));
            }
            &mut b
        }
        "group-setter" => b.com("bdaiface.h", "IBDA_DigitalDemodulator", |i| {
            i.s_ok(&["put_SymbolRate"])
        }),
        "group-buffer" => b.com("bdaiface.h", "IFrequencyMap", |i| {
            i.s_ok(&["put_FrequencyMapping"])
        }),
        "group-owned" => b.com("msctf.h", "ITfUIElementMgr", |i| i.s_ok(&["GetUIElement"])),
        "group-bstr" => b.com("oaidl.h", "IErrorInfo", |i| i.s_ok(&["GetSource"])),
        "group-scalar" => b.com("objectarray.h", "IObjectArray", |i| {
            i.s_ok_owned(&["GetCount"])
        }),
        "group-duplicate" => b.com("objectarray.h", "IObjectArray", |i| {
            i.s_ok(&["GetCount"]).raw(&["GetCount"])
        }),
        "group-override" => b.com("objectarray.h", "IObjectArray", |i| {
            i.typed_output_override("GetCount", U32, "stale")
        }),
        "group-read" => b.com("oaidl.h", "IErrorInfo", |i| i.s_ok_owned(&["GetSource"])),
        _ => b
            .com("msctf.h", "ITfUIElementMgr", |i| {
                i.s_ok(&["BeginUIElement", "EndUIElement"])
                    .s_ok_owned(&["GetUIElement", "EnumUIElements"])
                    .implement()
            })
            .com("msctf.h", "ITfUIElement", |i| {
                i.s_ok_owned(&["GetDescription"])
                    .s_ok(&["Show", "IsShown"])
                    .implement()
            })
            .com("objectarray.h", "IObjectCollection", |i| {
                i.s_ok(&["GetCount", "AddFromArray"]).raw(&["GetAt"])
            })
            .com("objidl.h", "IStream", |i| i)
            .com("objidl.h", "IPersist", |i| i.implement())
            .com(
                "portabledevicetypes.h",
                "IPortableDeviceKeyCollection",
                |i| i.typed_output_override("GetCount", U32, "SDK returns the collection size"),
            ),
    };
    b
}

#[test]
fn typed_methods() {
    use winelib_bindgen::ComReturn::*;
    if let Ok(case) = env::var("COM_TYPED_CASE") {
        let mut b = builder();
        b.filter("CoCreateInstance")
            .com_interface(
                "unknwn.h",
                "IUnknown",
                &["QueryInterface", "AddRef", "Release"],
                false,
            )
            .com_interface(
                "msctf.h",
                "ITfUIElementMgr",
                &["BeginUIElement", "GetUIElement", "EndUIElement"],
                true,
            );
        if case != "no-element" {
            b.com_interface(
                "msctf.h",
                "ITfUIElement",
                &["GetDescription", "Show", "IsShown"],
                true,
            );
        }
        if case != "no-projection" {
            b.com_projection(&[]);
        }
        match case.as_str() {
            case if case.starts_with("group") => {
                b = grouped(case);
                &mut b
            }
            "setter" | "scalar-setter" => {
                b.com_interface(
                    "bdaiface.h",
                    "IBDA_DigitalDemodulator",
                    &["put_SymbolRate"],
                    false,
                );
                if case == "setter" {
                    b.com_typed("IBDA_DigitalDemodulator", &[("put_SymbolRate", U32)])
                } else {
                    b.com_projection(&[("IBDA_DigitalDemodulator", "put_SymbolRate")])
                }
            }
            "inout-as-output" => b
                .com_interface(
                    "bdaiface.h",
                    "IBDA_DigitalDemodulator",
                    &["get_SymbolRate"],
                    false,
                )
                .com_typed("IBDA_DigitalDemodulator", &[("get_SymbolRate", U32)]),
            "buffer" | "override-buffer" => {
                b.com_interface(
                    "bdaiface.h",
                    "IFrequencyMap",
                    &["put_FrequencyMapping"],
                    false,
                );
                if case == "buffer" {
                    b.com_typed("IFrequencyMap", &[("put_FrequencyMapping", U32)])
                } else {
                    b.com_typed_output_override(
                        "IFrequencyMap",
                        "put_FrequencyMapping",
                        U32,
                        "negative control",
                    )
                }
            }
            "redundant" => {
                b.com_typed_output_override("ITfUIElement", "IsShown", Bool, "negative control")
            }
            "no-reason" => b.com_typed_output_override("ITfUIElement", "IsShown", Bool, " "),
            "override-type" => b
                .com_interface(
                    "portabledevicetypes.h",
                    "IPortableDeviceKeyCollection",
                    &["GetCount"],
                    false,
                )
                .com_typed_output_override(
                    "IPortableDeviceKeyCollection",
                    "GetCount",
                    Bool,
                    "negative control",
                ),
            "unknown-slot" => b.com_typed("IUnknown", &[("QueryInterface", Interface)]),
            "bool-as-u32" => b.com_typed("ITfUIElement", &[("IsShown", U32)]),
            "input-as-output" => b.com_typed("ITfUIElement", &[("Show", Bool)]),
            "no-element" => b.com_typed("ITfUIElementMgr", &[("GetUIElement", Interface)]),
            "as-string" => b.com_typed("ITfUIElementMgr", &[("GetUIElement", Bstr)]),
            "as-interface" => b.com_typed("ITfUIElement", &[("GetDescription", Interface)]),
            "extra-pointer" => b.com_typed("ITfUIElementMgr", &[("BeginUIElement", U32)]),
            "no-output" => b.com_typed("ITfUIElementMgr", &[("EndUIElement", U32)]),
            "unselected" => b.com_typed("ITfUIElementMgr", &[("UpdateUIElement", Status)]),
            "missing" => b.com_typed("ITfUIElementMgr", &[("Missing", Status)]),
            "duplicate" => b.com_typed("ITfUIElementMgr", &[("EndUIElement", Status); 2]),
            "overlap" => b
                .com_projection(&[("ITfUIElementMgr", "EndUIElement")])
                .com_typed("ITfUIElementMgr", &[("EndUIElement", Status)]),
            _ => {
                if case != "no-len" {
                    b.filter("SysStringLen");
                }
                if case != "no-free" {
                    b.filter("SysFreeString");
                }
                if case != "read-only" {
                    b.filter("SysAllocStringLen");
                }
                b.com_interface(
                    "dbgeng.h",
                    "IDebugSystemObjects2",
                    &["GetNumberThreads"],
                    false,
                )
                .com_typed("IDebugSystemObjects2", &[("GetNumberThreads", U32)])
                .com_interface("d3d9.h", "IDirect3DDevice9", &["ValidateDevice"], false)
                .com_typed("IDirect3DDevice9", &[("ValidateDevice", U32)])
                .com_interface(
                    "portabledevicetypes.h",
                    "IPortableDeviceKeyCollection",
                    &["GetCount"],
                    false,
                )
                .com_typed_output_override(
                    "IPortableDeviceKeyCollection",
                    "GetCount",
                    U32,
                    "SDK GetCount returns the collection size in pcElems",
                )
                .com_interface("urlmon.h", "IUri", &["IsEqual"], false)
                .com_typed("IUri", &[("IsEqual", Bool)])
                .com_interface("msctf.h", "IEnumTfUIElements", &["Clone"], true)
                .com_implement(&["ITfUIElement", "ITfUIElementMgr", "IEnumTfUIElements"])
                .com_typed("IEnumTfUIElements", &[("Clone", Interface)])
                .com_typed(
                    "ITfUIElement",
                    &[
                        ("GetDescription", Bstr),
                        ("Show", Status),
                        ("IsShown", Bool),
                    ],
                )
                .com_interface(
                    "objectarray.h",
                    "IObjectCollection",
                    &["GetCount", "AddObject"],
                    false,
                )
                .com_typed(
                    "IObjectCollection",
                    &[("GetCount", U32), ("AddObject", Status)],
                )
                .com_typed(
                    "ITfUIElementMgr",
                    &[
                        ("BeginUIElement", InOutBoolU32),
                        ("GetUIElement", Interface),
                        ("EndUIElement", Status),
                    ],
                )
            }
        };
        if env::var("WINELIB_TARGET").unwrap() == "wow64" {
            wow64_app().bindings("w", &b).write();
        } else {
            b.write();
        }
        return;
    }
    let dir = env::temp_dir().join(format!("typed-com-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let generate = |target: &str, case: &str| {
        Command::new(env::current_exe().unwrap())
            .args(["--exact", "typed_methods", "--nocapture"])
            .env("COM_TYPED_CASE", case)
            .env(
                "TARGET",
                if target == "i386" {
                    "i686-unknown-linux-gnu"
                } else {
                    support::runtime_triple()
                },
            )
            .env("WINELIB_TARGET", target)
            .env_remove("WINELIB_MEMORY")
            .env("OUT_DIR", &dir)
            .output()
            .unwrap()
    };
    for target in ["i386", "wow64", "x86_64"] {
        let result = generate(
            target,
            if target == "i386" {
                "read-only"
            } else {
                "good"
            },
        );
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let code = fs::read_to_string(dir.join(if target == "wow64" {
            "winelib/slot0.rs"
        } else {
            "bindings.rs"
        }))
        .unwrap();
        assert!(
            code.contains("fn GetDescription(&self) -> Result<BSTR>")
                && code.contains("Option<&ITfUIElement>")
                && code.contains("inout: &mut i32")
        );
        assert_eq!(code.matches("fn GetCount(&self) -> Result<u32>").count(), 2);
        assert!(code.contains("fn GetNumberThreads(&self) -> Result<u32>"));
        assert!(code.contains("fn ValidateDevice(&self) -> Result<u32>"));
        assert!(code.contains("fn AddObject(&self, arg0: Option<&IUnknown>) -> Result<()>"));
        assert!(code.contains("fn Show(&self, arg0: bool) -> Result<()>"));
        assert!(code.contains("fn IsShown(&self) -> Result<i32>"));
        assert!(code.contains("fn Clone(&self) -> Result<IEnumTfUIElements>"));
        assert!(code.contains("fn IsEqual(&self, arg0: Option<&IUri>) -> Result<i32>"));
        assert_eq!(code.contains("fn from_wide("), target != "i386");
    }
    let path = dir.join("bindings.rs");
    let good = fs::read(&path).unwrap();
    for (case, reason) in [
        ("group-mixed-first", "mismatched typed signature"),
        ("group-mixed-last", "mismatched typed signature"),
        ("group-setter", "cannot infer"),
        ("group-buffer", "cannot infer"),
        ("group-owned", "cannot infer"),
        ("group-bstr", "cannot infer"),
        ("group-scalar", "cannot infer"),
        ("group-duplicate", "duplicate COM method"),
        ("group-override", "output direction mismatch"),
        ("no-projection", "require com_projection"),
        ("unknown-slot", "mismatched typed signature"),
        ("setter", "output direction mismatch"),
        ("scalar-setter", "output direction mismatch"),
        ("inout-as-output", "output direction mismatch"),
        ("buffer", "unsupported buffer"),
        ("override-buffer", "unsupported buffer"),
        ("redundant", "output direction mismatch"),
        ("no-reason", "requires an output and a reason"),
        ("override-type", "mismatched typed signature"),
        ("bool-as-u32", "mismatched typed signature"),
        ("input-as-output", "mismatched typed signature"),
        ("no-element", "mismatched typed signature"),
        ("as-string", "mismatched typed signature"),
        ("as-interface", "mismatched typed signature"),
        ("extra-pointer", "mismatched typed signature"),
        ("no-output", "mismatched typed signature"),
        ("unselected", "typed COM method not available"),
        ("missing", "unavailable typed COM method"),
        ("duplicate", "duplicate typed COM method"),
        ("overlap", "duplicate typed COM method"),
        ("no-len", "requires SysStringLen"),
        ("no-free", "requires SysFreeString"),
    ] {
        let bad = generate("x86_64", case);
        let diag = String::from_utf8_lossy(&bad.stderr);
        assert!(
            !bad.status.success() && diag.contains(reason),
            "{case}: {diag}"
        );
        assert_eq!(fs::read(&path).unwrap(), good);
    }
    if cfg!(not(target_os = "macos")) {
        runtime_fixture(&dir, include_str!("com/typed.rs"));
    }
    for target in ["i386", "wow64", "x86_64"] {
        let path = dir.join(if target == "wow64" {
            "winelib/slot0.rs"
        } else {
            "bindings.rs"
        });
        for case in ["group-first", "group-last"] {
            let result = generate(target, case);
            assert!(
                result.status.success(),
                "{case}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        for case in ["group-read", "group"] {
            let result = generate(target, case);
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let code = fs::read_to_string(&path).unwrap();
            assert!(!code.contains("CoCreateInstance"));
            assert!(code.contains("fn SysStringLen(") && code.contains("fn SysFreeString("));
            assert_eq!(code.contains("fn SysAllocStringLen("), case == "group");
            if case == "group" {
                for required in [
                    "interface!(IObjectArray,",
                    "interface!(IEnumTfUIElements,",
                    "interface!(IStream,",
                    "fn IObjectCollection_GetAt(",
                    "fn IObjectCollection_GetCount(",
                    "fn AddFromArray(&self, arg0: Option<&IObjectArray>)",
                    "fn __com_IPersist_GetClassID(",
                    "fn IsShown(&self) -> Result<i32>",
                ] {
                    assert!(code.contains(required), "missing {required}");
                }
                for absent in [
                    "fn IPersist_GetClassID(",
                    "fn IObjectArray_GetCount(",
                    "fn IStream_Read(",
                    "fn ITfUIElementMgr_UpdateUIElement(",
                    "fn IEnumTfUIElements_Clone(",
                ] {
                    assert!(!code.contains(absent), "unexpected {absent}");
                }
            }
        }
    }
    if cfg!(not(target_os = "macos")) {
        runtime_fixture(&dir, include_str!("com/typed.rs"));
    }
    fs::remove_dir_all(dir).unwrap();
}
