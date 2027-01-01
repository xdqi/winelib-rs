use winelib_bindgen::ComReturn::{Bstr, Status, U32};

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let mut sys = winelib_bindgen::builder();
    sys.filters([
        "GetCurrentProcessId",
        "GetCurrentThreadId",
        "GetModuleFileNameW",
        "GetLastError",
        "SetLastError",
        "MulDiv",
        "CoInitializeEx",
        "CoUninitialize",
        "CoCreateInstance",
        "CreateStreamOnHGlobal",
        "SysAllocStringLen",
        "SysStringLen",
        "SysStringByteLen",
        "SysFreeString",
    ])
    .com_interface(
        "unknwn.h",
        "IUnknown",
        &["QueryInterface", "AddRef", "Release"],
        false,
    )
    .com_interface(
        "objectarray.h",
        "IObjectArray",
        &["GetCount", "GetAt"],
        true,
    )
    .com_interface(
        "objectarray.h",
        "IObjectCollection",
        &["AddFromArray", "GetCount"],
        true,
    )
    .com_interface("objidl.h", "IPersist", &["GetClassID"], true)
    .com_interface("objidl.h", "ISequentialStream", &["Write"], false)
    .com_interface("objidl.h", "IStream", &[], false)
    .com_interface(
        "oaidl.h",
        "IErrorInfo",
        &["GetDescription", "GetSource", "GetHelpFile"],
        true,
    )
    .com_projection(&[])
    .com_implement(&[
        "IObjectCollection",
        "IPersist",
        "IObjectArray",
        "IErrorInfo",
    ])
    .com_typed(
        "IErrorInfo",
        &[
            ("GetDescription", Bstr),
            ("GetSource", Bstr),
            ("GetHelpFile", Bstr),
        ],
    )
    .com_typed("IObjectArray", &[("GetCount", U32)])
    .com_typed(
        "IObjectCollection",
        &[("GetCount", U32), ("AddFromArray", Status)],
    );

    let mut sample = winelib_bindgen::builder();
    sample
        .abi(sample_abi::ABI)
        .dynamic_library_name("Sample")
        .optional("scale_v1")
        .optional("scale_v2");

    winelib_bindgen::app()
        .bindings("sys", &sys)
        .bindings("sample", &sample)
        .win64_bindings(
            "side",
            winelib_bindgen::builder().filter("GetCurrentProcessId"),
        )
        .win32_bindings("side", winelib_bindgen::builder().filter("GetTickCount"))
        .aarch64_bindings(
            "side",
            winelib_bindgen::builder().filter("GetCurrentThreadId"),
        )
        .write();
}
