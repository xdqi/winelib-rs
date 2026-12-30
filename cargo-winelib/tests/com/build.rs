use winelib_bindgen::ComReturn::{Bstr, Status, U32};
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let mut b = winelib_bindgen::builder();
    b.filters([
        "CoInitializeEx",
        "CoUninitialize",
        "CoCreateInstance",
        "GetCurrentThreadId",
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
    if std::env::var("WINELIB_TARGET").as_deref() == Ok("wow64") {
        winelib_bindgen::wow64_app().bindings("w", &b).write();
    } else {
        b.write();
    }
}
