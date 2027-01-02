fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let mut b = winelib_bindgen::builder();
    b.filters([
        "GetCurrentThreadId",
        "CoInitializeEx",
        "CoUninitialize",
        "CreateStreamOnHGlobal",
        "SysStringByteLen",
    ])
    .com("objectarray.h", "IObjectArray", |i| {
        i.s_ok(&["GetCount"]).raw(&["GetAt"]).implement()
    })
    .com("objectarray.h", "IObjectCollection", |i| {
        i.s_ok(&["AddFromArray", "GetCount"]).implement()
    })
    .com("objidl.h", "IPersist", |i| {
        i.raw(&["GetClassID"]).implement()
    })
    .com("objidl.h", "ISequentialStream", |i| i.raw(&["Write"]))
    .com("objidl.h", "IStream", |i| i)
    .com("oaidl.h", "IErrorInfo", |i| {
        i.s_ok_owned(&["GetDescription", "GetSource", "GetHelpFile"])
            .implement()
    })
    .com("msctf.h", "ITfUIElement", |i| {
        i.s_ok(&["Show", "IsShown"])
            .s_ok_owned(&["GetDescription"])
            .implement()
    });

    if winelib_bindgen::configure().0 == "wow64" {
        winelib_bindgen::wow64_app().bindings("w", &b).write();
    } else {
        b.write();
    }
}
