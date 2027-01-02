Generate Windows bindings for Rust applications running under Wine on Linux
(x86-64, AArch64, i686) and macOS (x86-64).

Put `winelib-bindgen = "0.5.0"` under `[build-dependencies]` and
`winelib = "0.5.0"` under `[dependencies]`. The generator runs on the build
host; it chooses layouts for Cargo's **target**, not the host. See the
[application guide](https://docs.rs/winelib/0.5.0/winelib/) for entry points
and the final link step.

The generator and standalone layout helpers are MIT-licensed. Wine runtime
implementations such as loaders and PE32/PE64 dispatchers have a separate
[license and linking exception](https://github.com/xdqi/winelib-rs/blob/v0.5.0/LICENSE).
This does not change the license of your input declarations.

## Choose a generation mode

| Goal | Build script | Output |
| --- | --- | --- |
| Call a native Windows API | [`builder`] → [`filter`](Bindgen::filter) → [`write`](Bindgen::write) | Imports, records and `mem` |
| Load a DLL by path | [`abi`](Bindgen::abi) + [`dynamic_library_name`](Bindgen::dynamic_library_name) | An owning loader with typed methods |
| Call PE32 from a 64-bit host | [`wow64_app`] with one or more [bindings](Wow64App::bindings) | Rust modules and matching PE32 dispatchers |
| Single or `--abi dual` multi-ABI app | [`app`] with one or more [bindings](App::bindings) | Symmetric Win64/Win32 (and AArch64 on ARM64) module trees and dispatchers |
| Inspect Win32 data only | [`guest32`](Bindgen::guest32) | PE32 records without callable imports |
| Generate native bindings without the runtime | [`standalone`](Bindgen::standalone) | Raw imports or a self-contained loader |

## Native system APIs

In `build.rs`, request the exact Windows names, including `A` or `W` suffixes.
Signature dependencies are included automatically.

```no_run
println!("cargo::rerun-if-changed=build.rs");
winelib_bindgen::builder()
    .filters(["GetCurrentThreadId", "GetSystemTime"])
    .write();
```

In the application, use `include!(concat!(env!("OUT_DIR"), "/bindings.rs"))`
inside a module. The other files are diagnostics; do not link the list in
`bindings.imports.txt`. The generated functions are unsafe. A Windows result
is not a Rust success predicate. Raw calls leave buffer lengths, thread
affinity and callback lifetimes to the caller.

For reviewed synchronous calls, [`Bindgen::marshal`] adds a `params` module
alongside the raw imports. It uses WinMD count relationships for slices and
selects the application's storage backend for temporary arguments. The
adapters remain unsafe and return `winelib::Result` for preparation errors,
not for Windows failure results. Unreviewed calls need raw bindings.

```no_run
winelib_bindgen::builder()
    .marshal(&["GetModuleHandleW", "GetModuleFileNameW", "StrCmpW"])
    .write();
```

## Custom DLLs

Pass Rust declarations, not a compiled library or a header. A shared `no_std`
crate can compile the same declarations for the Windows implementation and
expose them to `build.rs` with `include_str!`.

```no_run
let declarations = r#"
    pub type Scale = unsafe extern "system" fn(u64, u32) -> i64;
    pub mod exports {
        pub use super::Scale as scale_v1;
        pub use super::Scale as scale_v2;
    }
"#;
winelib_bindgen::builder()
    .abi(declarations)
    .dynamic_library_name("Sample")
    .optional("scale_v2")
    .write();
```

`Sample` names a Rust type. On a live Wine thread, call its unsafe
`Sample::load(path)` with a trusted Windows path. Loading can execute DLL
initializers. Verify the ABI and dependency search path, not just the filename.
Missing `scale_v1` fails the load. `has_scale_v2()` reports availability;
`scale_v2` returns `None` only for an absent export, not a zero result.
Finish all uses and unregister callbacks before dropping the binding.
`load_resident` keeps the module loaded, not the Rust data passed to it.

## WoW64 applications

Set `abi = "wow64"` in `[package.metadata.winelib]`. Use
one registry for all application modules, including custom DLLs:

```no_run
use winelib_bindgen::{builder, wow64_app};
wow64_app()
    .bindings("windows", builder().filter("GetSystemTime"))
    .bindings("plugin", builder().abi(r#"
        pub type Run = unsafe extern "system" fn(u32) -> u32;
        pub mod exports { pub use super::Run as run; }
    "#).dynamic_library_name("Plugin"))
    .write();
```

`#[winelib::main]` includes the generated `windows` and `plugin` modules.
Do not include `bindings.rs` yourself or override individual outputs. Use
`windows::mem` for buffers PE32 borrows. Rebuild both halves together.

## Standalone layouts

To run the generator from a regular Rust binary instead of `build.rs`, put
`winelib-bindgen = "0.5.0"` in that binary's **`[dependencies]`**, not just
`[build-dependencies]`. No Wine runtime is needed. In the binary's `main`,
select a 64-bit consumer target explicitly and supply an output path:

```no_run
use winelib_bindgen::{builder, Target};
builder().target(Target::X86_64).guest32()
    .filter("SYSTEMTIME").output("layout.rs").write();
```

For an entire custom contract use `.abi(declarations).guest32()` without
filters, optional exports or a loader name. For callable **native** imports
without `winelib`, use `.standalone()` instead; the caller then has to ensure
Wine thread initialization. Independent files own distinct error types.

## COM (experimental)

Use [`Bindgen::com`] once per interface. The SDK header supplies C vtables
for paired builds. Select only the calls you need:

```no_run
winelib_bindgen::builder()
    .com("objectarray.h", "IObjectArray", |i| {
        i.raw(&["GetAt"]).s_ok(&["GetCount"]).implement()
    })
    .com("oaidl.h", "IErrorInfo", |i| i.s_ok_owned(&["GetDescription"]))
    .com("objidl.h", "IStream", |i| i)
    .write();
```

- `raw` keeps the SDK ABI. All typed calls also retain their raw functions.
- `s_ok` asserts that **only S_OK** means success. WinMD and the ABI must
  agree on status, UINT/DWORD, BOOL, or in/out BOOL followed by a DWORD output.
- `s_ok_owned` additionally asserts that S_OK transfers one interface reference
  or BSTR, with nothing to release on other results. The generator adds owner
  types for interface dependencies, not calls on them. It adds `SysStringLen`
  and `SysFreeString` for BSTRs and `SysAllocStringLen` for BSTR implementations.
- `implement` generates the complete callback trait and table. Unselected
  callbacks stay raw and do not add forward calls. `|i| i` requests just an owner.

Check the SDK contract before asserting success or ownership. If pointer
direction is unspecified, use [`ComInterface::typed`] with an explicit
[`ComReturn`]. A conflicting final direction needs a verified reason via
[`ComInterface::typed_output_override`]. Use raw calls for unsupported shapes
such as buffers, or when the success or ownership rules differ.

The lower-level [`Bindgen::com_interface`], [`Bindgen::com_projection`] and
[`Bindgen::com_typed`] remain available for manual selections, including
reverse-only typed slots. Neither API initializes COM or activates objects;
request those functions separately with [`Bindgen::filter`]. Keep the COM
apartment alive until every owner has been dropped.
