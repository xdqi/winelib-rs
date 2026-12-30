# winelib-rs

Call Windows APIs and DLLs from Rust on Linux. Use native x86-64 or i386 Winelib for same-bitness calls, or the [WoW64 runtime](#wow64-runtime) to call PE32 DLLs from an ELF64 Rust application without a 32-bit Linux userspace. **Experimental**, not a general Windows compatibility layer or a safe wrapper for arbitrary DLLs.

## Quick start

On a Linux x86-64 GNU host with Rust 1.93 or later, Cargo and a C linker, you can check the example and build its Linux static library **without Wine**:

```sh
cargo check --locked --manifest-path hello-wine/Cargo.toml
cargo build --locked --manifest-path hello-wine/Cargo.toml
```

To link a runnable application, install GNU binutils and Wine with its development tools and Unix import libraries. The optional `run` command also expects a merged-/usr layout, Bash, coreutils, iproute2, bubblewrap, an available UTF-8 locale and permission to create unprivileged namespaces. From a trusted checkout:

```sh
cargo build --locked --workspace
export PATH="$PWD/target/debug:$PATH"
cargo winelib build --manifest-path hello-wine/Cargo.toml --release --frozen
cargo winelib run --manifest-path hello-wine/Cargo.toml --release --frozen
```

The example prints a Linux process ID, a Windows thread ID and the year returned by `GetSystemTime`. The `run` command starts a disposable Wine prefix with no external network or desktop access. It never falls back to your usual prefix. The runner has a short timeout and is intended for headless smoke tests only. The **build** runs outside that sandbox. Do not build untrusted code.

### Selecting an installed Wine

For native targets, `cargo winelib` follows the first executable `winegcc` on `PATH`, including links to another installation's `bin/winegcc`. To choose a different installation, set its **installation prefix**, not its `bin` directory or a `WINEPREFIX`:

```sh
WINELIB_WINE_ROOT=/opt/wine-staging cargo winelib run --manifest-path hello-wine/Cargo.toml --frozen
```

The command prints the selected prefix. It uses `bin/winegcc` and `bin/winebuild` there. `WINEBUILD` can override the latter with an absolute path inside the same installation or a name relative to its `bin` directory. `winegcc` chooses the target's Unix archives; a `libwinecrt0.a` outside the installation's `lib`, `lib32` or `lib64` tree is rejected rather than mixing installations.

`run` also requires `wine`, `wineboot` and `wineserver` in that `bin` directory. The sandbox uses the selected runtime, not the host's usual Wine prefix. For installations outside `/usr`, it mounts the Wine executables, Wine library directories and `share/wine` read-only, not the whole prefix. Uninstalled Wine build trees are not supported.

### Target selection

The default application target remains `x86_64-unknown-linux-gnu` (`--target x86_64`). For 32-bit x86, use `--target i386` or `--target i686-unknown-linux-gnu`. Here `i386` is Wine's architecture name, not a promise of compatibility with an 80386 CPU. The tools themselves still run on the host.

```sh
rustup target add i686-unknown-linux-gnu
cargo winelib run --target i386 --manifest-path hello-wine/Cargo.toml --release --frozen
```

In addition to the Rust target, install a multilib C toolchain and the matching **32-bit Unix** Wine runtime and development archives (`i386-unix`). A 64-bit-only Wine installation that can run 32-bit PE files through WoW64 is not sufficient for an ELF32 Winelib application. The runner creates a fresh `win32` or `win64` prefix to match the application.

## WoW64 runtime

`--target wow64` selects a **bundle**, not a Rust target. The application stays on `x86_64-unknown-linux-gnu`. A PE32 launcher enters Rust once on the Wine thread. Rust drives the loop and can call PE32 again, including from inside a synchronous DLL callback. No application C source, 32-bit Unix Wine libraries, `winegcc` or Windows Rust target is needed for the caller.

Start with [hello-wow64](hello-wow64/). `cargo check` requires neither Wine nor MinGW. For packaging, install GNU `nm`, `i686-w64-mingw32-gcc`, `winebuild` and a matching new WoW64 installation. Set `WINELIB_WINE_ROOT` or put that installation's `winebuild` on `PATH`. `WINE_LIBDIR` defaults to `<prefix>/lib/wine` and must provide `i386-windows/libwinecrt0.a` and `x86_64-unix/ntdll.so` from that installation. `run` also needs the [isolated runner prerequisites](#quick-start).

```sh
cargo check --locked --manifest-path hello-wow64/Cargo.toml
cargo build --locked -p cargo-winelib
export PATH="$PWD/target/debug:$PATH"
cargo winelib build --target wow64 --manifest-path hello-wow64/Cargo.toml --release --frozen
cargo winelib run --target wow64 --manifest-path hello-wow64/Cargo.toml --release --frozen
```

This runs the system calls alone. To also exercise the optional DLL, build the [test provider](cargo-winelib/tests/dll/provider/) with the `i686-pc-windows-gnu` Rust target, then pass the DLL explicitly:

```sh
cargo build --locked --release --manifest-path cargo-winelib/tests/dll/Cargo.toml \
    -p sample-provider --target i686-pc-windows-gnu --target-dir target/provider
cargo winelib run --target wow64 --manifest-path hello-wow64/Cargo.toml --release --frozen \
    --large-address-aware --dll target/provider/i686-pc-windows-gnu/release/sample_provider.dll
```

`--large-address-aware` opts into guest addresses with bit 31 set. Repeat `--dll PATH` to stage trusted PE32 DLLs by their ASCII basenames. The option copies files; it does not discover dependencies, generate bindings or select which library the application loads. Each invocation repackages the requested files, removing previously staged DLLs that were omitted. Do not add files manually or build the same output concurrently.

Cargo builds a `cdylib` with `panic=abort`. Keep the entire `target/winelib/wow64/<profile>/<crate>/app/` directory together:

```text
i386-windows/<crate>.exe
i386-windows/winelib_bridge.dll
i386-windows/<optional DLLs>
x86_64-unix/winelib_bridge.so
```

`run` mounts this directory read-only at `/app`, sets `WINEARCH=wow64` and `WINEDLLPATH=/app`, and launches the EXE in a disposable prefix. The bridge checks the protocol version, dispatcher count and binding fingerprint before calling the application. This guards against accidental mixups, not untrusted code. The runtime uses private Wine interfaces; only Wine Staging 12.0-rc3 has been tested end to end.

### Writing a WoW64 application

Create a library package. Add `winelib` with its `wow64` feature to dependencies and `winelib-bindgen` to build dependencies. Use their normal crate names. The [example manifest](hello-wow64/Cargo.toml) also includes the optional shared DLL ABI. For system calls alone:

```rust
// build.rs
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    winelib_bindgen::wow64_app()
        .bindings("windows", winelib_bindgen::builder().filter("MulDiv"))
        .write();
}
```

```rust
// src/lib.rs
#[winelib::main(wow64)]
fn main(wine: &winelib::Wow64) -> winelib::Result<()> {
    let windows = windows::bind(wine);
    let answer = unsafe { windows.MulDiv(14, 9, 3)? };
    assert_eq!(answer.value, 42);
    Ok(())
}
```

Register each binding once in [build.rs](hello-wow64/build.rs), using distinct Rust module and dynamic API names. The entry macro includes those modules and exports the Unix call table. Return `()`, an `i32` exit code, or a `Result` with a debug-printable error. An error is printed and exits with status 1. The context is neither `Send` nor `Sync` and cannot outlive `main`.

For a [shared DLL ABI](#binding-a-custom-dll-from-a-rust-abi), pass `builder().abi(sample_abi::ABI).dynamic_library_name("Sample").optional("scale_v2")` to `.bindings("sample", ...)`. Load the DLL directly from the runtime. Only system modules use `bind(wine)`:

```rust
struct Host<'a> {
    windows: windows::Binding<'a>,
    dll: sample::Sample<'a>,
}

fn load_sample(wine: &winelib::Wow64) -> winelib::Result<Host<'_>> {
    // SAFETY: the bundle contains the trusted, matching provider.
    let dll = unsafe { sample::Sample::load(wine, r"Z:\app\i386-windows\sample_provider.dll") }?;
    Ok(Host { windows: windows::bind(wine), dll })
}
```

Both fields borrow the runtime, not a local binding or the DLL path. They stay on the Wine thread. When migrating from `Sample<'a, F>`, remove the transport parameter and the dynamic module's `bind` step. For a custom transport, use [standalone generation](#dynamic-pe32-dlls-from-elf64) instead.

### Guest allocations

The [example application](hello-wow64/src/lib.rs) gives the generated text record its own conversion. The library does not guess whether a DLL counts bytes, code units or a terminator.

```rust
use winelib::Ptr32;

impl From<(Ptr32<u8>, u32)> for sample::Text {
    fn from((data, len): (Ptr32<u8>, u32)) -> Self {
        Self { data, len }
    }
}

// With a loaded sample DLL on the Wine thread:
wine.with_arena(65536, |arena| {
    let text = arena.str("abc")?;
    let row = arena.alloc(sample::Row { tag: 9, score: 1.5, name: text.view() })?;
    // SAFETY: the provider only reads the live records during this call.
    unsafe { dll.visit_v1(row.as_ptr32(), None, Ptr32::null()) }?;
    Ok(())
})?;
```

`alloc(value)` returns a `WowBox`. The other helpers return `WowSlice<'_, T>` owners that dereference to `[T]`:

- `slice_copy(&items)` copies `Copy` elements. `alloc_slice::<T>(len)` initializes each element with `T::default()`. Neither converts layouts or follows pointers. Zero-sized elements are invalid.
- `str` and `wstr` preserve embedded NULs in UTF-8 and UTF-16 respectively. `cstr` and `wstr_z` reject embedded NULs with `Error::InteriorNul` and append one zero unit **outside** the visible slice. `len()` and `view()` exclude that unit. Empty sequences still have a non-null address; use `Ptr32::null()` for an absent value.
- `WowSlice::view()` converts the address and `u32` element count using `From`, as above.

For both `WowBox` and `WowSlice`, use `as_ptr32()` for input and `as_mut_ptr32()` for writable storage. All application modules share the same non-owning `winelib::Ptr32<T>` type. The address itself does not enforce read-only access. Foreign writes must preserve valid values and cannot overlap Rust borrows.

**Keep each owner alive**, not just its view: dropping an owner allows immediate reuse of its range, even before the arena releases the mapping. Callbacks must finish on the same thread before the DLL call returns.

Use `with_arena` for closures returning `winelib::Result<T>`. If the closure also needs to return an application error, implement `From<winelib::Error>` for that type and use `try_with_arena`. For example, with the sample provider and no observer:

```rust
wine.try_with_arena(65536, |arena| -> Result<(), AppError> {
    let text = arena.str("abc")?;
    let row = arena.alloc(sample::Row { tag: 9, score: 1.5, name: text.view() })?;
    // SAFETY: the provider borrows both owners only for this call.
    let result = unsafe { dll.visit_v1(row.as_ptr32(), None, Ptr32::null()) }?;
    if result.value != 17 {
        return Err(AppError::UnexpectedVisit(result.value));
    }
    Ok(())
})?;
```

Both methods attempt release on success or error. A closure error takes precedence over a release error, but a release error replaces a successful value.

For calls with side effects, use `with_arena_outcome` to keep both results. The outer `Err` means the closure never ran. After the closure returns, `ArenaOutcome<T, E>` holds its exact `result: Result<T, E>` and a separate `cleanup: winelib::Result<()>`. `E` does not need to implement `From<winelib::Error>`.

```rust
let outcome = wine.with_arena_outcome(65536, |arena| -> winelib::Result<i32> {
    let text = arena.str("abc")?;
    let row = arena.alloc(sample::Row { tag: 9, score: 1.5, name: text.view() })?;
    // SAFETY: the provider only reads these live owners during the call.
    Ok(unsafe { dll.visit_v1(row.as_ptr32(), None, Ptr32::null()) }?.value)
})?;
if let Err(error) = outcome.cleanup {
    eprintln!("Guest memory cleanup failed: {error}");
}
let value = outcome.result?; // Still available even if release failed.
```

`Error::InvalidMappingAndRelease(status)` means the runtime rejected the mapping before entering the closure and the release attempt also failed. No cleanup error implies rollback, permits a retry, or extends the lifetime of arena data.

### Reading guest pointers

Use `Ptr32::try_with_ref` and `try_with_slice` to read a DLL result or synchronous callback argument. The closure may return a copy, not the borrowed reference. For example, given a `view: Ptr32<sample::Row>` from the matching provider:

```rust
// SAFETY: the provider keeps the record and its bytes live, initialized and
// immutable for this callback. Finish the copy before calling the DLL again.
let (data, len) = unsafe { view.try_with_ref(|row| (row.name.data, row.name.len)) }?;
let bytes = unsafe { data.try_with_slice(len, |s| s.to_vec()) }?;
```

`len` counts elements. Zero length supplies `&[]` without examining the address, even for null. Test `is_null()` first if the ABI distinguishes absence from an empty value. Nonempty reads reject zero-sized elements and impossible array layouts (`InvalidLayout`), null, misalignment and ranges crossing 4 GiB (`InvalidPointer`). The checks do **not** establish mapping, provenance, initialization, layout compatibility or ownership. The caller must guarantee a single readable allocation and no conflicting access for the whole borrow, including during re-entry. Nested pointers require their own checks. These helpers also appear in standalone `.guest32()` and `.wow64()` output.

### Errors and execution state

Use `winelib::Result<T>` and `?` across `wow64_app()` modules, native dynamic
loaders and guest memory operations. `winelib::Error` implements `Display` and
`std::error::Error`. `NtStatus(i32)` and `Win32Error(u32)` retain the original
codes. A successful bridge reply is **not** a decision about the DLL's own
return value. In particular, `last_error` can be nonzero even on success.

For a failed WoW64 call, inspect `error.execution()` **before** considering a
fallback. The library never retries a call:

- `Execution::NotExecuted`: `Rejected` or `WrongThread` arrived in a matching
  reply. The dispatcher did not enter the target.
- `Execution::Returned`: `CallbackFailed { status, value, last_error }` means
  the DLL returned after a callback transport failure. `value` is the raw
  64-bit return slot. An ordinary negative callback result is not this error.
- `Execution::Unknown`: the transport failed or the reply could not be trusted.
  The target may already have run. Other errors unrelated to dispatch also
  report `Unknown`; this is not a transaction over multiple calls.

**Migration from v1:** replace per-binding `LoadError` and call-site `i32`
errors with `winelib::Error`. Remove `.ok_or(...)` from `WowBox::new_in`,
`Arena::alloc_zeroed` and checked `Ptr32` conversions: these now return
`Result`. Empty layouts, exhausted arenas and out-of-range pointers are
separate errors. Mapping and release failures retain the NTSTATUS; a cleanup
failure does not replace the closure's primary error. Rebuild the generated
Rust **and** PE32 sides together. Startup and call keys are versioned; a v1
reply is not a v2 reply. A startup mismatch fails before Rust main runs.

## Using native Winelib from another package

Start with [hello-wine](hello-wine/). Use a `staticlib` target and add the generator as a build dependency:

```toml
[lib]
crate-type = ["staticlib"]

[build-dependencies]
winelib-bindgen = { path = "../winelib-rs/winelib-bindgen" }
```

Adjust the checkout path and add [build.rs](hello-wine/build.rs) beside your package manifest:

```rust
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    winelib_bindgen::builder()
        .filters(["GetCurrentThreadId", "GetSystemTime"])
        .write();
}
```

Use `.filter("GetSystemTime")` for one function or `.filters([...])` for several. Calls accumulate. Select native Win32 function names, including `A`/`W` suffixes, optionally qualified with `Windows.Win32.`. Signature dependencies such as `SYSTEMTIME` are included automatically. This is a subset of the `windows-bindgen` builder: raw bindings are implicit, and namespace and interface projections are not supported.

Include the generated bindings in your application:

```rust
#[allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]
mod windows {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}
```

The builder selects Cargo's `TARGET` (not the build host). Standard Cargo commands take full target triples, e.g. `cargo check --target i686-unknown-linux-gnu`. Export a SysV `main` for the Wine CRT, as in the [example source](hello-wine/src/lib.rs). Run `cargo check` to update the application's lockfile and fetch dependencies before using `cargo winelib`, which resolves dependencies offline by default. `--frozen` requires an up-to-date lockfile. Specify the package manifest, not a virtual workspace manifest.

The build script runs **before** the static library exists. Once Cargo produces the archive, `cargo winelib` extracts `main` and its dependencies into a relocatable object with `ld -r` and invokes `winegcc`. The resulting launcher and `.exe.so` live together under the target directory in `winelib/<profile>/<crate>/app/` (x86-64) or `winelib/i386/<profile>/<crate>/app/` (32-bit).

For standalone generation:

```sh
cargo run --locked -p winelib-bindgen -- --out target/example.rs GetCurrentThreadId GetSystemTime
cargo run --locked -p winelib-bindgen -- --target i386 --out target/example-i386.rs GetCurrentThreadId GetSystemTime
```

The generator uses Microsoft's `windows-bindgen` and its bundled metadata. Alongside `bindings.rs` it writes the original `bindings.raw.rs` and a diagnostic list of libraries in `bindings.imports.txt` (using the selected output stem). **Do not pass that list to the final linker.** The adapter filters declarations by the application architecture and pointer width before validating imports. It rewrites Windows `extern "system"` imports and function pointer types, including callbacks, to `extern "win64"` on x86-64 or `extern "stdcall"` on i386. The DLL names come from the metadata. On i386 the `Get`/`Set` variants of `WindowLongPtr` and `ClassLongPtr` (A/W) use their WinMD aliases, e.g. `GetWindowLongPtrW` links to `GetWindowLongW`. Other renamed imports, ordinals, variadic functions and unfamiliar import forms are rejected rather than guessed.

### Binding a custom DLL from a Rust ABI

For a native dynamic loader, add `winelib` as an application dependency
(no `wow64` feature required). If the loader must compile without `winelib`,
use `builder().standalone()` to embed the same error definitions. Standalone
`.guest32()` and `.wow64()` already embed them. In standalone output, refer to
`<module>::winelib_error::Error` and `Result`; each file owns its types.

For a **same-bitness** DLL, share a small `no_std` crate between the Windows implementation and the Winelib application's **build dependencies**. For a third-party DLL you can instead supply the declarations yourself. No C header, import library for the custom DLL, or source tree discovery is needed. See the [complete example](cargo-winelib/tests/dll/).

```rust
// sample-abi/src/lib.rs
#![no_std]
include!("contract.rs");
pub const ABI: &str = include_str!("contract.rs");
```

```rust
// sample-abi/src/contract.rs
pub type Scale = unsafe extern "system" fn(u64, u32) -> i64;

pub mod exports {
    pub use super::Scale as scale_v1;
    pub use super::Scale as scale_v2;
}
```

The DLL can type-check an implementation with `const _: sample_abi::exports::scale_v1 = scale_v1;`. This checks the Rust signature, **not** the PE export table. The build script sees the same declarations as source, not the build host's evaluated pointer widths or calling conventions.

`winelib-bindgen` encodes the entire contract as Win32 metadata, then projects it with `windows-bindgen` before applying Winelib's target-specific rules. Both native and guest layouts use the same WinMD. The generated `bindings.winmd` is a build diagnostic, not a runtime dependency. It uses a logical DLL name, `winelib_dynamic.dll`, a Rust alias attribute and reserved `__WinelibNullable_` typedefs to distinguish nullable and required callbacks. Do not link against the logical name or treat this internal encoding as a third-party metadata format. `bindings.raw.rs` shows the intermediate projection; `bindings.loader.raw.rs` contains the native loader's system imports. Include only `bindings.rs`.

```rust
// application build.rs
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    winelib_bindgen::builder()
        .abi(sample_abi::ABI)
        .dynamic_library_name("Sample")
        .optional("scale_v2")
        .write();
}
```

```rust
mod dll {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

// On the Wine thread, with a trusted DLL matching the declared ABI:
let api = unsafe { dll::Sample::load(r"Z:\app\sample_provider.dll")? };
let value: i64 = unsafe { api.scale_v1(20, 3) };
let newer: Option<i64> = unsafe { api.scale_v2(20, 3) };
```

`dynamic_library_name` names the Rust type. All exports are selected unless `.filter()` / `.filters()` selects a subset. `load` uses `LoadLibraryW` and resolves symbols immediately. A missing required symbol fails the load. An optional symbol missing with `ERROR_PROC_NOT_FOUND` yields `None`; `has_scale_v2()` tests availability without calling it. Other loader errors are not treated as absent exports. The object is thread-bound and calls `FreeLibrary` on drop. Use trusted absolute Windows paths and a trusted dependency search path. Ensure that the DLL can be unloaded, including after partial initialization, and never outlive it with outstanding calls, callbacks, or borrowed data.

This experimental input accepts public named `#[repr(C)]` structs with at least one field, public type aliases, and an inline `exports` module containing individual `pub use super::Type as symbol;` declarations. Use fixed-width scalars, `usize`/`isize`, raw pointers, `core::ffi::c_void`, literal-length arrays in records, and `unsafe extern "system" fn` aliases. Pass records by pointer. `Option<CallbackAlias>` describes a nullable callback argument, not an optional export. Use `#[winelib::callback]` on native callback implementations. Keep helpers, conditional compilation, and macros outside the declaration file. The generator does not expand arbitrary Rust or resolve external types.

Use a separate builder and output path for system imports. `.abi(sample_abi::ABI).guest32()` emits all PE32 data layouts for an ELF64 consumer, with no callable imports. For cross-bitness calls use the paired mode below.

### Resident DLLs

Choose `load_resident` instead of `load` when the module may start work during initialization that makes `FreeLibrary` unsafe. It accepts the same arguments as `load` on each backend:

```rust
// Native Winelib:
let api = unsafe { dll::Sample::load_resident(path) }?;
// WoW64 application, or pass the custom binding in standalone mode:
let api = unsafe { sample::Sample::load_resident(wine, path) }?;
```

Each successful `LoadLibraryW` retains a reference until process exit, **even if a required export is missing**. Repeated load attempts may accumulate references. Dropping the binding (or calling `close()` on WoW64) retires it without unloading the resident DLL. Do not use `ManuallyDrop`: the PE32 dispatch table and instance ID still need cleanup. Ordinary `load` continues to release its reference on failure or drop.

Residency protects module code, not guest storage, callbacks or the Wine runtime. Synchronous callbacks still must not escape their call. Rebuild both sides of a WoW64 binding together to use the resident open operation.

### Dynamic PE32 DLLs from ELF64

For a hand-written bridge, add `.wow64()` to the dynamic builder. The [WoW64 runtime](#wow64-runtime) handles the following wiring automatically. This uses the same WinMD as the native DLL bindings and produces a Rust file, a PE32 header and a PE32 link list. The custom DLL is **not** a link dependency. This is a binding generator for the experimental [paired bridge](cargo-winelib/tests/wow64/), not a standalone Wine runtime.

```rust
// build.rs, targeting x86_64-unknown-linux-gnu
winelib_bindgen::builder()
    .abi(sample_abi::ABI)
    .dynamic_library_name("Sample")
    .wow64()
    .optional("scale_v2")
    .write();
```

```rust
// On the Wine thread, using the generated Wow64 transport for this binding:
let dll = unsafe { Sample::load(&wine, r"Z:\app\i386-windows\sample_provider.dll")? };
let value = unsafe { dll.scale_v1(20, 3)? }.value;
if dll.has_scale_v2() {
    let newer = unsafe { dll.scale_v2(20, 3)? };
    // newer is Some(Wow64Result<i64>).
}
dll.close()?;
```

Include the header after `windows.h`. Pass the PE32 address of `winelib_Sample_dispatch` and the Wine thread ID to the generated `Wow64::new`, with the same synchronous transport used for Win32 calls below. Keep each binding in its own Rust module. The PE32 side resolves names with `GetProcAddress` once and holds the function table. Only a thread-bound instance ID and availability bits return to Rust. Selection and optionality participate in the dispatch tags; use matching generated halves. The tags detect accidental mixups, not hostile input.

`load`, calls and `close()` use the [shared errors](#errors-and-execution-state). Calls return `Result<Wow64Result<T>>` or `Result<Option<Wow64Result<T>>>` for optional symbols (up to 32 per binding). `Ok(None)` means unavailable and skips dispatch. `close()` reports transport or unload errors; dropping the object attempts release once.

For a callback parameter the generator emits a real PE32 trampoline. Pass a borrowed `&dyn Fn(...) -> T` or `Option<&dyn Fn(...) -> T>` in Rust. For each callback-enabled binding, route `static LONG winelib_Sample_callback(void *packet)` through the Unix call table to `dispatch_callback(packet)` on the resumed application stack. This hook is shared by all the binding's callbacks. See [PE32 wiring](cargo-winelib/tests/wow64/bridge.c) and [Rust re-entry and calls](cargo-winelib/tests/wow64/dll.rs). The DLL must invoke callbacks only synchronously on this thread, never retain them, and never unwind across the boundary. Nested calls restore the suspended closure. Callback transport errors are reported after the DLL returns, not as a rollback of its effects.

Supported call slots are integers up to 64 bits, guest pointers, direct callback parameters and void results. Pointees must have the guest layout and remain accessible; use `Ptr32`, not a truncated host address. The path is copied as UTF-16. There is no automatic copying of arbitrary objects, by-value aggregate or floating-point calling ABI, persistent callback registration, or arbitrary host-thread attachment.

### Win32 guest data layouts on Linux x86-64

Use `.guest32()` to select PE32 **types**, not callable imports. The Rust target stays `x86_64-unknown-linux-gnu`; `--target i386` still means an ELF32 application. Select Win32 types by name or use function names to pull in their signature dependencies:

```rust
// build.rs
winelib_bindgen::builder()
    .guest32()
    .filters(["BLOB", "FileTimeToSystemTime", "WSADATA"])
    .write();
```

```sh
cargo run --locked -p winelib-bindgen -- --guest32 --out target/guest.rs BLOB FileTimeToSystemTime WSADATA
```

Include the file in its own module as above. It provides `Ptr32<T>` and selects WinMD declarations and fields for x86 before compiling the result on x86-64. Both `*const T` and `*mut T` become non-owning `Ptr32<T>` addresses. Pointer-sized integers become `i32` or `u32`; callback slots are opaque `u32` values, **not** host function pointers. The original access and lifetime rules still apply. This mode preserves record packing and does not emit DLL imports, constants or API wrappers. Its diagnostic import list is empty. It targets raw sys records, not arbitrary generic types or architecture-dependent array expressions.

### Synchronous WoW64 calls from Linux x86-64

For standalone generation without `wow64_app()`, use `.wow64()` **instead of** `.guest32()` to generate both sides of a call. This experimental mode requires the [WoW64 bridge](#experimental-wow64-round-trip), not a native Winelib import. It does not install a Wine runtime or turn a Linux thread into a Windows thread.

```rust
// build.rs
winelib_bindgen::builder()
    .wow64()
    .filters(["MulDiv", "FileTimeToSystemTime"])
    .write();
```

```sh
cargo run --locked -p winelib-bindgen -- --wow64 --out target/api.rs MulDiv FileTimeToSystemTime
```

Use the outputs from the **same generation**:

- Include `api.rs` in the ELF64 Rust library. It contains guest layouts, `Ptr32` and typed `unsafe` methods on `Wow64`. No Win32 DLL imports are linked into ELF64.
- Include `api.pe32.h` after the relevant MinGW SDK headers in the [PE32 bridge](cargo-winelib/tests/wow64/bridge.c). Link the PE32 DLL with the flags in `api.pe32.libs` plus the bridge's own dependencies. Pass the address of `winelib_wow64_dispatch` and the Windows thread ID to Rust at startup.
- Construct `Wow64::new(callback, windows_tid, invoke)` with a synchronous transport. The [runtime transport](winelib/src/wow64/transport.rs) switches to the Wine stack, passes the supplied word slice to `KeUserModeCallback` as bytes and immediately copies a `Wow64Reply` out of the guest stack. The raw transport still returns `Result<Wow64Reply, i32>`. The 24-byte v2 reply carries the return bits, last-error, tag, outcome and status. Return a complete matching reply unchanged, including rejections and callback failures. Only transport loss uses raw `Err(status)`.

```rust
// `api` is the initialized client; both owners live in the low-memory arena.
let scaled = unsafe { api.MulDiv(-21, 4, 2)? }.value;
let result = unsafe {
    api.FileTimeToSystemTime(file.as_ptr32(), time.as_mut_ptr32())?
};
if result.value == 0 {
    eprintln!("FileTimeToSystemTime failed: {}", result.last_error);
}
```

`Err` reports a [library failure](#errors-and-execution-state). `Ok` preserves the API's raw return value and the immediately sampled `GetLastError()`; interpret both according to that API's contract. The generator marshals integers up to 64 bits, guest addresses and handles, and supports void returns. It does **not** copy arbitrary host objects, infer buffer lengths or extend lifetimes. Supply guest-layout pointees in PE32-accessible memory, pass explicit lengths and keep the storage alive for as long as Windows uses it. By-value aggregates, floating-point arguments or results, variadics and callback parameters are not supported. The dispatcher checks the thread, call tag, request size and pointer width, not the validity of pointed-to memory.

### Windows callbacks

Use `#[winelib::callback]` on functions that Windows calls back into, including callbacks passed to a third-party PE DLL. Add the [winelib](winelib/) crate to the **application** (adjust the checkout path and update the application's lockfile before building with `--frozen`):

```toml
[dependencies]
winelib = { path = "../winelib-rs/winelib" }
```

For example, with `.filter("EnumSystemLocalesW")` in `build.rs`:

```rust
#[winelib::callback]
unsafe fn locale(_name: *mut u16) -> i32 {
    1 // Continue enumeration.
}

// On the Wine entry thread:
let ok = unsafe { windows::EnumSystemLocalesW(Some(locale), 1) };
```

Replace any explicit `extern "stdcall"` / `extern "win64"` on the implementation with the attribute. Keep `unsafe` if the function has caller obligations. The macro emits `win64` directly on x86-64. On i386 a Windows caller may only provide four-byte stack alignment. The `stdcall` entry copies the argument slots to a 16-byte-aligned stack before calling the Rust body, then restores the original stack and pops the caller's arguments. It does not copy data behind pointers. **The generated callback type alone does not realign a hand-written `extern "stdcall"` function.**

Use non-generic functions with fixed arguments. On i386 the macro accepts integer types up to 64 bits, `bool`, `f32`, `f64`, raw pointers to sized types and aliases of these types. It also accepts `()` as a return type. Pass records by pointer, not by value. As with any FFI callback, match the caller's signature, respect borrowed lifetimes and do not let panics escape.

### i386 data layout

Linux i686 gives `i64`, `u64` and `f64` four-byte alignment, while Win32 normally requires eight. For i386 only, the generator adds hidden, zero-length array fields to align these values in structures and unions. This also covers aliases and fixed arrays. Rust supplies the padding and applies the enclosing record's packing limit. The original fields keep their names and types; pointers to these values are still ordinary 32-bit pointers.

For affected structures, prefer `Default::default()` followed by field assignments, or `..Default::default()` in a struct literal. Exhaustive literals must also initialize the generated marker fields with `[]`.

### Keeping Unix and Windows symbols separate

For example, `windows::socket` has the ELF link name `__winelib_ws2_32$socket`, while Rust's Unix sockets still reference `socket`. The `__winelib_` prefix is reserved. The [link adapter](cargo-winelib/src/link.rs) uses `winegcc --winebuild` to scan only the qualified references in the Rust object and Wine's own startup code. It extracts imports from the matching Unix archives next to `libwinecrt0.a`, then renames the generated ELF thunks without changing the Windows import table. Wine still loads the DLLs at startup; there is no runtime symbol lookup in Rust.

This requires a [matching Wine toolchain](#selecting-an-installed-wine) plus GNU `ld`, `nm` and `objcopy`. The adapter targets Wine's x86 and x86-64 Unix console CRTs and rejects references to the same export name from multiple DLLs rather than guessing which DLL should supply it.

## Boundaries

- Tested x86-64 and i386 applications on a Debian 13 x86-64 host with Rust 1.94.1, GNU ld 2.44 and Wine Staging 12.0-rc3. Other Wine versions and ARM are not covered.
- The bindings are raw and unsafe. The i386 field alignment adjustment does not change standalone scalar alignment or how Rust passes and returns aggregates by value. Verify unfamiliar layouts and calling conventions before use.
- This is a Wine-launched ELF program, not a way to `dlopen` arbitrary PE DLLs from an ordinary Linux process. Wine owns runtime startup; Rust's usual executable entry is not used.
- Use Wine-initialized threads for Windows calls. Linux worker threads are not automatically Windows threads. Native Winelib does not enforce this restriction. Do not unwind across the ABI or transfer Rust-owned objects between independent runtimes.
- The metadata does not describe arbitrary third-party exports. A successful generation is not a guarantee that a function is available or correctly implemented by Wine. Full COM projections and safe lifetime wrappers are out of scope.
- The linking helper currently handles a single application per invocation and a small fixed set of native linker libraries. Avoid concurrent builds of the same output. No publishing or deployment is performed.

## Checks

```sh
cargo fmt --all --check
cargo test --locked --workspace --all-features
cargo clippy --locked --workspace --all-features --all-targets -- -D warnings
```

With `i686-unknown-linux-gnu` installed, the layout regression checks the generated records against Win32 sizes, alignments and field offsets at compile time. It needs neither Wine nor a 32-bit linker:

```sh
cargo test --locked -p winelib-bindgen --test layout -- --ignored
```

With a multilib linker and support for running i686 Linux binaries, exercise all four possible incoming stack residues and check the nested call alignment and `stdcall` cleanup without Wine:

```sh
cargo test --locked -p winelib --test callback --target i686-unknown-linux-gnu
cargo test --locked -p winelib --test callback --target i686-unknown-linux-gnu --release
```

The default tests do not run Wine. On a host meeting the `run` requirements, run the smoke example above and the isolated socket regression separately:

```sh
cargo test --locked -p cargo-winelib --test imports -- --ignored --exact unix_and_winsock_share_a_process
# With 32-bit prerequisites installed, run both architectures:
cargo test --locked -p cargo-winelib --test imports -- --ignored
```

The regression checks pointer width, a Windows callback, `GetWindowLongPtrW`, and `UnixDatagram` alongside Winsock `socket` before and after `WSAStartup`, without sending any network traffic.

### Custom DLL integration

`cargo test --locked -p cargo-winelib --test dll -- --ignored` builds the [sample provider](cargo-winelib/tests/dll/provider/) as a Windows GNU DLL and the caller as a Linux Winelib application. This requires the corresponding Windows GNU Rust targets and MinGW linkers in addition to the native runner prerequisites. Select `native_x64` or `native_i386` after `--ignored` for just one pair. Each runs in an isolated prefix and checks required and optional exports, a wide return value, nested data, synchronous callbacks and module release.

### WoW64 integration

`cargo test --locked -p cargo-winelib --test wow64_runtime -- --ignored --test-threads=2` runs the CLI against fresh application builds. The ordinary and large-address-aware cases need the Windows i686 Rust target for the provider. `system_only_preserves_application_exit_code` needs no Windows Rust target.

### Experimental WoW64 round trip

This [standalone test](cargo-winelib/tests/wow64/) is separate from `cargo winelib --target i386`. It runs a **PE32** executable and builtin DLL paired with an **ELF64** Rust library under new WoW64. It does not build an ELF32 application or require an i686 Linux Rust target.

The script runs `winelib-bindgen --wow64` via `cargo run --frozen` before compiling the PE32 DLL and Rust library. If the locked dependencies are not cached, run `cargo fetch --locked` from the workspace root first.

```sh
bash cargo-winelib/tests/wow64/run.sh
```

In addition to the isolated runner prerequisites, use `i686-w64-mingw32-gcc`, `winebuild` and matching Wine libraries (`i386-windows/libwinecrt0.a` and `x86_64-unix/ntdll.so`). The probe needs no `winegcc`: it locates the prefix via `WINELIB_WINE_ROOT` or the `winebuild` on `PATH`. Set `WINE_LIBDIR` if the libraries are not under `<prefix>/lib/wine`. The runner uses `WINEARCH=wow64`. The bridge uses private interfaces present in Wine 10.0, but the test has only been run on Wine Staging 12.0-rc3 on Debian 13 x86-64.

The PE32 DLL enters [Rust](cargo-winelib/tests/wow64/app.rs) once through Wine's Unix call table. Rust owns the loop and exit code. It uses a guarded 8 MiB [application stack](winelib/src/wow64/stack.rs) on the same thread, switching back to the suspended Wine stack for `KeUserModeCallback`. Rust calls `MulDiv`, `FileTimeToSystemTime` and `SystemTimeToFileTime` via the generated dispatcher. A separate application callback then re-enters Rust below the suspended application frames and returns through `NtCallbackReturn`. The test checks thread IDs, results and two simultaneously live 2 MiB stack frames over 64 round trips. `cargo test -p cargo-winelib --test wow64_stack` exercises the stack switch alone without Wine.

The [low-memory probe](winelib/src/wow64/lowmem.rs) runs normal and large-address-aware EXEs in separate prefixes. Each process obtains one 64 KiB region from `NtAllocateVirtualMemory` using the guest address limit. The [arena](winelib/src/wow64/arena.rs) serves aligned, zeroed `Layout` requests from gaps between live blocks. Dropping a block returns its space, not the whole mapping. Raw zero-sized layouts return `Error::InvalidLayout`; exhaustion returns `Error::ArenaExhausted`. The [typed sequence helpers](winelib/src/wow64/sequence.rs) reserve a slot even for an empty sequence. The arena is scoped to the calling thread, does not grow and does not replace the Rust global allocator.

The [typed memory helpers](winelib/src/wow64/typed.rs) separate address representation from ownership. `Ptr32<T>` is a nullable four-byte address. `try_from_ptr` and `try_from_slice` check alignment and the full address range, not whether a mapping is live. `from_addr` preserves a raw guest value such as a pseudo-handle without those checks. `WowBox::new_in(value, arena)` owns an initialized, non-zero-sized `T` and drops it before returning the block. Copying a `Ptr32` does not extend that lifetime or translate the layout of `T`.

Rust passes PE32 a `Ptr32<Packet>`. The packet contains a `BLOB` describing an 8,193-byte buffer and a `Ptr32<SYSTEMTIME>` pointing to the value owned by a separate `WowBox`. Rust uses the generated Win32 layouts for both `BLOB` and `SYSTEMTIME`; the PE32 code uses the MinGW headers. The generated time conversion calls read and write the shared objects directly. The application callback checks their ranges with `VirtualQuery`, modifies the bytes and stores the nested result. Rust checks every field against a deterministic UTC time, verifies both neighboring allocations, reclaims the full arena and checks `MEM_FREE` after release. The large-address-aware case must exercise bit 31. Run `cargo test -p cargo-winelib --test wow64_arena --test wow64_typed` without Wine on Linux x86-64.

The [call checks](cargo-winelib/tests/wow64/calls.rs) cover signed and 64-bit values, a pseudo-handle, UTF-8 to UTF-16 conversion, Win32 errors and recovery after malformed requests. Run `cargo test -p winelib-bindgen --test wow64` to check generation and argument encoding without Wine.

This is a synchronous experiment, not a general DLL loader. The mapping is not a new pthread stack. It does not make arbitrary Linux threads Wine threads or support unwinding, non-local exits or asynchronous callbacks across the switch. The Rust library is built with `panic=abort`.

#### Optional custom PE32 DLL test

```sh
rustup target add i686-pc-windows-gnu
bash cargo-winelib/tests/wow64/run.sh --dll
```

This variant adds a Rust-built PE32 DLL, **not** a 32-bit Linux target. It uses the [native fixture's ABI and provider](cargo-winelib/tests/dll/), compiles the generated dispatcher into the bridge and checks two independent Wine prefixes. The ELF64 caller loads the DLL by path, passes a nested low-memory record, and calls it again from inside a borrowed Rust observer. It checks wide results, optional exports, callback failure recovery, stale and in-flight module rejection, ordinary release on close and drop, and resident retention after close or a failed required export lookup. Neither the ordinary nor the mixed probe requires this Windows Rust target.

#### Optional mixed PE64 and PE32 test

```sh
cargo test --locked -p cargo-winelib --test wow64_mixed
WINE_SOURCE=/path/to/wine-12.0-rc3 bash cargo-winelib/tests/wow64/run.sh --mixed
```

The first command tests the version policy and COFF reader without Wine. The second also requires `x86_64-w64-mingw32-gcc`, the Wine i386 `libntdll.a` import library, and a trusted **Wine 12.0-rc3 source tree** at build time. The script checks the revision of `dlls/ntdll/tests/wow64.c` and uses a temporary copy of its x86 test harness with a local calling convention correction. It does not edit Wine, replace system DLLs or change your usual prefix. The default probe needs none of these extras.

The [mixed probe](cargo-winelib/tests/wow64/mixed/) keeps the ELF64 Rust loop in control. Its PE32 test callback enters Win64 to initialize locale support once, then calls two PE64 samples (kernel32 only and the default MinGW CRT). Each writes a time value that PE32 converts at the same address. Both normal and large-address-aware runs check 64 calls per DLL, thread identity, locale results and the original round trips.

Use only a trusted, matching Wine installation. The probe reads the mapped PE64 ntdll via `/proc/self/maps` and requires named COFF function symbols, not just the export table. Wine 10 and 11 through 11.17 need separate `actctx_init` and `locale_init` calls; from 11.18 the latter includes the former. The UI language query changed separately in 11.17. Unknown versions, mismatched exports or missing required symbols stop the mixed probe; there is no disassembly fallback. These are private, build-dependent interfaces: version checks cannot detect arbitrary downstream backports. Only Wine Staging 12.0-rc3 on Debian 13 x86-64 has been exercised end to end. The launcher does not support calling PE32 back from inside the native test entry.
