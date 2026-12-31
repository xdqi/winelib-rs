Call Windows APIs and DLLs from a Rust application running under Wine on Linux.

Wine starts the process. The Rust application owns the main loop and can call
both Linux and Windows APIs. This is **not** a way to load a PE DLL into an
ordinary Linux process. The bindings are experimental and unsafe.

## Choose the Windows ABI

| DLL | Rust target (Linux GNU) | `cargo winelib` option | Default memory |
| --- | --- | --- | --- |
| Win64 | x86-64 | `--target x86_64` | `native` |
| Win32 | i686 | `--target i386` | `native` |
| Win32 from a 64-bit application | x86-64 | `--target wow64` | `mixed` |

Native calls use matching pointer widths. Native i386 needs 32-bit Unix Wine
and a multilib toolchain. WoW64 keeps Rust, its `usize` and the application
stack 64-bit, and dispatches calls through a generated PE32 bridge on the same
thread. It does not need a 32-bit Linux userspace.

## Run the repository examples

- [hello-wine] calls `GetSystemTime` and `GetCurrentThreadId` on the startup
  thread and a [Wine worker](thread). Its [build script](https://github.com/xdqi/winelib-rs/blob/v0.2.0/hello-wine/build.rs)
  generates native imports, included directly by the application.
- [hello-wow64] calls `GetSystemTime` through a PE32 bridge, allocates low
  buffers and handles window and timer callbacks. Its [build script](https://github.com/xdqi/winelib-rs/blob/v0.2.0/hello-wow64/build.rs)
  registers modules for `#[winelib::main]`. A sample DLL is optional.

These are **separate applications**. From a trusted checkout with Rust 1.93 or
later, Wine development tools and the [runner requirements] installed:

```sh
cargo build --locked -p cargo-winelib
export PATH="$PWD/target/debug:$PATH"
cargo check --locked --manifest-path hello-wine/Cargo.toml
cargo winelib run --target x86_64 --manifest-path hello-wine/Cargo.toml --release --frozen

# Requires new WoW64 and i686-w64-mingw32-gcc to link.
(cd hello-wow64 && cargo check --locked)
cargo winelib run --target wow64 --manifest-path hello-wow64/Cargo.toml --release --frozen
```

`run` uses a disposable Wine prefix for a headless smoke test. The build
itself is **not** sandboxed. Use `build` instead of `run` to link only.

## Support both backends in your own application

This is a minimal adaptation of the `GetSystemTime` call shared by [hello-wine]
and [hello-wow64]. It uses the [COM example's target selection](https://github.com/xdqi/winelib-rs/blob/v0.2.0/cargo-winelib/tests/com/build.rs)
so one application can build for either backend. All files below belong to
**your application**. Do not edit `winelib` or either repository example.

In your library package's `Cargo.toml`, add:

```toml
[lib]
crate-type = ["cdylib"]

[dependencies]
winelib = { version = "0.2.0", features = ["wow64"] }

[build-dependencies]
winelib-bindgen = "0.2.0"
```

Create `build.rs`. [winelib-bindgen] generates `GetSystemTime` and its
`SYSTEMTIME` record for the selected ABI. Only WoW64 needs a PE32 dispatcher.
Both generation paths configure the application's `winelib_target`.

```rust,ignore
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let mut bindings = winelib_bindgen::builder();
    bindings.filter("GetSystemTime");
    if std::env::var("WINELIB_TARGET").as_deref() == Ok("wow64") {
        winelib_bindgen::wow64_app().bindings("windows", &bindings).write();
    } else {
        bindings.write();
    }
}
```

In `src/lib.rs`, include `bindings.rs` directly for native builds.
On WoW64, the [`main`](macro@main) attribute includes the `windows` module
registered above. Both use the same function body:

```rust,ignore
#[cfg(not(winelib_target = "wow64"))]
#[allow(non_snake_case, non_camel_case_types)]
mod windows {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

#[winelib::main]
fn main() -> winelib::Result<()> {
    let mut time = windows::mem::new(windows::SYSTEMTIME::default())?;
    // SAFETY: GetSystemTime writes one SYSTEMTIME and retains no pointer.
    unsafe { windows::GetSystemTime(&mut *time) };
    println!("UTC year: {}", time.wYear);
    Ok(())
}
```

### Switch targets without changing source

Run these commands in your application directory. The Cargo subcommand
selects the Rust crate type for each link step (`staticlib` for native,
`cdylib` for paired WoW64) and prints the launcher path.

```sh
cargo install cargo-winelib --locked --version 0.2.0
cargo fetch
cargo winelib build --target x86_64 --release --frozen
cargo winelib build --target wow64 --release --frozen
```

`cargo check` needs no Wine. To check the WoW64 branch without linking, use
`WINELIB_TARGET=wow64 cargo check`. Native linking needs GNU binutils, Wine
development tools and import libraries. WoW64 needs a matching new WoW64
installation and `i686-w64-mingw32-gcc`. Rebuild both halves together when
bindings change.

`cargo winelib run` instead builds and runs a headless smoke test with a
disposable prefix. See the [runner requirements] before using it. Building
code is **not** sandboxed.

**The feature alone does not select WoW64.** Rustdoc with all features on
x86-64 also shows the `wow64` module for reference. In compiled code that
module and its root re-exports require `WINELIB_TARGET=wow64` and the feature.
For development set `WINELIB_TARGET` and optionally `WINELIB_MEMORY` under
`[env]` in `.cargo/config.toml`. See [`WINELIB_TARGET`] and [`WINELIB_MEMORY`].

## Calling safely

- **Threads.** Call Windows from the entry function or a [Wine worker](thread).
  A Linux thread created by `std::thread::spawn` is not attached. A
  [callback](macro@native_callback) can re-enter the caller before a call returns;
  do not hold incompatible borrows or locks across that call. Only register
  callbacks delivered on a live Winelib thread, not a DLL's private worker.
- **Storage.** Use the generated module's `mem`, which selects [native]
  storage or low WoW64 storage. Keep every buffer alive and at a stable
  address until the last foreign use. Allocating a record does not move its
  pointees. Use [`abi!`] to construct generated records.
- **Failure.** [`Result`] covers library operations such as allocating or
  loading a DLL. A required Windows call returns its actual result, including
  zero or null. Read `GetLastError` on the calling thread only when the API
  specifies it. An unrecoverable dispatch or conversion fault aborts; do not
  unwind across Windows, callback or stack-switch boundaries.
- **DLL lifetime.** Match the declared ABI to the actual DLL. Stop callbacks,
  end borrows and finish outstanding work before unloading. See the
  [generator's dynamic loader guide](https://docs.rs/winelib-bindgen/0.2.0/winelib_bindgen/#custom-dlls).

## Linking and distribution

The `winelib` runtime uses `LGPL-2.1-or-later WITH GCC-exception-2.0`.
The [linking exception](https://github.com/xdqi/winelib-rs/blob/v0.2.0/LINKING-EXCEPTION)
lets you distribute your application under your own terms whether you link the
runtime statically or dynamically. It also covers Wine startup, dispatch and
callback code supplied by winelib-rs. The [LGPL](https://github.com/xdqi/winelib-rs/blob/v0.2.0/LICENSE-LGPL-2.1)
still applies to modifying the runtime or distributing it separately.

The build tools and standalone layout helpers use the MIT license. See the
[license map](https://github.com/xdqi/winelib-rs/blob/v0.2.0/LICENSE) for the
boundary between the tools and the runtime code they emit. Wine and other
third-party code have their own licenses.

[hello-wine]: https://github.com/xdqi/winelib-rs/tree/v0.2.0/hello-wine
[hello-wow64]: https://github.com/xdqi/winelib-rs/tree/v0.2.0/hello-wow64
[winelib-bindgen]: https://docs.rs/winelib-bindgen/0.2.0/winelib_bindgen/
[runner requirements]: https://github.com/xdqi/winelib-rs/blob/v0.2.0/docs/guide.md#from-a-source-checkout
