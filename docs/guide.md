# Winelib application guide

[From a checkout](#from-a-source-checkout) · [ABI and memory](#selecting-the-abi-and-memory-policy) · [Native](#using-native-winelib-from-another-package) · [WoW64](#wow64-runtime) · [DLLs](#binding-a-custom-dll-from-a-rust-abi) · [COM](#experimental-com-projection) · [Testing](testing.md)

## Quick start

Use Rust 1.93 or later. Install with `cargo install cargo-winelib --version 0.5.0 --locked`
or build and select the matching CLI from the repository root:

```sh
cargo build --locked -p cargo-winelib
export PATH="$PWD/target/debug:$PATH"
cargo winelib new ../demo --abi win64
```

`new` writes version requirements matching the CLI. For this checkout, replace
those two entries in `../demo/Cargo.toml` with local dependencies before fetching
(adjust paths if the checkout has a different name):

```toml
[dependencies]
winelib = { path = "../winelib-rs/winelib" }

[build-dependencies]
winelib-bindgen = { path = "../winelib-rs/winelib-bindgen" }
```

```sh
(cd ../demo && cargo fetch && cargo check && cargo winelib build --release)
```

Add `winelib` and `winelib-bindgen` as shown in [Using native Winelib from another package](#using-native-winelib-from-another-package) or [WoW64 application calls](#application-calls). `winelib` re-exports the macros from `winelib-macros`; no separate macro dependency is needed.

### From a source checkout

From the root of the [repository](https://github.com/xdqi/winelib-rs), you can check the example and build its Linux static library with a C linker **without Wine**:

```sh
cargo check --locked --manifest-path hello-wine/Cargo.toml
cargo build --locked --manifest-path hello-wine/Cargo.toml
```

To link a runnable application, install a C compiler and GNU binutils on Linux (or Clang/Xcode CLT on macOS) — no Wine installation or Wine development packages are needed at build time. Running an application requires a runtime-only Wine installation. On Linux, the optional `run` command also expects a merged-/usr layout, Bash, coreutils, iproute2, bubblewrap, an available UTF-8 locale and permission to create unprivileged namespaces; on macOS it uses `sandbox-exec` instead of bubblewrap. From a trusted checkout:

```sh
cargo build --locked --workspace
export PATH="$PWD/target/debug:$PATH"
cargo winelib build --manifest-path hello-wine/Cargo.toml --release --frozen
cargo winelib run --manifest-path hello-wine/Cargo.toml --release --frozen
```

The example prints a Linux process ID, a Windows thread ID and the year returned by `GetSystemTime`. The `run` command starts a disposable Wine prefix with no external network or desktop access. It never falls back to your usual prefix. The runner has a short timeout and is intended for headless smoke tests only. The **build** runs outside that sandbox. Do not build untrusted code.

### Selecting an installed Wine

`cargo winelib build` does not probe Wine or bake Wine paths into built artifacts. Wine is resolved only at runtime — both by `cargo winelib run` and by built launchers or `--single-file` executables.

Explicit overrides are fail-closed (no fallback on an empty or invalid path) in the order `WINE_LIBDIR` > `WINELIB_WINE_ROOT` > `WINELOADER`. To choose a specific installation prefix (not its `bin` directory or a `WINEPREFIX`):

```sh
WINELIB_WINE_ROOT=/opt/wine-staging cargo winelib run --manifest-path hello-wine/Cargo.toml --frozen
```

Without an override, runtime discovery checks `PATH` (`wine64`, then `wine`, per directory), then `/opt/wine-devel`, `/opt/wine-staging`, `/opt/wine-stable`, and finally the distribution library directories (`/usr/lib/<arch>-linux-gnu/wine`, `/usr/lib64/wine` or `/usr/lib32/wine`, `/usr/lib/wine`). On macOS it also resolves Homebrew symlinks and `/Applications/Wine {Devel,Staging,Stable,Crossover}.app/Contents/Resources/wine`.

No `winegcc`, `winebuild`, `libwinecrt0.a`, Unix `lib<dll>.a` import libraries or host `bin/wineboot` script is needed. `run` initializes isolated prefixes through `"$WINELOADER" wineboot -u` and requires only the runtime loader, `wineserver`, `<arch>-unix/ntdll.so` and PE modules (plus FEX `libarm64ecfex.dll` / `libwow64fex.dll` for x86/x86-64 PE targets on Linux AArch64). The sandbox uses the selected runtime, not the host's usual Wine prefix. On Linux, for installations outside `/usr`, `bwrap` mounts the Wine executables, Wine library directories and `share/wine` read-only, not the whole prefix. Uninstalled Wine build trees are not supported.

### Selecting the ABI and memory policy

| `--abi` | Host Rust `--target` | Windows calls | `--memory` (default first) |
| --- | --- | --- | --- |
| `win64` | `x86_64-unknown-linux-gnu` | direct Win64 | `native`, `low31`, `low32` |
| `win64` | `x86_64-apple-darwin` | PE64 via paired bridge | `native`, `low31`\*, `low32`\* |
| `win64` | `aarch64-unknown-linux-gnu` | ARM64EC PE64 via paired bridge | `mixed`, `low31`, `low32` |
| `arm64` | `aarch64-unknown-linux-gnu` | native ARM64 PE64 via paired bridge | `mixed`, `low31`, `low32` |
| `win32` | `i686-unknown-linux-gnu` | direct Win32 | `native` |
| `wow64` | `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` | PE32 via WoW64 | `mixed`, `low31`, `low32` |
| `wow64` | `x86_64-apple-darwin` | PE32 via WoW64 | `mixed`, `low31`\*, `low32`\* |
| `dual` | `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` | runtime-selected Win64 / WoW64 (and ARM64 on AArch64) | `mixed`, `low31`, `low32` |
| `dual` | `x86_64-apple-darwin` | runtime-selected Win64 / WoW64 | `mixed`, `low31`\*, `low32`\* |

\*On macOS (`x86_64-apple-darwin`), `low31` and `low32` require `--single-file`, and `--abi win64` rejects `--memory mixed`.

`--abi` selects the Windows ABI. `--target` selects the full Rust triple for
**the Unix application**, not the Windows DLL. Without an ABI setting, the
host defaults are `win64/native` on x86-64, `win32/native` on Linux i686 and
`win64/mixed` on Linux AArch64. Omit `memory` to use the ABI's default.

Set shared defaults in the workspace root and application settings in the
package manifest. Both scopes accept an exact Rust target triple:

```toml
# Workspace Cargo.toml
[workspace.metadata.winelib]
abi = "win64"

[workspace.metadata.winelib.target.aarch64-unknown-linux-gnu]
abi = "arm64"
```

```toml
# Member Cargo.toml
[package.metadata.winelib]
single-file = true

[package.metadata.winelib.target.x86_64-unknown-linux-gnu]
abi = "wow64"
memory = "mixed"
dll = ["vendor/core.dll", "vendor/helper.dll"]
```

Settings apply by key in this order, last value wins: workspace, workspace
for the triple, package, package for the triple, explicit CLI options.
DLL paths in metadata are relative to the manifest that declares them.
`--dll PATH` is repeatable: the supplied list **replaces** the configured
list, with relative paths resolved from the invocation directory. `--no-dll`
clears it. `--single-file` and `--no-single-file` override packaging for one
invocation. For example, in the member on Linux x86-64:

```sh
cargo winelib build --no-single-file --dll test/core.dll --dll test/helper.dll
cargo winelib test --no-dll
```

Use `cargo fetch` first: `cargo winelib` resolves Cargo metadata and builds
offline. `--frozen` requires an up-to-date lockfile. Pass a package manifest,
not a virtual workspace, to `--manifest-path`.

Plain `cargo check` and rust-analyzer read `Cargo.toml`; do not duplicate
selection in `.cargo/config.toml`, IDE environment variables or a `wow64`
feature. After editing metadata, run **Rebuild Build Dependencies** in
rust-analyzer if needed. A CLI override does not edit the manifest.
`winelib_bindgen::app().bindings(...).write()` configures the application;
`#[winelib::main]`, `#[winelib::for_abi(...)]` and `#[winelib::callback]`
expand for that application's selection. Windows pointer width and memory
policy do not change Rust's `usize`.

Native 32-bit builds require the Rust i686 target, multilib tools and **32-bit
Unix Wine** (`i386-unix`). New WoW64 alone does not suffice. For example:

```sh
rustup target add i686-unknown-linux-gnu
cargo winelib run --target i686-unknown-linux-gnu --abi win32 --manifest-path hello-wine/Cargo.toml --release --frozen
```

## Single-ELF / single-Mach-O startup (experimental)

Add `--single-file` to `build` or `run` to package the Rust application and
its bootstrap as one directly executable binary (ELF on Linux x86-64/i386/AArch64,
Mach-O on macOS x86-64). No separate application launcher,
`.exe.so`, PE bridge DLL or Unix application DSO is needed at runtime. The
`.dll` suffix preserves Wine's native module name lookup; it does **not**
mean this is a DLL to load in Windows. Use the normal tool prerequisites for
the selected ABI (on Linux: GNU binutils, GCC and glibc with 4 KiB pages; on
macOS: Clang/Xcode CLT, `shasum` and CommonCrypto).

```sh
cargo winelib run --single-file --abi win64 --manifest-path hello-wine/Cargo.toml --release --frozen
cargo winelib run --single-file --target i686-unknown-linux-gnu --abi win32 --manifest-path hello-wine/Cargo.toml --release --frozen
cargo winelib build --single-file --abi wow64 --manifest-path hello-wow64/Cargo.toml --release --frozen
```

The `Winelib:` line gives the executable path. The new output directory is
`single/app/` next to the usual `app/`, so the two packages can coexist.
For example, with the default Cargo target directory, the last command writes
`hello-wow64/target/winelib/wow64/release/hello_wow64/single/app/hello_wow64.dll`.
Copy the executable out of that managed directory to move or rename it; keep
the `.dll` suffix. From its directory, launch it as `./hello_wow64.dll`.
**Direct execution is not isolated**: like Wine, it uses your environment and
prefix. Use `cargo winelib run --single-file` for the disposable sandbox.

- Native x86-64 and i386 use a same-bitness Wine EXE descriptor inside the
  main ELF. The startup code resolves the executable through the prefix drive
  mappings and checks that Wine can reuse it. i386 still needs the Linux
  i686 Rust target, multilib and a 32-bit Unix Wine installation.
- WoW64 uses an ELF64 Rust static library and embeds a MinGW PE32 bootstrap.
  At startup it prepares a sealed, locked anonymous `memfd` and uses Wine's
  private dispatcher on the same thread. This needs Linux `/proc`, `memfd`,
  `MAP_32BIT` and enough `RLIMIT_MEMLOCK` for the PE32 image. There is no
  named temporary-file fallback. A per-launch ticket binds the PE to live
  process-local data; the embedded PE is not a standalone application.
  Windows sees the bootstrap's proc-fd path, **not** the ELF path. Do not
  assume main-module-relative resources or DLL lookup work. `--dll` still
  stages separate business DLLs under `i386-windows/`; the example's provider
  test uses the isolated runner's `Z:\app` layout.
- All supported memory selections apply, including fixed-address `low31` and
  `low32` (requiring OpenSSL development headers on Linux; on macOS, `low31`
  and `low32` require `--single-file` and use CommonCrypto/`shasum`). On macOS
  paired targets, the embedded PE bootstrap is unpacked to a temporary file
  rather than Linux `memfd`. This is not a self-contained Wine distribution,
  and no Wine path or runpath is baked into the executable; the Wine runtime
  is resolved at launch.

## Dual-target, macOS, and Linux ARM64 targets

- **`--abi dual` (Linux x86-64, macOS x86-64, and Linux AArch64):** Compiles
  multiple Windows backends into one host application (ELF64 on Linux, Mach-O
  on macOS) so user code can select the active backend before Wine loads
  `ntdll.so`. Generate bindings
  with `winelib_bindgen::app()` in `build.rs`, and return `winelib::Launch`
  (`Launch::win64`, `Launch::wow64`, `Launch::aarch64` on Linux AArch64, or
  `Launch::exit`) from `#[winelib::main]`. Under `dual`, `#[winelib::callback]`
  is accessed through the generated module (`#[api::callback]`), and
  `#[winelib::for_abi(win32, win64)]` (or `aarch64`) emits each active
  specialization. Output lives under `winelib/dual/<profile>/<crate>/app/` (or
  `winelib/aarch64/dual/...` on AArch64).
- **macOS x86-64 (`x86_64-apple-darwin`):** `--abi win64` (PE64, default
  `native`, `mixed` rejected), `--abi wow64` (PE32, default `mixed`), and
  2-way `--abi dual` (PE64 + PE32, default `mixed`) all use paired bridges
  (`x86_64-unix/winelib_bridge.so` + `x86_64-windows` and/or `i386-windows` PE
  modules) packaged from a `cdylib` (or `staticlib` for `--single-file`).
  `low31`/`low32` require `--single-file`.
- **Linux ARM64 (`aarch64-unknown-linux-gnu`):** Supports `--abi win64`
  (ARM64EC PE64, default), `--abi arm64` (pure ARM64 PE64), `--abi wow64`
  (PE32), and 3-way `--abi dual`. All targets default to 47-bit `mixed` low
  memory (`native` is not used on ARM64). Cross-building from x86-64 accepts
  `--target aarch64-unknown-linux-gnu` with `CC_aarch64_unknown_linux_gnu` /
  `WINELIB_AARCH64_CC` and `WINELIB_AARCH64_NM`; outputs live under
  `winelib/aarch64/<target>/...`.

## WoW64 runtime

By default the paired WoW64 application is an ELF64 `cdylib` on Linux (or a
Mach-O `dylib` on macOS) with `panic=abort`. A paired PE32 launcher
enters Rust, which owns the loop and calls PE32 synchronously on the same thread,
including nested calls. No i686 host userspace or Windows Rust target is needed
for the caller. `mixed` is a memory allocation policy only — to switch between
Win64 and WoW64 (or ARM64) at runtime, use `--abi dual`.

Packaging requires a host C compiler, host binutils and the matching MinGW
compiler (`i686-w64-mingw32-gcc` for PE32/WoW64, `x86_64-w64-mingw32-gcc` for
macOS PE64, `arm64ec-w64-mingw32-gcc`/`clang` and
`aarch64-w64-mingw32-gcc`/`clang` for Linux ARM64 PE64; searched on `PATH` and
standard prefixes including `/opt/msys2-cross/bin` and `/opt/llvm-mingw/bin`;
no Wine installation, `winebuild` or `libwinecrt0.a` at build time). Running
requires a compatible Wine runtime (`<arch>-unix/ntdll.so` and matching PE
modules, plus FEX DLLs for x86/x86-64 PE targets on Linux AArch64), located at
launch via the same override and
discovery order (`WINE_LIBDIR` > `WINELIB_WINE_ROOT` > `WINELOADER`, then
`PATH`, `/opt/wine-{devel,staging,stable}`, macOS `.app` bundles/Homebrew, and
system directories). For Wine 10
the isolated runner uses the 64-bit loader with `WINEARCH=win64` and presents
PE32 modules alongside the 64-bit host runtime, without a 32-bit host loader.
Use the [isolated runner prerequisites](#quick-start) for `run`.

```sh
(cd hello-wow64 && cargo check --locked)
cargo build --locked -p cargo-winelib
export PATH="$PWD/target/debug:$PATH"
cargo winelib run --abi wow64 --manifest-path hello-wow64/Cargo.toml --release --frozen

# Optional: build and stage a trusted Windows test provider.
cargo build --locked --release --manifest-path cargo-winelib/tests/dll/Cargo.toml \
    -p sample-provider --target i686-pc-windows-gnu --target-dir target/provider
cargo winelib run --abi wow64 --memory low31 --release --frozen \
    --manifest-path hello-wow64/Cargo.toml \
    --dll target/provider/i686-pc-windows-gnu/release/sample_provider.dll
```

Repeat `--dll PATH` for trusted PE32 or PE64 DLLs with ASCII basenames (routed
by target and PE machine header on dual targets). The command
copies files; it does not discover dependencies. Keep the whole generated
`winelib/<target>/<profile>/<crate>/app/` directory together. Omitted DLLs are
removed on rebuild. Do not add files manually or build the same output concurrently.
The PE32 EXE is large-address-aware by default in `mixed`; use
`--laa off` for compatibility or `--laa on` to enable it explicitly. `low31` forces LAA off and `low32`
forces it on. `--laa` applies to WoW64 and dual builds only.

### Application calls

Use the dependencies from [Quick start](#quick-start) and select WoW64:

```toml
[package.metadata.winelib]
abi = "wow64"

[lib]
crate-type = ["cdylib"]
```

```rust
// build.rs
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    winelib_bindgen::app()
        .bindings("windows", winelib_bindgen::builder().filters(["GetSystemTime", "GetLastError"]))
        .write();
}
```

```rust
// src/lib.rs
use win32::windows;

#[winelib::main]
fn main() -> winelib::Result<()> {
    let mut time = windows::mem::new(windows::SYSTEMTIME::default())?;
    // SAFETY: this output is writable and borrowed only during the call.
    unsafe { windows::GetSystemTime(&mut *time) };
    println!("year: {}", time.wYear);
    Ok(())
}
```

`main` also accepts `()` and `i32` results. Required calls return the Windows
result directly, including zero, null or `()`. Only an absent optional export
returns `None`. Interpret business results and call the real `GetLastError` on
the invoking thread **when the API specifies it**. Loading, explicit allocation
and pointer preflight are fallible. An unrecoverable call or callback fault
aborts, rather than inventing a result or replaying a possibly executed operation.
Rebuild both halves together: the v3 startup/worker and callback contracts are
not compatible with old bundles. The internal 24-byte v2 reply still distinguishes
rejection, a returned result and uncertain execution in fault-injection tests.

### Synchronous Win32 parameters (experimental)

Select reviewed calls in `build.rs`. `marshal` also imports their raw versions;
no duplicate `filter` is needed. This is for application system bindings, not
layout-only output, standalone bindings or custom DLLs.

```rust
let mut b = winelib_bindgen::builder();
b.filter("GetCurrentProcess")
    .marshal(&["GetModuleHandleW", "GetModuleFileNameW", "GetExitCodeProcess"]);
winelib_bindgen::app().bindings("sys", &b).write();
```

Use the same calls inside a `#[winelib::for_abi(...)]` module on each backend:

```rust,ignore
use api::sys::{self, params};
let mut path = [0u16; 1024];
let mut exit_code = 0u32;
// SAFETY: kernel32 remains loaded and the process pseudo-handle is current.
unsafe {
    let module = params::GetModuleHandleW("kernel32.dll")?;
    if !module.is_null() {
        let n = params::GetModuleFileNameW(Some(module), &mut path)? as usize;
        if n > 0 && n < path.len() {
            println!("{}", String::from_utf16_lossy(&path[..n]));
        }
    }
    if params::GetExitCodeProcess(sys::GetCurrentProcess(), &mut exit_code)? != 0 {
        println!("exit code: {exit_code}");
    }
}
```

`?` handles argument preparation, **not Windows success**. Null, zero, a
truncated path (count equals capacity), and the original BOOL are preserved.
Use the raw `sys::GetLastError` immediately where specified, selecting it
separately. `None` selects the process image for both module calls. A string
is encoded as NUL-terminated UTF-16 for the call; interior NULs are rejected.
Pass `&name` from `let name = api::mem::wstr("kernel32.dll")?;` to reuse it.

Path buffers must be nonempty and fit a DWORD count of UTF-16 units. Native
and PE64 calls borrow outputs directly. PE32 checks the entire byte range;
if inaccessible it copies the initialized slice or scalar into temporary low
storage and copies it back after the call, preserving untouched elements.
Pass `&mut buf` from `api::mem::vec!` to avoid this copy. The same address
check applies to borrowed input bytes, without copying them back.

The reviewed set also includes:

- `GetExitCodeThread` and `GetWindowThreadProcessId` for required and optional
  scalar outputs. Pass `Some(&mut pid)` or `None` to the latter.
- `GetCurrentDirectoryW` and `GetUserDefaultLocaleName` for UTF-16 outputs.
  `GetCurrentDirectoryW(None)` queries the required capacity. `Some(&mut [])`
  is rejected rather than silently treated as a query.
- `GetFileAttributesW`, `StrCmpW`, `StrCmpIW`, `UrlIsW` and `MessageBoxW`
  for required or nullable wide strings. `UrlIsW` keeps the SDK `URLIS`
  selector type. A modal message box can reenter application code.
- `HashData` for separate nonempty `&[u8]` and `&mut [u8]` arguments. Each
  byte count is derived independently; embedded zero bytes are ordinary data.

```rust,ignore
// With GetCurrentDirectoryW, StrCmpIW and HashData selected in build.rs:
let mut cwd = [0u16; 512];
let mut output = [0u8; 8];
unsafe {
    let count = params::GetCurrentDirectoryW(Some(&mut cwd))?;
    let ordering = params::StrCmpIW("Kernel32.dll", "kernel32.dll")?;
    let hr = params::HashData(b"a\0b", &mut output)?;
    // Interpret each raw result according to the corresponding Windows API.
}
```

WinMD supplies the types, directions and count relationships, but cannot
prove that a pointer is no longer used on return. `marshal` rejects unreviewed
functions instead of guessing. Use `filter` and explicit storage for retained
pointers, asynchronous operations and unsupported modes.

### Choosing storage

* `native` retains the application's ordinary Rust allocation policy (used on
  Linux native targets and macOS `x86_64`). `mixed` keeps ordinary Rust global
  allocations on x86-64 WoW64 and explicitly allocates low storage for **every**
  buffer PE32 borrows, including the pointees inside records; on Linux ARM64,
  `mixed` is the default 47-bit low-memory policy and `mem` uses the low
  allocator for paired PE64 and PE32 calls alike. A low owner does not deep-copy
  pointers.
* `low31` and `low32` require the application image, active application stacks
  and new Rust global allocations on participating Wine threads below 2 or 4 GiB,
  respectively. WoW64 also enforces the actual emulated user limit. This is a
  ceiling, not an available capacity. There is no high fallback. Do not supply
  a competing global allocator. Native x64 still uses normal 64-bit calls and
  accepts valid external high pointers even in `low31`.
* Constrained packaging on Linux needs glibc with `RTLD_DI_PHDR`, a C compiler,
  `sha256sum` and OpenSSL development headers; the launcher needs `/proc/self/exe`,
  `maps` and `map_files`. On macOS, constrained `low31`/`low32` packaging
  requires `--single-file` and uses Mach-O/dyld/`mach_vm_region`, CommonCrypto
  and `shasum`. Use the **generated launcher** (or `--single-file` binary), not a
  direct Wine launch.
  It loads the original ELF before Wine reserves address space, checks the staged
  files and every loaded segment, then rechecks identity and placement at entry.
  The preferred base reduces randomization. Occupied space can prevent startup.
  ELF constructors and IFUNCs can run before Wine is initialized. Do not dispatch
  from them. The launcher uses a private Wine entry point, not an ABI guarantee.
* The low allocator keeps exclusive mimalloc heaps in Wine mappings, using
  dedicated mappings for large or unusually aligned blocks. Low blocks stay low
  across growth and thread transfer. Existing high blocks, ordinary Linux worker
  stacks and allocations, external DSOs, libc and live TLS cells have no such
  guarantee. Put an owner in TLS, not a pointer to the TLS cell in a PE32 record.
  Winelib and its allocator remain resident until process exit.

Every application binding re-exports `mem`. On native targets `mem::Box` and
`mem::Vec` are the standard types. WoW64 uses `Wow64Box` and `Wow64Vec` with
`Wow64Allocator` (allocator-api2 on stable, std on nightly). No caller feature
attribute is needed. Construction is fallible; standard infallible growth can
still abort on OOM.

```rust
use windows::mem;
let name = mem::wstr("ImeHostWindow")?;
let wc = mem::new(winelib::abi!(windows::WNDCLASSEXW {
    cbSize: struct_size!(),
    lpfnWndProc: Some(window_proc),
    lpszClassName: name.as_ptr(),
    ..Default::default()
}))?;
let mut buffer: mem::Vec<u16> = mem::vec![0u16; 256]?;
```

`wstr` and `cstr` take `&str`, reject embedded NULs and append one NUL. Lengths
exclude it and count UTF-16 units or UTF-8 bytes respectively, not characters or
an ANSI code page. Use an initialized vector for counted, unterminated data or
writable output. Empty vectors and zero-sized values may use a dangling sentinel;
pass null where permitted or supply real storage. Keep every owner live and
stable until the last borrow ends. Windows borrows **contents**, not ownership
or the right to resize, release, decommit or reprotect the storage. APIs needing
Windows allocation metadata or ownership transfer require their own contracts.

### Pointers, records and callbacks

Direct arguments use native Rust raw pointers, `usize` and `isize`. PE32
**storage** uses `ConstPtr32<T>`, `Ptr32<T>`, `u32` and `i32` recursively:
a writable `T **` is a native outer pointer to a four-byte slot. Use
`ConstPtr32::try_from_ptr` or `Ptr32::try_from_ptr` before an infallible call
when rejection is recoverable. Never truncate to `u32` first. For checked scoped
reads, unsafe `try_with_ref` and `try_with_slice` reject invalid numeric ranges
before calling the closure. A zero count supplies an empty slice. The caller
must guarantee provenance, mappings, initialized values, access, lifetimes and
aliasing across re-entry. No pointer chasing or automatic marshaling occurs.

An opaque `wow64::Handle` is a token, not a data pointer. Canonical sign-extended
sentinels and zero-extended 32-bit values are accepted. `LPARAM` remains signed;
for a message carrying an address, validate the address as data, then sign-extend
its checked bits through `i32`. Width checks are independent of LAA.

`winelib::abi!(Type { ... })` uses generated typed field helpers, including for
directly nested records. `struct_size!()` means the padded size of the immediately
enclosing record. Use `winelib::abi(value)` for an unambiguous individual field.
`winelib::w!("text")` yields a static UTF-16 pointer, not a low allocation.
`#[winelib::for_abi(win32, win64)]` (or `aarch64`) on a function or inline
module emits each active specialization (`make::win32()`, `make::win64()`,
`make::aarch64()` — one on single-target builds, multiple on `--abi dual`).
Import the binding under that name; refer to it as `api` inside the item.

Use `#[winelib::callback]` (or `#[api::callback]` under `--abi dual`) on a
named plain or unsafe function. On native builds
it produces a Windows function item (realigned on i386); on paired PE32/PE64
targets it produces a
typed static token, not a callable host pointer. Pass the name or `Some(name)`
for a nullable callback. The packager discovers retained descriptors in the
linked image and creates distinct PE entries. No callback list or borrowed
closure adapter is needed. Retained callbacks still need application-managed
registration, synchronization and teardown. Callbacks must arrive on the
application thread or a `winelib::thread` worker in a live scope. A DLL's own
threads lack that scope and, on WoW64, the required stack pair. Delivery there
can terminate the process. The example exercises a timer **after** registration
returns, and nested calls through one shared DLL owner.

### Threads and binding lifetime

`winelib::thread::spawn` takes an owned `Send + 'static` closure on a live
Winelib thread and runs it on a new Wine thread in the same process. Each chain
has its own Windows TID, TLS, last error and stack. Use `winelib::startup_thread_id()`
for the original Windows thread, not for the current caller. Use `try_spawn`
to handle startup failure without a panic. It waits for entry or thread exit,
then for Rust stack setup, not for the job to finish. A failed start does not
run the closure. Do not spawn from `DllMain` or while holding the loader lock.

`join()` waits for Linux thread exit including TLS destruction using
`PIDFD_THREAD` (Linux 6.9+ with `pidfd_open` allowed), without joining Wine's
pthread. A signaled Windows thread handle alone does not establish completion.
Dropping the join handle detaches the job; Winelib still waits for it at
application exit. End registrations and finish outstanding work before
returning from `main`.

`std::thread::spawn` stays a Linux thread: it can allocate, grow and release
low owners without a Wine dispatcher, but **cannot** call Windows. Sharing a DLL
owner does not waive an API's threading or affinity contract. Ordinary drop
outside a live scope leaves the module for process teardown. `close()` on WoW64
consumes the owner and reports retirement errors. Do not unload a DLL with
outstanding callbacks or uses. `load_resident(path)` retains a successful load
until process exit even if export lookup subsequently fails.

## Using native Winelib from another package

Start with [hello-wine](../hello-wine/) and the local dependencies in
[Quick start](#quick-start). For native Win64 on Linux x86-64:

```toml
[package.metadata.winelib]
abi = "win64"

[lib]
crate-type = ["staticlib"]
```

Add [build.rs](../hello-wine/build.rs) beside your package manifest:

```rust
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let mut b = winelib_bindgen::builder();
    b.filters(["GetCurrentThreadId", "GetSystemTime"]);
    winelib_bindgen::app().bindings("windows", &b).write();
}
```

Use `.filter("GetSystemTime")` for one function or `.filters([...])` for several. Calls accumulate. Select native Win32 function names, including `A`/`W` suffixes, optionally qualified with `Windows.Win32.`. Signature dependencies such as `SYSTEMTIME` are included automatically. This is a subset of the `windows-bindgen` builder: raw bindings are implicit, and namespace and interface projections are not supported.

`#[winelib::main]` includes the generated modules. To share one body across
ABIs, use the `api` alias inside `for_abi` rather than duplicating the calls:

```rust
#[winelib::for_abi(win32, win64, aarch64)]
fn report() {
    println!("{}", unsafe { api::windows::GetCurrentThreadId() });
}

#[winelib::main]
fn main() {
    report::win64();
}
```

For runtime dispatch, `cargo winelib new demo --abi dual` generates a
`Launch` entry and a single specialized application body. The Rust label
`aarch64` corresponds to the CLI's `arm64` ABI.

The builder selects Cargo's `TARGET` (not the build host). Standard Cargo commands take full target triples, e.g. `cargo check --target i686-unknown-linux-gnu`. Use `#[winelib::main]` on a parameterless Rust function for the Wine CRT, as in the [example source](../hello-wine/src/lib.rs). Run `cargo fetch` to prepare the application's full dependency graph before using `cargo winelib`, which resolves dependencies offline. `--frozen` requires an up-to-date lockfile. Specify the package manifest, not a virtual workspace manifest.

The build script runs **before** the static library exists. Once Cargo produces the archive, `cargo winelib` extracts `main` and its dependencies into a relocatable object with `ld -r`, emits the native PE/Wine spec and minimal console CRT directly, links the `.exe.so` with the host C compiler, and patches its constructor dynamic tags in place. The resulting launcher and `.exe.so` live together under the target directory in `winelib/<profile>/<crate>/app/` (x86-64) or `winelib/i386/<profile>/<crate>/app/` (32-bit).

For standalone generation:

```sh
cargo run --locked -p winelib-bindgen -- --out target/example.rs GetCurrentThreadId GetSystemTime
cargo run --locked -p winelib-bindgen -- --target i386 --out target/example-i386.rs GetCurrentThreadId GetSystemTime
```

The generator uses Microsoft's `windows-bindgen` and its bundled metadata. Alongside `bindings.rs` it writes the original `bindings.raw.rs` and a diagnostic list of libraries in `bindings.imports.txt` (using the selected output stem). **Do not pass that list to the final linker.** The adapter filters declarations by the application architecture and pointer width before validating imports. It rewrites Windows `extern "system"` imports and function pointer types, including callbacks, to `extern "win64"` on x86-64, `extern "stdcall"` on i386, or `extern "C"` on AArch64. The DLL names come from the metadata. On i386 the `Get`/`Set` variants of `WindowLongPtr` and `ClassLongPtr` (A/W) use their WinMD aliases, e.g. `GetWindowLongPtrW` links to `GetWindowLongW`. Other renamed imports, ordinals, variadic functions and unfamiliar import forms are rejected rather than guessed.

### Binding a custom DLL from a Rust ABI

For a native dynamic loader, add `winelib` as an application dependency
(no `wow64` feature required). If the loader must compile without `winelib`,
use `builder().standalone()` to embed the same error definitions. Standalone
`.guest32()` already embeds them. In standalone output, refer to
`<module>::winelib_error::Error` and `Result`; each file owns its types.

For a Windows DLL, share a small `no_std` crate between the Windows implementation and the Winelib application's **build dependencies**. For a third-party DLL you can instead supply the declarations yourself. No C header, import library for the custom DLL, or source tree discovery is needed. See the [complete example](../cargo-winelib/tests/dll/).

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
    let mut builder = winelib_bindgen::builder();
    builder.abi(sample_abi::ABI)
        .dynamic_library_name("Sample")
        .optional("scale_v2");
    winelib_bindgen::app().bindings("dll", &builder).write();
}
```

```rust
use win64::dll;

// On the Wine thread, with a trusted DLL matching the declared ABI:
let api = unsafe { dll::Sample::load(r"Z:\app\sample_provider.dll")? };
let value: i64 = unsafe { api.scale_v1(20, 3) };
let newer: Option<i64> = unsafe { api.scale_v2(20, 3) };
```

`dynamic_library_name` names the Rust type. All exports are selected unless `.filter()` / `.filters()` selects a subset. `load` uses `LoadLibraryW` and resolves symbols immediately. A missing required symbol fails the load. An optional symbol missing with `ERROR_PROC_NOT_FOUND` yields `None`; `has_scale_v2()` tests availability without calling it. Other loader errors are not treated as absent exports. The ordinary owner calls `FreeLibrary` on drop in a live Wine scope. Use trusted absolute Windows paths and a trusted dependency search path. Ensure that the DLL can be unloaded, including after partial initialization, and never outlive it with outstanding calls, callbacks, or borrowed data.

This experimental input accepts public named `#[repr(C)]` structs with at least one field, public type aliases, and an inline `exports` module containing individual `pub use super::Type as symbol;` declarations. Use fixed-width scalars, `usize`/`isize`, raw pointers, `core::ffi::c_void`, literal-length arrays in records, and `unsafe extern "system" fn` aliases. Pass records by pointer. `Option<CallbackAlias>` describes a nullable callback argument, not an optional export. Use `#[winelib::callback]` on native callback implementations. Keep helpers, conditional compilation, and macros outside the declaration file. The generator does not expand arbitrary Rust or resolve external types.

Use a separate builder and output path for system imports. `.abi(sample_abi::ABI).guest32()` emits all PE32 data layouts for an ELF64 consumer, with no callable imports. For cross-bitness calls use the paired mode below.

For PE32 applications register the same dynamic builder via
`app().bindings("sample", &builder).write()` and call
`win32::sample::Sample::load(path)` without a runtime argument. The optional export
policy is unchanged. See [the paired example](../hello-wow64/build.rs).

### Win32 layout-only bindings

```sh
cargo run --locked -p winelib-bindgen -- --guest32 --out target/guest.rs BLOB SYSTEMTIME
```

`.guest32()` has no dispatcher. Its numeric checks enforce representation, not
a running Wine process's user range. Do not call guest-written code addresses
as Rust function pointers. Use the paired application generator for calls.

### i386 data layout

Linux i686 gives `i64`, `u64` and `f64` four-byte alignment, while Win32 normally requires eight. For i386 only, the generator adds hidden, zero-length array fields to align these values in structures and unions. This also covers aliases and fixed arrays. Rust supplies the padding and applies the enclosing record's packing limit. The original fields keep their names and types; pointers to these values are still ordinary 32-bit pointers.

For affected structures, prefer `Default::default()` followed by field assignments, or `..Default::default()` in a struct literal. Exhaustive literals must also initialize the generated marker fields with `[]`.

### Keeping Unix and Windows symbols separate

For example, `windows::socket` has the ELF link name `__winelib_ws2_32$socket`, while Rust's Unix sockets still reference `socket`. The `__winelib_` prefix is reserved. The [link adapter](../cargo-winelib/src/link.rs) inspects the qualified undefined references in the Rust object, emits hidden direct-call thunks and a PE import directory directly in assembly alongside a minimal Wine console CRT, and defers ELF constructors until the Wine entry point runs. Wine still resolves the DLL imports at load time; there is no build-time Wine export-table check and no runtime symbol lookup in Rust.

This requires only a host C compiler plus GNU `ld` and `nm` (no Wine toolchain at build time). The adapter targets Wine's x86 and x86-64 Unix console entries and rejects references to the same export name from multiple DLLs rather than guessing which DLL should supply it.

## Experimental COM projection

Select named methods on native Winelib or WoW64. Both use the same WinMD
signatures and inheritance order. Native methods call the typed win64 or stdcall
vtable on the Wine thread. WoW64 dispatches by named PE32 SDK slots and uses
four-byte storage for interface outputs and reverse calls. MinGW checks named
PE32 slots and named by-value record members, including nested records. These
checks do not follow pointers or independently verify anonymous SDK members.

Owner projections require nonzero, distinct IIDs for the selected interfaces
and their ancestors. Use raw dispatch without `com_projection` for interfaces
without an IID. A method name that occurs in multiple inheritance levels is
ambiguous: select the declaring base table instead when possible. Unselected
hidden slots still contribute to layout. Complete reverse tables cannot contain
ambiguous slots.

Group each interface's calls and callbacks in `build.rs`. Supply the SDK header
explicitly: the Win32 metadata identifies the interface but not its MinGW header.

```rust,ignore
let mut b = winelib_bindgen::builder();
b.com("objectarray.h", "IObjectArray", |i| {
    i.s_ok(&["GetCount"]).raw(&["GetAt"]).implement()
});
winelib_bindgen::app().bindings("w", &b).write();
```

Import `win64::w` for Win64, `win32::w` for WoW64 or `api::w` inside
`#[winelib::for_abi(...)]`. With `use w::com::{Interface, IObjectArray}`,
`obj.cast::<IObjectArray>()?` returns an owner and `unsafe { array.GetCount()? }`
reads a `u32`. `GetAt` keeps its raw IID-dependent output. Omit `.implement()`
if Rust only calls the interface. The generator supplies the `IUnknown` ABI and
its three methods without importing `CoCreateInstance`. Select that function
separately if needed. Applications still initialize their own COM apartment.

`from_raw` adopts a reference, `from_borrowed` acquires one, `Clone` retains
and `Drop` releases. These are host-side, thread-bound owners, not ABI fields.
Keep the Wine scope, COM apartment, object implementation and DLL alive until
all owners are dropped. This is not windows-core or a cross-apartment marshaler.

### Typed calls and callbacks

Select only the methods your application uses. Both typed groups retain raw
calls. Neither group guesses what counts as success or who owns a result.

```rust,ignore
let mut b = winelib_bindgen::builder();
b.com("objectarray.h", "IObjectCollection", |i| {
    i.s_ok(&["GetCount", "AddFromArray"]).implement()
})
.com("oaidl.h", "IErrorInfo", |i| {
    i.s_ok_owned(&["GetDescription", "GetSource", "GetHelpFile"])
})
.com("objidl.h", "IStream", |i| i);
```

- `s_ok` asserts S_OK-only success. The generator infers status, one `u32`
  or `BOOL` output, or an in/out `BOOL` followed by a `DWORD` output.
- `s_ok_owned` additionally asserts transfer of one BSTR or interface reference
  on S_OK, with nothing to release on any other result.
- `|i| i` requests only an owner. Interface arguments and results such as
  `IObjectArray` in `AddFromArray` get owners automatically, but no additional
  forward methods. Select their calls explicitly if needed.
- `raw` keeps the ABI for buffers, IID-dependent results or other contracts.
  If WinMD omits pointer direction, use e.g. `i.typed(&[("ValidateDevice",
  winelib_bindgen::ComReturn::U32)])` after checking the SDK contract.

The lower-level `com_interface`, `com_projection`, `com_implement` and
`com_typed` remain available, including for callback-only typed slots.
Select interface dependencies of `com_typed` explicitly, even if a grouped
method also infers an owner for the same interface.

The binding checks the WinMD method **and** its vtable slot. An explicit
contract can supply an unspecified direction, but cannot silently turn an input
or in/out parameter into a pure output. A pointer alias such as `PULONG` does
not require a retval marker. Buffer, incomplete and reserved annotations are
not supported by these typed contracts. Use raw calls for those methods.

For an independently verified error in the final parameter's WinMD direction,
use `i.typed_output_override(method, kind, reason)` instead of `i.typed`
for that slot. Provide a nonempty explanation in the build script.
This only corrects a conflicting final direction to output; it does not waive
ABI, ownership or buffer requirements. A redundant override fails generation.
The caller must still verify ownership and that exactly S_OK delivers a value. `Status` returns `Result<()>`,
`U32` returns `Result<u32>` and `Bool` retains the 32-bit BOOL in `Result<i32>`.
`InOutBoolU32` takes `&mut i32`, committing changes only on S_OK, and returns
`Result<u32>`. Do not also list these slots as scalar shortcuts. Use raw calls
for buffers, other in/out patterns or APIs that transfer results on S_FALSE.

`unsafe { collection.AddFromArray(Some(&array))? }` borrows an interface
for one call. The matching trait method takes `Option<&IObjectArray>`; clone
to retain it. `Interface` returns one owned reference. A null interface on
S_OK is an error. `Bstr` returns an owning `com::BSTR`, not a target slot
or a NUL-terminated string. `as_wide()` borrows the exact
counted units, including interior zeroes. Null and allocated empty strings both
read as empty. Grouped BSTR calls add `SysStringLen` and `SysFreeString`;
implementations also add `SysAllocStringLen` to enable
`unsafe { com::BSTR::from_wide(units)? }`. The lower-level `com_typed` API
requires explicit filters for these functions.
Successful callbacks transfer the owner without an extra retain or free.
An input or result referring to the declaring interface keeps that identity
even when selected on a derived table. Failures
clear pure outputs; returning `Err(0)` produces E_UNEXPECTED. `InOutBoolU32`
requires distinct aligned slots: aliasing is rejected before either write.

### Implementing an interface

For the first `IObjectArray` example, `.implement()` generates this trait
contract for the application to implement:

```rust,ignore
use w::com::{self, Implement};
#[cfg(winelib_target = "wow64")]
type Slot = winelib::Ptr32<core::ffi::c_void>;
#[cfg(not(winelib_target = "wow64"))]
type Slot = *mut core::ffi::c_void;

#[winelib::implement(com::IObjectArray)]
struct Empty;

impl com::IObjectArray_Impl for Empty {
    fn GetCount(&self) -> com::Result<u32> {
        Ok(0)
    }
    unsafe fn GetAt(&self, _: u32, _: *const w::GUID, out: *mut Slot) -> i32 {
        if out.is_null() { return 0x80004003u32 as i32; }
        unsafe { *out = Slot::default() };
        0x80070057u32 as i32
    }
}
// On an initialized STA, before registering the object:
let object = unsafe { Empty.into_com()? };
let array = object.cast::<com::IObjectArray>()?;
```

The attribute lists one or more interfaces for a concrete struct. Qualify the
first interface with the projection module. Implement every method, including
inherited ones, on the struct itself. Only typed slots
get safe trait signatures and generated output handling. All other methods
use raw unsafe signatures; the implementation is responsible for validation,
output initialization and SDK-specific status codes. For a conditional interface set,
use `com::Builder::new(value)?`, `builder.add::<com::IFoo>()?`, then
`unsafe { builder.build()? }`. No interface can be added after publication.
Repeated registrations and overlapping ancestry are rejected. The first face
is the canonical IUnknown; all faces share a count and survive until the final
Release, including after dropping the initial `ComObject`. A method retains its
implementation during reentry. Callbacks must not unwind or leave the creating
STA. No aggregation, general COM server registration or cross-thread use.

## Developer tools

`cargo winelib new NAME [--abi win64|win32|arm64|wow64|dual] [--memory POLICY] [--single-file] [--template NAME]`
creates a standalone package and refuses existing destinations. `new --list`
lists native, single-file, wow64, dual and the Win64 examples `dll`, `callback`
and `com`. The examples cover a shared provider contract, a thread timer and
COM stream/owner calls. `new` stores the ABI and requested options in
`[package.metadata.winelib]`; subsequent commands need not repeat them.
The Linux x86-64 native DLL sample needs a sidecar directory and a manual
copy step. Follow its generated README to build and stage the provider.

```sh
cargo winelib new demo --abi dual
cd demo
# For this source tree, switch to the local dependencies in Quick start first.
cargo fetch
cargo check
cargo winelib doctor --build-only
cargo winelib doctor --runtime-only --json
cargo winelib build --release --optimize-size
cargo winelib size target/winelib/dual/release/demo/app
```

Doctor uses frozen Cargo metadata for project checks. Its tool and Wine probes
do not compile the application, run build scripts or initialize a Wine prefix.
A successful probe is not proof that a project links or runs.

`--optimize-size` selects `opt-level="z"`, fat LTO and one codegen unit for
release builds. It does not override panic handling or strip the finished image.
Expect slower compilation; measure your own application. `size` accepts files or
directories and reports file lengths and recognized ELF, Mach-O and PE sections.
Sections marked `nobits` have logical size but no corresponding file payload.

```sh
cargo winelib inspect vendor.dll --json
cargo winelib inspect diff vendor32.dll vendor64.dll
cargo winelib inspect check-abi vendor.dll src/contract.rs --optional scale_v2
cargo winelib inspect skeleton vendor.dll
```

Inspection does not load the DLL. It reports exports, eager and delay-load
imports, stdcall name decoration, large-address awareness and fixed file/product
versions when available. Restrict the report with `--imports` or `--exports`.
`diff` compares architecture, DLL name, exports and both kinds of imports; it
does not compare bytes or resource versions. Differences are not errors. `check-abi` takes the actual Rust source containing the public
`exports` module, not an `include!` wrapper. It checks names only; repeat
`--optional NAME` for optional contract exports. A forwarded name counts as
present. Neither the target DLL nor the calling convention is verified. Fill in
real signatures from the vendor contract before using skeleton output.

### Low-address allocator statistics

Set `WINELIB_MEMORY_STATS=1` before `cargo winelib run` to collect counts from
low allocator initialization and print one report when the application returns.
For a region of interest, start `winelib::wow64::MemoryScope::start()` and call
`finish()` on the scope. Native low31/low32 builds expose these types through
`winelib::native`. `MemoryStats::snapshot()` also enables collection. Snapshots
are process-wide and not transactional; compare them with workers quiescent.
Late activation can yield negative live deltas for pre-existing allocations.
The peak tracks live payload, not temporary copies during realloc. This is not
process RSS or a leak detector: it excludes host System allocations, Wine's own
heap and guarded stacks. Live mappings can include quarantined failed releases.
`release_failures` includes all low VM releases, even stack and pool cleanup.
`discarded_mapping_bytes` counts rejected or redundant views whose release failed.

Use `WINELIB_MEMORY_STATS=trace` for a bounded live-object report with addresses,
allocation kind and payload bytes. The fixed table has 2048 slots, probes at most
32 per allocation and reports how many insertions it dropped. This does not
capture call stacks or infer which address ranges the OS could still allocate.
Enable only while debugging; the output contains process addresses.

## Testing a Wine application

Use `cargo winelib test` for library unit tests that need a live Wine thread.
Keep the normal `#[winelib::main]` entry; the test build substitutes the test
runner for its body, so application initialization is **not** performed.

```rust,ignore
#[cfg(test)]
mod wine_tests {
    #[winelib::test]
    fn startup() -> winelib::Result<()> {
        assert!(winelib::thread::active());
        assert_ne!(winelib::startup_thread_id(), 0);
        Ok(())
    }
}
```

```sh
cargo winelib test --list
cargo winelib test startup
cargo winelib test --abi dual --backend all
cargo winelib test --abi dual --backend wow64 --ignored
```

The CLI passes `cfg(test)` and `cfg(winelib_test)` to the application library,
not its dependencies. Use regular dependencies, not dev-dependencies, for these
cases. Ordinary `#[test]` functions still belong to `cargo test`. Put `#[ignore]`
after `#[winelib::test]` for ignored cases. Filtering uses a substring of the
module-qualified name; `--exact` requires a full match. Repeat `--skip PATTERN`
to exclude matching names. `--include-ignored` runs both normal and ignored
cases. Output is always uncaptured. Tests run serially in the same process by
default. Dual defaults to Win64. Each backend gets a separate isolated run.
Use `--timeout SECONDS` (1–3600) to override the application timeout per run.

`--isolate` discovers cases first and starts a new Wine prefix per case. This
costs a Wine boot per case but keeps one abort from stopping unrelated tests.
`--test-threads N` (1–16) with N greater than one implies isolation and runs
batches of up to N processes, each still on its own Wine startup thread.
Failures propagate to the CLI. `#[should_panic]` is unsupported.

For a separate Wine integration package, use `cargo winelib test --test NAME`.
This selects `tests/NAME/Cargo.toml` next to the supplied application manifest.
Give it its own `[lib]`, `#[winelib::main]`, bindings and dependencies, following
[cargo-winelib/tests/dual](../cargo-winelib/tests/dual/). It may either be a
workspace member or declare its own `[workspace]`. Ordinary `tests/*.rs` files
are not Winelib packages; run those with `cargo test`.

## Boundaries

- See [validation results](wow64-memory-validation.md) for the tested Debian 13 x86-64 configurations, including the same application binaries on WineHQ 10.0, 11.0 and Staging 12.0-rc3. This is not a guarantee for other Wine builds, architectures or Windows hardware.
- The bindings are raw and unsafe. The i386 field alignment adjustment does not change standalone scalar alignment or how Rust passes and returns aggregates by value. Verify unfamiliar layouts and calling conventions before use.
- This is a Wine-launched host program (ELF on Linux, Mach-O on macOS), not a way to `dlopen` arbitrary PE DLLs from an ordinary Linux or macOS process. Wine owns runtime startup; Rust's usual executable entry is not used.
- Use Wine-initialized threads for Windows calls. Linux worker threads are not automatically Windows threads. Application calls require a live scope; raw standalone bindings cannot enforce this restriction. Do not unwind across the ABI or transfer Rust-owned objects between independent runtimes.
- The metadata does not describe arbitrary third-party exports. A successful generation is not a guarantee that a function is available or correctly implemented by Wine. Full COM projections and safe lifetime wrappers are out of scope.
- The linking helper currently handles a single application per invocation and a small fixed set of native linker libraries. Avoid concurrent builds of the same output. No publishing or deployment is performed.
