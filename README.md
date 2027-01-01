# winelib-rs

Call Windows APIs and DLLs from Rust under Wine on Linux (x86-64, AArch64, i686)
and macOS (x86-64). Use native Winelib for matching-architecture Win64 or Win32,
paired bridges for WoW64 PE32 and PE64 (including macOS x86-64 and Linux ARM64),
or `--target dual` (Linux x86-64/AArch64) to select the Windows ABI at runtime
before Wine loads.

**Experimental.** Wine starts the application. Bindings are unsafe: the caller
must uphold the Windows ABI, thread affinity and pointer lifetimes.

## Try the examples

From a trusted checkout on Linux x86-64 GNU with Rust 1.93 or later and a C
linker, check both examples without Wine:

```sh
cargo check --locked --manifest-path hello-wine/Cargo.toml
(cd hello-wow64 && cargo check --locked)
```

Install a C compiler and GNU binutils to build [hello-wine] (no Wine
installation is required at build time). It reads Windows system time and prints
the Windows thread ID on two Wine threads.

```sh
cargo build --locked -p cargo-winelib
export PATH="$PWD/target/debug:$PATH"
cargo winelib build --manifest-path hello-wine/Cargo.toml --release --frozen
```

[hello-wow64] also exercises PE32 callbacks and low-address buffers. It needs
`i686-w64-mingw32-gcc` to link and a Wine runtime with new WoW64 to run. See the
[application guide] for setup, dual/macOS/ARM64 targets and isolated runs.

## Developer tools in 0.4.0

- `cargo winelib new demo --target dual` creates a standalone application.
  Use `cargo winelib new --list` to see the DLL, callback and COM examples.
- `cargo winelib doctor` checks the project, build tools and Wine installation.
- `cargo winelib inspect vendor.dll` reads imports, exports and version metadata
  without loading the image. Use `inspect --help` for ABI checks and comparisons.
- `cargo winelib test --target dual --all-backends` runs `#[winelib::test]`
  cases on the Wine startup thread. `--isolate` gives each case its own prefix.
- `cargo winelib build --release --optimize-size` enables size-oriented LTO.
  Measure the resulting bundle with `cargo winelib size PATH`.
- Set `WINELIB_MEMORY_STATS=1` for low-address allocator counters or `trace`
  for a bounded list of live allocations. See the [application guide] for scope.

## Use in your project

Install the CLI with `cargo install cargo-winelib --version 0.4.0 --locked`.
Add `winelib` as a dependency and `winelib-bindgen` as a build dependency.

- [Runtime and application setup](https://docs.rs/winelib/0.4.0/winelib/)
- [Binding generator](https://docs.rs/winelib-bindgen/0.4.0/winelib_bindgen/)
- [Testing and validation](https://github.com/xdqi/winelib-rs/blob/v0.4.0/docs/testing.md)

## License

`cargo-winelib`, `winelib-bindgen` and `winelib-macros` are [MIT](https://github.com/xdqi/winelib-rs/blob/v0.4.0/LICENSE-MIT) tools.
Only the [Wine runtime code](https://github.com/xdqi/winelib-rs/blob/v0.4.0/LICENSE), including the runtime parts emitted by the tools,
uses `LGPL-2.1-or-later WITH GCC-exception-2.0`. The [linking exception](https://github.com/xdqi/winelib-rs/blob/v0.4.0/LINKING-EXCEPTION)
lets you distribute linked applications under your own terms. Third-party
licenses still apply.

[hello-wine]: https://github.com/xdqi/winelib-rs/tree/v0.4.0/hello-wine
[hello-wow64]: https://github.com/xdqi/winelib-rs/tree/v0.4.0/hello-wow64
[application guide]: https://github.com/xdqi/winelib-rs/blob/v0.4.0/docs/guide.md
