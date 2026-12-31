# winelib-rs

Call Windows APIs and DLLs from Rust on Linux. Use native Winelib for Win64
or Win32, or call 32-bit DLLs from a 64-bit Rust application through WoW64
without a 32-bit Linux userspace.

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
[application guide] for setup and isolated runs.

## Use in your project

Install the CLI with `cargo install cargo-winelib --version 0.2.0 --locked`.
Add `winelib` as a dependency and `winelib-bindgen` as a build dependency.

- [Runtime and application setup](https://docs.rs/winelib/0.2.0/winelib/)
- [Binding generator](https://docs.rs/winelib-bindgen/0.2.0/winelib_bindgen/)
- [Testing and validation](https://github.com/xdqi/winelib-rs/blob/v0.2.0/docs/testing.md)

## License

`cargo-winelib`, `winelib-bindgen` and `winelib-macros` are [MIT](https://github.com/xdqi/winelib-rs/blob/v0.2.0/LICENSE-MIT) tools.
Only the [Wine runtime code](https://github.com/xdqi/winelib-rs/blob/v0.2.0/LICENSE), including the runtime parts emitted by the tools,
uses `LGPL-2.1-or-later WITH GCC-exception-2.0`. The [linking exception](https://github.com/xdqi/winelib-rs/blob/v0.2.0/LINKING-EXCEPTION)
lets you distribute linked applications under your own terms. Third-party
licenses still apply.

[hello-wine]: https://github.com/xdqi/winelib-rs/tree/v0.2.0/hello-wine
[hello-wow64]: https://github.com/xdqi/winelib-rs/tree/v0.2.0/hello-wow64
[application guide]: https://github.com/xdqi/winelib-rs/blob/v0.2.0/docs/guide.md
