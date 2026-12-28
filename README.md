# winelib-rs

Build a Linux x86-64 Rust static library as a Winelib application. Keep the Linux Rust target and use a small set of Win32 imports on the Wine entry thread. **Experimental**, not a general Windows compatibility layer or a safe wrapper for arbitrary DLLs.

## Quick start

You need a Linux x86-64 GNU system with Rust 1.93 or later, Cargo, GNU binutils, a C linker, Wine and a matching `winegcc` installation with Wine's Unix import libraries. The optional `run` command also expects Bash, coreutils, iproute2, bubblewrap, an available UTF-8 locale and permission to create unprivileged namespaces. The runner targets a merged-/usr layout with Wine under `/usr` or `/opt/wine-staging`.

From this repository, using a trusted checkout:

```sh
cargo build --locked --workspace
export PATH="$PWD/target/debug:$PATH"
cargo winelib build --manifest-path hello-wine/Cargo.toml --release --frozen
cargo winelib run --manifest-path hello-wine/Cargo.toml --release --frozen
```

The example prints a Linux process ID, a Windows thread ID and the year returned by `GetSystemTime`. The `run` command starts a disposable Wine prefix with no external network or desktop access. It never falls back to your usual prefix. The runner has a short timeout and is intended for headless smoke tests only. The **build** runs outside that sandbox. Do not build untrusted code.

## Using it from another package

Start with [hello-wine](hello-wine/). Use a `staticlib` target and a text file listing one Win32 function name per line:

```toml
[lib]
crate-type = ["staticlib"]

[package.metadata.winelib]
apis = "apis.txt"
```

Include the generated bindings with `include!(env!("WINELIB_BINDINGS"));` in a private module. Export a SysV `main` for the Wine CRT, as in the [example source](hello-wine/src/lib.rs). Cargo dependency resolution for the application is offline by default. Fetch any external dependencies beforehand. `--frozen` also requires an up-to-date lockfile. Specify the package manifest, not a virtual workspace manifest.

The [Cargo subcommand](cargo-winelib/src/main.rs) reads Cargo metadata, calls the generator in-process, builds the Linux archive, extracts the `main` entry and its dependencies into a relocatable object with `ld -r`, and invokes `winegcc`. The resulting launcher and `.exe.so` live together under the target directory in `winelib/<profile>/<crate>/app/`. The generator and smoke runner are included in `cargo-winelib`; there is no separate script to install.

For standalone generation:

```sh
cargo run --locked -p winelib-bindgen -- hello-wine/apis.txt target/example-bindings
```

The generator uses Microsoft's `windows-bindgen` and its bundled metadata. The output directory contains the original `raw.rs`, adapted `winelib.rs` and a diagnostic list of libraries in `imports.txt`. **Do not pass that list to the final linker.** Win32 `extern "system"` is not the Windows x64 calling convention for a Linux Rust target. The adapter rewrites imports and function pointer types, including callbacks, to `extern "win64"`. The DLL names come from the metadata. Renamed imports, ordinals, variadic functions and unfamiliar import forms are rejected rather than guessed.

### Keeping Unix and Windows symbols separate

For example, `windows::socket` has the ELF link name `__winelib_ws2_32$socket`, while Rust's Unix sockets still reference `socket`. The `__winelib_` prefix is reserved. The [link adapter](cargo-winelib/src/link.rs) uses `winegcc --winebuild` to scan only the qualified references in the Rust object and Wine's own startup code. It extracts imports from the matching Unix archives next to `libwinecrt0.a`, then renames the generated ELF thunks without changing the Windows import table. Wine still loads the DLLs at startup; there is no runtime symbol lookup in Rust.

This requires matching `winegcc` and `winebuild` tools on `PATH` (or `WINEBUILD` for the latter), plus GNU `ld`, `nm` and `objcopy`. The adapter targets Wine's x86-64 Unix console CRT and rejects references to the same export name from multiple DLLs rather than guessing which DLL should supply it.

## Boundaries

- Tested on Debian 13 x86-64, Rust 1.94.1, GNU ld 2.44 and Wine Staging 12.0-rc3. The bindings are raw, platform-specific and unsafe. No 32-bit, ARM or other Wine version is certified.
- This is a Wine-launched ELF program, not a way to `dlopen` arbitrary PE DLLs from an ordinary Linux process. Wine owns runtime startup; Rust's usual executable entry is not used.
- Use Wine-initialized threads for Windows calls. Linux worker threads are not automatically Windows threads. The type system does not enforce this restriction. Do not unwind across the ABI or transfer Rust-owned objects between independent runtimes.
- The metadata does not describe arbitrary third-party exports. A successful generation is not a guarantee that a function is available or correctly implemented by Wine. Full COM projections and safe lifetime wrappers are out of scope.
- The linking helper currently handles a single application per invocation and a small fixed set of native linker libraries. Avoid concurrent builds of the same output. No publishing or deployment is performed.

## Checks

```sh
cargo fmt --all --check
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

The default tests do not run Wine. On a host meeting the `run` requirements, run the smoke example above and the isolated socket regression separately:

```sh
cargo test --locked -p cargo-winelib --test imports -- --ignored
```

The regression exercises `UnixDatagram` and Winsock `socket` in the same process before and after `WSAStartup`, without sending any network traffic.
