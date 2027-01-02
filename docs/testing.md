# Testing winelib-rs

Run these commands from a trusted checkout. See the [application guide](guide.md#quick-start) for build and runner prerequisites.

## Developer tools and test runner

```sh
cargo test --offline --locked -p cargo-winelib --test wine_unit -- --ignored
cargo build --offline --locked -p cargo-winelib
bash cargo-winelib/tests/tool_matrix.sh /path/to/wine10 /path/to/wine11 /path/to/wine12
```

The second check requires Linux x86-64, the i686 Linux standard library and
multilib toolchain, MinGW, and installed Wine roots supporting both i386 Unix
and new WoW64. Use absolute roots. Set `WINELIB_CLI` for a non-default CLI
location. The script builds optimized release test applications in a disposable
Cargo target directory, then runs the same files under each runtime, verifying
checksums after every pair of isolated runs. It tests native i386 and both dual
backends (sidecar and single ELF). The app assertions check Wine thread identity
or the selected backend. This is not an ARM64, macOS or Windows hardware test.

On Apple Silicon with Rosetta and the x86-64 Rust standard library installed,
set the Cargo target for nested builds as well as the outer test command:

```sh
export CARGO_BUILD_TARGET=x86_64-apple-darwin
cargo test --locked --workspace --all-features
cargo test --locked -p cargo-winelib --test dual -- dual_bundle_mixed_laa dual_single_elf_mixed_laa --ignored --test-threads=1
```

## Documentation and packaging

```sh
RUSTDOCFLAGS='-D warnings -D missing-docs' cargo doc --locked --workspace --all-features --no-deps
WINELIB_TARGET=wow64 RUSTDOCFLAGS='-D warnings -D missing-docs' cargo doc --locked -p winelib --features wow64 --no-deps --target-dir target/docs-wow64
cargo package --locked --workspace
cargo publish --locked --workspace --dry-run
```

The combined reference shows WoW64 on x86-64, but the normal build still
selects one backend. Run both test commands below to cover the matching
doctests. Multi-file examples using generated modules need a Cargo application.

Package from a clean Linux checkout with symlinks preserved. Check that
`LICENSE`, `LICENSE-MIT`, `LICENSE-LGPL-2.1`, `LINKING-EXCEPTION` and the
shared sources are regular files in every archive, identical to the checkout.
In the normalized manifests, expect `LGPL-2.1-or-later WITH GCC-exception-2.0`
for `winelib` and `MIT` for the three build tools. Each tool also supplies
Wine runtime code, so check the scope in `LICENSE` when changing templates.
The CLI and generator integration suites and the runtime's cross-package
contracts test need the checkout. A dry run does not reserve names or upload crates.

## Checks

`cargo test --frozen -p cargo-winelib --test single_elf -- --ignored --test-threads=2`
exercises the optional direct executables in fresh prefixes, including the real
WoW64 provider, callback rounds and a rebuild without that DLL. Use
`--skip native_i386` after `--` if i686 Linux Rust std is unavailable.

```sh
cargo fmt --all --check
cargo test --locked --workspace --all-features
WINELIB_TARGET=wow64 cargo test --locked -p winelib --features wow64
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

The default tests do not run Wine. On a host meeting the `run` requirements, run the [smoke example](guide.md#from-a-source-checkout) and the isolated socket regression separately:

```sh
cargo test --locked -p cargo-winelib --test imports -- --ignored --exact unix_and_winsock_share_a_process
# With 32-bit prerequisites installed, run both architectures:
cargo test --locked -p cargo-winelib --test imports -- --ignored
```

The regression checks pointer width, a Windows callback, `GetWindowLongPtrW`, and `UnixDatagram` alongside Winsock `socket` before and after `WSAStartup`, without sending any network traffic.

### Custom DLL integration

`cargo test --locked -p cargo-winelib --test dll -- --ignored` builds the [sample provider](../cargo-winelib/tests/dll/provider/) as a Windows GNU DLL and the caller as a Linux Winelib application. This requires the corresponding Windows GNU Rust targets and MinGW linkers in addition to the native runner prerequisites. Select `native_x64` or `native_i386` after `--ignored` for just one architecture. The x64 fixture switches one build cache between `native`, `low31` and `low32`; i386 uses `native`. Each run uses an isolated prefix and checks required and optional exports, a wide return value, nested callbacks on two Wine threads, last-error preservation and module release.

### WoW64 integration

`cargo test --locked -p cargo-winelib --test wow64_runtime -- --ignored --test-threads=2` runs the CLI against fresh application builds. The ordinary and large-address-aware cases need the Windows i686 Rust target for the provider. `system_only_preserves_application_exit_code` needs no Windows Rust target.

### COM verification

Run `cargo test --frozen -p winelib-bindgen --test com -- --include-ignored`
for offline projections, native callback controls and MinGW SDK assertions.
The offline callback fixture stubs the Wine thread entry. It also tests
host-side unwinding and a wrong-thread callback in a separate process.

`cargo test --frozen -p cargo-winelib --test com -- --ignored --test-threads=2`
runs the [same application](../cargo-winelib/tests/com/) with conventional and
single-ELF packaging across the 8 Linux x86-64/i386/WoW64 backend and memory
combinations (it does not include `aarch64` or `dual` rows). Each
launch uses a fresh disposable CLI sandbox. Add `--skip native_i386` after
`--` if the active toolchain lacks i686 Linux std or the host lacks multilib
or i386 Unix Wine. Use `--exact native_i386` with the appropriate toolchain
for that row. See the [validation matrix](com-validation.md) for details.

### Dual-target integration

`cargo test --locked -p cargo-winelib --test dual -- --ignored --test-threads=2`
exercises `--abi dual` in both default `app/` bundles and `--single-file`
binaries across `mixed` (LAA on/off), `low31` and `low32`. The full suite
requires new WoW64, MinGW, Windows x86-64 and i686 Rust targets, OpenSSL
development headers (for `low31`/`low32`), and the isolated Linux runner.
Offline selection and 3-way Linux ARM64 dual fixture checks run as part of the
default `cargo test --locked -p cargo-winelib` suite.

On two successive STAs (startup and a joined worker), the fixture checks
canonical IUnknown identity, inherited slots, overlapping registration
rejection, synchronous reentry, failed outputs, a four-byte write to a Wine
memory stream and final destruction of a two-face Rust collection. A separate
Rust `IErrorInfo` transfers counted BSTRs allocated by Wine's `oleaut32`.
This is in-process COM, not apartment marshaling.

### Experimental WoW64 round trip

This [paired release test](../cargo-winelib/tests/wow64_gates.rs) is separate from `cargo winelib --abi win32`. It runs a **PE32** executable and builtin DLL paired with an **ELF64** Rust library under new WoW64. It does not build an ELF32 application or require an i686 Linux Rust target.

The script uses the same `wow64_app()` generator, packager, allocator and static callbacks as a downstream application. If the locked dependencies are not cached, run `cargo fetch --locked` from the workspace root first.

```sh
bash cargo-winelib/tests/wow64/run.sh
```

In addition to the isolated runner prerequisites, building uses a host C compiler, GNU binutils and `i686-w64-mingw32-gcc` (no `winegcc`, `winebuild` or `libwinecrt0.a`). Running requires a Wine runtime with `x86_64-unix/ntdll.so` and `i386-windows` PE modules, resolved at runtime via `WINE_LIBDIR` > `WINELIB_WINE_ROOT` > `WINELOADER` or automatic `PATH` / `/opt/wine-{devel,staging,stable}` / system discovery. The runner uses `WINEARCH=wow64` (or `WINEARCH=win64` on Wine 10). The bridge uses private interfaces present in Wine 10.0, but the test has only been run on Wine Staging 12.0-rc3 on Debian 13 x86-64.

The PE32 DLL enters [Rust](../cargo-winelib/tests/wow64/app.rs) once through Wine's Unix call table. Rust owns the loop and exit code. It uses a guarded 8 MiB [application stack](../winelib/src/wow64/stack.rs) on the same thread, switching back to the suspended Wine stack for `KeUserModeCallback`. Rust calls `MulDiv`, `FileTimeToSystemTime` and `SystemTimeToFileTime` via the generated dispatcher. A separate application callback then re-enters Rust below the suspended application frames and returns through `NtCallbackReturn`. The test checks thread IDs, results and two simultaneously live 2 MiB stack frames over 64 round trips. `cargo test -p cargo-winelib --test wow64_stack` exercises the stack switch alone without Wine.

An [independent MinGW DLL](../cargo-winelib/tests/wow64/gates/provider.c) writes
through a four-byte pointer slot and swaps callback entries. The release test
also checks retirement while another Wine thread is inside a callback,
late TLS destruction and both PE32 address policies. A test-only linker wrapper
can discard a completed reply or change a packet TID. There is no alternative
application transport or allocator for these tests.

#### Optional custom PE32 DLL test

```sh
rustup target add i686-pc-windows-gnu
bash cargo-winelib/tests/wow64/run.sh --dll
```

This also runs the [Rust provider](../cargo-winelib/tests/dll/) under both
address policies. The application shares a binding across Wine threads,
uses static callbacks for nested calls and checks wide and optional results.
Additional subprocesses verify startup failure, callback termination and
join behavior. Neither the default nor the mixed probe needs a Windows Rust target.

#### Optional mixed PE64 and PE32 test

```sh
cargo test --locked -p cargo-winelib --test wow64_mixed
WINE_SOURCE=/path/to/wine-12.0-rc3 bash cargo-winelib/tests/wow64/run.sh --mixed
```

The first command tests the version policy and COFF reader without Wine. The second also requires `x86_64-w64-mingw32-gcc`, the Wine i386 `libntdll.a` import library, and a trusted **Wine 12.0-rc3 source tree** at build time. The script checks the revision of `dlls/ntdll/tests/wow64.c` and uses a temporary copy of its x86 test harness with a local calling convention correction. It does not edit Wine, replace system DLLs or change your usual prefix. The default probe needs none of these extras.

The [mixed probe](../cargo-winelib/tests/wow64/mixed/) keeps the ELF64 Rust loop in control. Its PE32 test DLL forwards an operation to the test launcher, which enters Win64 to initialize locale support once, then calls two PE64 samples (kernel32 only and the default MinGW CRT). Each writes a time value that PE32 converts at the same address. Both normal and large-address-aware runs check 64 calls per DLL, thread identity, locale results and the original round trips.

Use only a trusted, matching Wine installation. The probe reads the mapped PE64 ntdll via `/proc/self/maps` and requires named COFF function symbols, not just the export table. Wine 10 and 11 through 11.17 need separate `actctx_init` and `locale_init` calls; from 11.18 the latter includes the former. The UI language query changed separately in 11.17. Unknown versions, mismatched exports or missing required symbols stop the mixed probe; there is no disassembly fallback. These are private, build-dependent interfaces: version checks cannot detect arbitrary downstream backports. Only Wine Staging 12.0-rc3 on Debian 13 x86-64 has been exercised end to end. The launcher does not support calling PE32 back from inside the native test entry.
