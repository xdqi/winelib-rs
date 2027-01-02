# Generic COM projection validation — 2026-12-30

Baseline `daa8f87` (single-ELF support), COM series rebased through `5eb1cee`,
Automation and runtime matrix through `8e752ed`. Debian 13.8 x86-64, Linux
7.3.8+deb13-amd64, windows-bindgen 0.104.0, windows-metadata 0.102.0, i686
MinGW GCC 14-win32, Wine Staging 12.0-rc3 and bubblewrap 0.12.0. All builds
used local dependencies. The earlier two-backend run is recorded separately.

## Offline checks

Run `cargo test --frozen -p winelib-bindgen --lib --test com -- --include-ignored`.
After the rebase, the [COM suite](../winelib-bindgen/tests/com.rs) and the
application suite passed including MinGW controls on Cargo 1.101.0 and on
Cargo 1.93.0 with `CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu`. The latter
used the same x64 Linux host, not an i386 offline callback driver. The shared
fixture (`cd6a16e`) reads Cargo's reported runtime, library and proc-macro
artifacts rather than assuming a `debug/deps` layout.

- `IVssWMDependency` and `IVssWMFiledesc` both have placeholder zero IIDs in
  this projection. Before the fix an object implementing only the former
  answered a cast to the latter. Owner generation now fails before publication.
  Synthetic metadata covers collisions and unselected ancestors.
- Selecting only `Release` on `ID2D1DeviceContext` compiled on native x64;
  selecting the hidden `DrawBitmap` or a complete reverse table was rejected.
  The `IUri::IsEqual` input generated as `Option<&IUri>` on all three targets.
- MinGW accepted the correct PE32 layout and independently rejected a wrong
  inherited slot, a wrong outer field and a wrong nested field. No assertion
  for an anonymous member or a pointer's referent is implied.
- The x64 callback fixture stubs Wine thread entry. Reentrant final release
  kept the implementation alive through the callback; host unwinding released
  outstanding owners. A separate process rejected a callback on another
  thread. The latter is not a Wine threading or marshaling test.

### Offline Win32 metadata audit

Run `cargo test --frozen -p winelib-bindgen --lib full_sdk -- --ignored --nocapture`
for the [SDK scan](../winelib-bindgen/src/com/sdk.rs) alone. This checks the
embedded windows-default 0.103.0 metadata against windows-bindgen 0.104.0,
not installed headers. It generates both projections in bounded batches.

- 4,341 interface rows yield 4,340 names: both architecture rows for
  `IViewObject` must agree on logical layout, not necessarily ABI types.
  19 rows lack GUIDs. 1,231 overrides across 180 interfaces retain their
  inherited slots and owners.
- The scan compares sys IID constants and table order, including `IUnknown`,
  and checks flattened owners for 4,262 ordinary derived COM interfaces.
  The 32 `IInspectable`-family interfaces are not flattened: the intrinsic
  has only a sys table. The 45 native interfaces outside the `IUnknown` tree
  have no sys IID constants and are not COM selections. WinRT-only dependencies
  are classified separately and excluded from Win32 comparisons.
- Counts of renamed fields, raw identifiers and private `usize` placeholders
  include repeated dependencies. A matching projected slot does not promise
  a usable C identifier, a supported typed signature or a callable wrapper.
  The PE32 checks for `IDebugSystemObjects2.GetNumberThreads`, raw
  `IVssWMDependency.Release` and `IViewObject.Unfreeze` inspect generated
  offsets, not execution or target-specific SDK compilation.

## Runtime checks

The [CLI tests](../cargo-winelib/tests/com.rs) run the same [application](../cargo-winelib/tests/com/)
in conventional and single-ELF packages. Run all rows with one suitably equipped
toolchain, or split the commands by available Linux targets as in this run:

```sh
# Rust/Cargo 1.101.0, x86_64 Linux std
cargo test --frozen -p cargo-winelib --test com -- --ignored --nocapture --test-threads=2 --skip native_i386
# Rust/Cargo 1.93.0, i686 Linux std, multilib and i386 Unix Wine
cargo test --frozen -p cargo-winelib --test com -- --ignored --nocapture --exact native_i386
```

Each row started with an empty Cargo target directory. The conventional
release build ran first; `--single-elf` reused the row's build cache. Each of
16 launches used its own disposable tmpfs Wine prefix and private server,
with the application mounted read-only and no external network or desktop.
The runner required application success and a clean server wait. Every single
package contained only one executable `.dll` with ELF class 32 for native
i386 and 64 otherwise. Conventional native packages used the corresponding
`.exe.so`; conventional WoW64 used the PE32 launcher or the constrained
`launch` entry with both bridge halves rebuilt.

| Backend | Memory | PE32 LAA | Interface slot | Conventional | Single ELF |
| --- | --- | --- | --- | --- | --- |
| i386 | native | — | 4 bytes | pass | pass |
| x86_64 | native | — | 8 bytes | pass | pass |
| x86_64 | low31 | — | 8 bytes | pass | pass |
| x86_64 | low32 | — | 8 bytes | pass | pass |
| wow64 | mixed | off | 4 bytes | pass | pass |
| wow64 | mixed | on | 4 bytes | pass | pass |
| wow64 | low31 | off | 4 bytes | pass | pass |
| wow64 | low32 | on | 4 bytes | pass | pass |

Each invocation ran two independent STAs serially, one on startup and one on a
joined Wine worker. Each STA exposed an `IObjectCollection` and `IPersist` on
one Rust object, checked inherited `IObjectArray` access and canonical
`IUnknown` identity, and rejected duplicate and overlapping registrations.
Sixteen `AddFromArray` calls reentered `GetCount` before returning `E_NOTIMPL`.
`GetAt(1)` cleared a non-null sentinel on failure; `GetAt(0)` returned a live
interface to the same Wine memory stream. `Write` reported four bytes. The
secondary face survived the root and the last release destroyed the object
exactly once. In constrained modes both STAs also checked sample addresses
for the image, application stack, Rust implementation and both published
faces against the selected ceiling. The ceiling does not apply to arbitrary
foreign allocations on native x64.

The [Automation control](../cargo-winelib/tests/com/src/automation.rs) returned
three BSTRs from a separate `IErrorInfo` on each STA. After releasing the
producer, the four UTF-16 units `[0x41, 0, 0xd83d, 0xde03]` survived intact
and `SysStringByteLen` reported eight bytes. The allocated empty string
was non-null and freed explicitly; the null BSTR was empty. The description
was released by the generated owner. These calls used real `oleaut32`;
exact allocation/free counts were checked only with the offline stub.

These checks do not establish concurrent apartment behavior, marshaling,
native Windows compatibility, or operation on other Wine releases.

## Earlier baseline

Before rebasing, `3ee89b8` with the original COM fixture through `d1be99a`
used Rust/Cargo 1.94.1. Conventional x86_64/native and wow64/mixed runs
passed the two-STA stream and collection checks in the CLI sandbox. Separate
cached release rebuilds with private disk-backed prefixes also returned zero
for the application and server wait on both backends. That evidence did not
cover i386 execution, real Automation strings or single-ELF packaging.
