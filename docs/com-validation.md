# Generic COM projection validation — 2026-12-30

Baseline `3ee89b8`, generic COM implementation and fixtures through `d1be99a`.
Debian 13.8 x86-64, Linux 7.3.8+deb13-amd64, Rust/Cargo 1.94.1,
windows-bindgen 0.104.0, windows-metadata 0.102.0, i686 MinGW GCC 14-win32,
Wine Staging 12.0-rc3 and bubblewrap 0.12.0. All builds used local dependencies.

## Offline checks

Run `cargo test --frozen -p winelib-bindgen --lib --test com -- --include-ignored`.
The [COM suite](../winelib-bindgen/tests/com.rs) also passed with
`CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu` in a separate empty target directory.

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

## Runtime checks

Run `cargo test --frozen -p cargo-winelib --test com -- --ignored --test-threads=2`.
The [CLI tests](../cargo-winelib/tests/com.rs) used fresh release build directories
and disposable tmpfs prefixes. A separate run of the same [application](../cargo-winelib/tests/com/)
used cached release rebuilds with private disk-backed prefixes, home, temporary
and runtime directories. Each sandbox mounted the application read-only without
external network or desktop access. No external COM server was installed.

| Backend | Application | Interface slot | CLI | Disk application / server wait |
| --- | --- | --- | --- | --- |
| x86_64 / native | ELF64 Winelib | 8 bytes | pass | 0 / 0 |
| wow64 / mixed | PE32 launcher and bridge DLL, ELF64 bridge | 4 bytes | pass | 0 / 0 |

Each invocation ran two independent STAs serially, one on startup and one on a
joined Wine worker. Each STA exposed an `IObjectCollection` and `IPersist` on
one Rust object, checked inherited `IObjectArray` access and canonical
`IUnknown` identity, and rejected duplicate and overlapping registrations.
Sixteen `AddFromArray` calls reentered `GetCount` before returning `E_NOTIMPL`.
`GetAt(1)` cleared a non-null sentinel on failure; `GetAt(0)` returned a live
interface to the same Wine memory stream. `Write` reported four bytes. The
secondary face survived the root and the last release destroyed the object
exactly once. These are assertions about this fixture, not about concurrent
STAs, cross-thread calls, native Windows or other Wine releases. Native i386
was generated only, not compiled or run.
