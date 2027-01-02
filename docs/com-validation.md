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

### Typed method audit (baseline `4264acc`)

The `full_sdk` filter above also runs `full_sdk_methods`. Use `full_sdk_methods`
alone for a reader-only census without generating Rust. The pinned Win32 file
has 25,457 interface method rows (including architecture variants and overrides),
23,192 returning `HRESULT`. All 45,262 parameters map by sequence:

- 24,547 input, 14,858 output, 893 input/output and 4,964 unspecified;
  5,468 optional, 6,700 `RetValAttribute`, 529 `IncompleteAttribute`.
- 2,089 buffer annotations: `buffer_relationship()` decodes 2,005;
  `BufferInfo` accounts for the remaining 82 dereferenced counts and two
  constant byte sizes. The audit checks parameter indices, not buffer safety.
- Counting named types directly or behind data pointers gives 7,363 Win32
  interface references, 2,878 BSTRs, 1,275 BOOLs and 13,291 aliases resolving
  to the four supported scalar types. These are parameter counts, not methods.

The typed parser uses the verified declaring slot and WinMD signature, including
native aliases such as `PDEBUG_CLIENT` and `LPDWORD`. It still checks the
normalized Rust ABI. No ergonomic `Param`, `Option` or `Result` signature is
needed. `com_typed` supplies unspecified direction and asserts ownership and
S_OK-only semantics. `RetValAttribute` is not required: `IObjectArray.GetCount`
and `IDebugSystemObjects2.GetNumberThreads` both declare outputs. The latter
uses `PULONG`, which resolves to the same storage as an explicit `ULONG*`.

`full_sdk` tries all six contracts on normalized HRESULT slots declared by
4,262 ordinary COM interfaces. Its synthetic selection includes every Win32
interface table in the batch, not WinRT-only dependencies. For each match the
audit checks direction and excludes buffer, incomplete and reserved parameters.
The counts are observations, not acceptance criteria or proof of call safety.
On the pinned SDK, 386 additional contracts matched and 74 previously accepted
contracts were rejected relative to `4264acc`. Of those rejected, 24 had an
input and 44 an in/out parameter in the pure output position. No automatic
output inference or direction override is enabled during the scan.

The `typed_methods` integration test inspects i386, x86_64 and WoW64 output,
including inherited `GetCount` and optional `IUnknown` input. Its offline x64
callback fixture round-trips `Show`/`IsShown` and checks that a true BOOL
result of -1 is not normalized to 1. `IDebugSystemObjects2.GetNumberThreads`
now accepts `U32`. `put_SymbolRate` is rejected as an output by both typed
and scalar projections. The final-direction override requires a reason and
cannot bypass type, buffer or stale-override checks.

### Grouped selections (2027-01-02, baseline `22666c1`)

The grouped audit compares inferred and explicit contracts on the same SDK
slots. Of 9,530 explicit matches, 9,443 also matched after choosing the
success and ownership policy but omitting the return type:

| Contract | Explicit | Inferred |
| --- | ---: | ---: |
| Status | 4,922 | 4,922 |
| U32 | 864 | 827 |
| Bool | 377 | 375 |
| Bstr | 1,045 | 1,045 |
| Interface | 2,321 | 2,273 |
| InOutBoolU32 | 1 | 1 |

The remaining 87 matches had unspecified pointer direction. They need an
explicit contract, not a guess based on pointer mutability. The scan checks
signature shapes, not which methods actually guarantee `S_OK` or transfer
ownership. The pinned WinMD interface attributes do not identify the SDK
header, and multiple MinGW headers can declare the same interface. Header
selection stays explicit for the C layout checks.

The grouped fixture and CLI template now rely on inferred interface owners
and BSTR imports. `typed_methods` checks both declaration orders for explicit
`IUnknown` and for mixed grouped and low-level calls. Low-level contracts
must select their own interface dependencies.

## Grouped runtime checks (2027-01-02)

On Debian x86_64 with Rust/Cargo 1.101.0, MinGW GCC 14 and Wine Staging
12.0-rc3, both `cargo-winelib` integration suites passed with `--frozen`
and `--ignored --test-threads=2` (8 COM and 8 dual tests). The COM suite
ran both release package formats for each row described below. In both
apartments, `Show(true)` followed by `IsShown()` returned -1 and the false
case returned 0 through the generated callback and forward call. The dual
suite exercised both package formats with mixed LAA on/off, low31 and low32.
These runs preceded the declaration-order fixes. They did not exercise
macOS, physical ARM64 hardware or Windows.

After the fixes, a fresh `cargo winelib new --template com` project with
both dependencies pointed at the checkout ran as a Win64 release package
on Wine Staging 12.0-rc3. It reported `written=4 description-units=4` and
`clean-exit`. This does not test the published 0.5.0 dependencies.

The post-fix single-file COM fixture was built once per ABI (`--release
--frozen`) and replayed under WineHQ stable 10.0 and 11.0 and Staging
12.0-rc3 using the isolated runner. All nine launches reported `COM PASS`
(two apartments, 32 nested calls, eight bytes written, two destructions,
BSTR checks passed) and `clean-exit`. SHA-256 was unchanged after each set:

| ABI and memory | Single-file SHA-256 |
| --- | --- |
| Win32 native | `f3f9fb210906558aee379a4be80fc26de3edf663a8289935c8ba122b20f08ef9` |
| Win64 native | `53674ab4c9ab827b962e50aa4bc539777f1e072fcefab9a570abaff36b5f1170` |
| WoW64 mixed, LAA on | `dde08da341beb8c824df456adec5810c3d48397fe08f8c644f91f8b7d8a5c5ac` |

## Earlier runtime checks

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
