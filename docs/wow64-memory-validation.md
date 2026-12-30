# Application ABI and memory validation — 2026-12-30

Baseline `1a64366e4d538e43e0a265151631b607cf068b86` plus the uncommitted migration.
These are specific build and run observations, not a support guarantee.
The source design and preliminary standalone experiments are separate from
these integrated tests.

## Paired and native applications

Debian 13.8 x86-64, Linux 7.3.8+deb13-amd64, glibc 2.41, GCC 14.2,
GNU ld 2.44, MinGW GCC 14-win32, bubblewrap 0.12.0. Build the CLI with
Rust/Cargo 1.94.1 and package the examples with Wine Staging 12.0-rc3 tools.
The PE32 sample provider was built for `i686-pc-windows-gnu`, release.
The following are **cached** `--frozen` rebuilds. Each row used the same
application files on all three Wine runtimes. No cross-version relink.

| Execution / policy | Rust | Profile | PE32 LAA | Wine 10.0 | 11.0 | Staging 12.0-rc3 |
| --- | --- | --- | --- | --- | --- | --- |
| i386 / native | 1.93.0 | release | — | pass | pass | pass |
| x86_64 / native | 1.94.1 | release | — | pass | pass | pass |
| x86_64 / low31 | 1.94.1 | release | — | pass | pass | pass |
| x86_64 / low32 | 1.94.1 | release | — | pass | pass | pass |
| wow64 / mixed | 1.93.0 | debug | off | pass | pass | pass |
| wow64 / mixed | 1.94.1 | release | on | pass | pass | pass |
| wow64 / low31 | 1.94.1 | release | off | pass | pass | pass |
| wow64 / low32 | 1.103.0-nightly (86e1353db) | release | on | pass | pass | pass |

This is the post-cleanup matrix, not a reuse of the pre-review results.
The four native sets use the cleaned generator. The four paired sets were
rebuilt and rerun after separating callback startup validation from the user
stack frame. The combined SHA256 manifest of these 30 files (relative paths,
C locale sort) has digest
`5b54c87406db2919f82f173c234394860a98015ceb89de84aa5ad862a48b7965`.
Each set was verified after its three runs.
The runtime packages were WineHQ trixie stable 10.0.0.0, 11.0.0.0 and
staging 12.0~rc3. Each invocation used a separate temporary prefix under
`/test/prefix` in the [isolated runner](../cargo-winelib/src/isolated-run.sh)
with the app read-only, no external network or desktop, `WINEDEBUG=-all`.
Paired runs did not use Linux i386 libraries. Wine 10 needed the ELF64 loader,
`WINEARCH=win64`, PE32 modules alongside the ELF64 runtime, and the matching
`share/wine` visible relative to the early launcher. Simply changing the
architecture variable was insufficient. Wine 11/12 used `WINEARCH=wow64`.
All 24 exited with status zero and `clean-exit`.

* [Native example](../hello-wine/src/lib.rs): two distinct Wine thread IDs in
  one process, stack output, global heap and foreign Linux pointers. Sample
  literal addresses were `0x3112697a` / `0xb112697a` in constrained builds.
  Both constrained builds grew an ordinary Rust vector by 2 MiB on an
  unattached Linux worker and checked its original contents and full new
  capacity against the ceiling back on the Wine thread.
* [Paired example](../hello-wow64/src/lib.rs): system calls, opaque process
  token, message-only window, signed message parameter, retained timer,
  overlapping calls on two Wine threads through one DLL binding and 64 nested
  callback rounds per thread. The provider reads the callback's `0x7777` after
  writing `0x6666`, then writes `0x8888`. Rust checks both directions with real
  queries across temporary storage, direct allocation and allocation failure.
  A worker-created binding remains usable after join. Low literal samples were
  `0x3100a526` / `0xb100a822`. Under `low32` some Wine 10/11 heap and stack
  addresses were below 2 GiB; the policy specifies a ceiling, not a floor.

## Review follow-up

* [Wine worker startup](../winelib/src/thread.rs) and the [paired bridge](../cargo-winelib/src/wow64/bridge.c)
  wait for an entry event or a signaled thread handle, with entry taking
  precedence if both are ready. The release [lifecycle fixture](../cargo-winelib/tests/wow64/lifecycle.rs)
  used a test-only PE32 start routine that immediately returned without
  signaling. `try_spawn` reported `WorkerUnavailable`, the capture was dropped
  once on the creator, the job did not run and `GetLastError` retained `0x1234`.
  This exercises the wait outcome, not a real DLL exit under the loader lock.
* In another isolated process the fixture wrapped `munmap` at link time to
  report failure after releasing the worker's mixed stack. There was one
  release attempt and one diagnostic. `join()` still waited for the gated
  TLS destructor and returned `42`; the application returned `37` as intended.
  The injected failure was not an OS refusal to unmap.
* [Callback adapters](../winelib/src/wow64/callback.rs) compare a compiled
  descriptor with the expected identity before decoding arguments. A release
  unit test swapped two same-body adapter functions. Both identity probes and
  real calls rejected the swap, without entering either callback. A correct
  zero-argument call then executed once. The linked-manifest suite below was
  rerun with the new adapters.

## Separate controls

* Rust 1.94.1, cached `cargo test --frozen --workspace --all-features --no-fail-fast`
  on Linux without Wine: 60 top-level passes, plus two nested generator runs,
  no failures. The 12 opt-in tests passed in separate runs, not as part of
  this count. The former standalone allocator and borrowed-callback tests
  are not counted; the live probes now use the application generator.
  `cargo clippy --frozen --workspace --all-features --all-targets
  -- -D warnings` passed, as did separate runtime lint runs selecting `wow64`
  with each of `mixed`, `low31` and `low32`.
* The [graph fixture](../winelib/tests/contracts.rs)
  starts from a fresh Cargo directory then switches the same cache between
  policies. It checks direct cfg and attribute-only dependencies, conflicting
  global allocators at final linkage and invalid macro inputs. Rust-analyzer
  0.3.3170 in a fresh LSP session resolved the generated `GetCurrentThreadId`,
  completed its name, expanded `abi!` and diagnosed a deliberately introduced
  `E0308` in the in-memory document. No live IDE reload claim.
* `WINELIB_TARGET=wow64 cargo test -p winelib --features wow64 --locked` also
  exercises checked raw pointers, non-escaping scoped reads and the allocator
  with real mimalloc 3.3.2 (`libmimalloc-sys` 0.1.49) over a **Linux substitute**
  for Wine VM. Injection covers failed growth, nested refill, remote free,
  over-alignment and uncertain release. This is not a Wine exhaustion test.
* The [generator fixture](../winelib-bindgen/tests/application.rs) uses
  generated code, recording and native stubs, including negative Rust and
  MinGW layout controls. The i386 layout and realigning entry tests also ran
  with the 1.93.0 Linux i686 toolchain.
* Staging 12.0-rc3: native socket fixtures on i386 and x86-64. The release
  [DLL fixture](../cargo-winelib/tests/dll.rs) ran with i386 native (1.93.0)
  and x86-64 native, low31 and low32 (1.94.1, one build cache). This exercises
  overlapping nested callbacks through one owner on two Wine threads, real
  last-error queries, optional and missing exports, release and residency.
* `cargo test -p cargo-winelib --test wow64_runtime -- --ignored` covers paired
  packaging, wrong protocol, application status, TLS and post-entry controls.
  A gated destructor outlasted a successful Windows wait. A separate launcher
  refused a second application start and held Wine alive after the outer Unix
  entry while a Linux worker grew and released low storage. Separate processes
  rejected a high foreign pointer, an unattached Linux caller and a callback
  on a Windows thread without a live dispatch stack. In `CallWindowProcW`,
  `WPARAM = 2^32` failed before the callback body and `LRESULT = 2^31` failed
  after exactly one callback entry, with no continuation in either process.
  `GetLastError` returned `0x7777` after holding and dropping 72 × 512 KiB
  blocks (more than one 32 MiB segment). The release fixture also ran
  4 × 32 dedicated allocations and frees from ordinary Linux workers with
  tracing off and with `WINEDEBUG=+virtual` on the application. The test does
  not assume a Windows thread or run a dispatcher on the Linux workers.
* `cargo test -p cargo-winelib --test manifest -- --ignored` used release fat
  LTO and identical-code folding, cold build and cached rebuilds, with matching
  and stale artifacts, multiple crates, writable or reordered records, swapped
  addresses and bypassed or substituted launches. An ELF constructor checked
  pre-entry state, changed initialized data and wrote BSS; the application
  verified the writes and a relocated reference to the original data.
  Occupied-base and protection
  changes were also tested with a Linux loader stub, not Wine.
* The private `cargo-winelib/tests/wow64/run.sh --dll` and `--mixed` probes ran
  with both EXE address policies. The former checks failure evidence and no
  replay. The latter uses reference Wine source `c8cb7286` and is **not** the
  `mixed` allocation policy or a released dual-ABI runtime.

## Acceptance evidence by design gate

1. **Selection:** the matrix, graph and LSP checks above, plus the [CLI
   fixture](../cargo-winelib/tests/selection.rs) for config precedence, invalid
   combinations and out-of-tree invocation. Its invalid-root control stops at
   tool discovery; it is not a substitute for the packaged launches.
2. **Calls:** the native and [paired owner](../cargo-winelib/tests/wow64/gates/lib.rs)
   fixtures use different DLL names for retirement, residency and late drops.
   A creator exited before use. The paired fixture obtained a real close tag
   and instance ID from successful operations. With a worker blocked in a DLL
   callback, a second Wine thread sent a close packet, observed rejection,
   made a valid call and released the worker. A nested call and final close
   succeeded. Wrong TIDs and retired IDs were rejected. No Rust owner was
   duplicated. Native last drops on Linux and in TLS left the module loaded;
   a live-scope control unloaded it. Rust and Windows TLS, current TIDs,
   process identity and stack placement were checked separately.
3. **Last error:** both PE32 policies exercised the handshake in the sample
   and independent MinGW DLL. The latter held 36 MiB of sub-threshold blocks
   in a callback, freed a dedicated block and tried an impossible allocation
   before the DLL checked `0x7777`. Native controls exercise the same four
   values, including the two constrained global allocation policies.
4. **Pointers:** the PE32 probes observed last valid bytes `0x7ffeffff` and
   `0xfffeffff`, rejected last-byte crossings without entering the visitor,
   and used a live bit-31 payload in the LAA run. An independent C export
   consumed two different array elements, wrote a `T **` output and moved
   a callback slot. `0xffffffff` was a valid handle, not a valid buffer.
   Four scoped-read escape doctests failed compilation as intended.
5. **Macros:** the [ABI fixture](../winelib/tests/abi.rs) expands both target
   macros in separate scopes with independently mutated state. Graph controls
   reject collisions, private or unavailable paths, pointer mutability changes
   and signature or size errors. This tests specialization, not dual dispatch.
6. **Placement:** see the manifest, constructor, guard-page and native callback
   controls above. A large callback originally faulted during startup. Release
   inspection showed the frame in the identity probe. After preventing body
   inlining it resides only in the body. Two live 2 MiB byte frames survived
   64 synchronous crossings under each PE32 address policy.
7. **Allocators:** the VM substitute and live Wine tests serve different
   purposes. Before the final callback cleanup, one new downstream `low32`
   release cache was switched through 1.93.0, nightly, 1.94.1 and back to
   1.93.0; all four Staging runs completed their nested calls. No physical
   resource exhaustion was required for the failure controls.
8. **Callbacks:** retained registration, teardown, manifest pairing, inactive
   delivery and overflow tests are described above. The test callback slot
   attempted a second delivery of its live packet from the wrong stack and
   passed the resulting `0xc0000001` back to the real PE stub. The driver ran
   once, the invalid delivery never entered the body, and the process stopped.
   A void callback panic, an invalid pointer result and lost or malformed
   replies after one callback also terminated without continuation or replay.
   These are separate Staging subprocesses, not a second generated transport.
9. **Compatibility:** only the eight application sets in the table carry
   cross-version evidence. Separate failure scenarios use Staging 12.0-rc3.

## Limits

No Windows hardware or real IME was used. No native build with Wine 10/11
build tools is implied. The launcher depends on glibc, procfs and private Wine
startup details. Worker completion requires Linux `PIDFD_THREAD` support. The
results do not cover arbitrary DLL thread safety, arbitrary retained callbacks,
Wine teardown, all tracing configurations, every SDK alias or every fault
combination in the design. Do not interpret a successful run as permission for
Windows to manage borrowed Rust storage.
