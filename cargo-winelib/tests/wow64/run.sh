#!/bin/bash
# Build a PE32 test and a paired Wine builtin DLL / ELF64 Unix library.
set -euo pipefail
mixed=false
dll=false
rustflags=()
if [[ $# == 1 && $1 == --mixed ]]; then
    mixed=true
    wine_src=$(realpath "${WINE_SOURCE:?Set WINE_SOURCE to a trusted Wine 12.0-rc3 source tree}")
    rustflags+=(--cfg mixed)
elif [[ $# == 1 && $1 == --dll ]]; then
    dll=true
    rustflags+=(--cfg dll)
elif (( $# )); then
    echo 'Usage: run.sh [--mixed|--dll]' >&2
    exit 2
fi
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
# This standalone PE probe needs winebuild but not winegcc.
if [[ -v WINELIB_WINE_ROOT ]]; then
    builder=${WINELIB_WINE_ROOT:?}/bin/winebuild
else
    builder=$(command -v winebuild)
fi
builder=$(realpath "$builder")
root=$(dirname "$(dirname "$builder")")
libdir=${WINE_LIBDIR:-$root/lib/wine}
app=$build/app
pe=$app/i386-windows
unix=$app/x86_64-unix
mkdir -p "$pe" "$unix"

extra=()
if $dll; then
    # Generate both contracts from the same Cargo build dependency. No DLL
    # import library is supplied when linking the bridge.
    cargo build --frozen --manifest-path ../dll/Cargo.toml --target-dir "$build/cargo" \
        --release --target i686-pc-windows-gnu -p sample-provider
    cp "$build/cargo/i686-pc-windows-gnu/release/sample_provider.dll" "$pe/"
    cargo check --frozen --manifest-path ../dll/Cargo.toml --target-dir "$build/cargo" \
        --target x86_64-unknown-linux-gnu --lib
    dirs=("$build/cargo/x86_64-unknown-linux-gnu/debug/build/"dll-check-*/out)
    [[ ${#dirs[@]} == 1 && -s ${dirs[0]}/wow64.pe32.h ]]
    cp "${dirs[0]}"/wow64.{rs,pe32.h,pe32.libs} "$build/"
    export WINELIB_DLL_BINDINGS="$build/wow64.rs"
    extra+=(GetModuleHandleW)
fi
cargo run --quiet --frozen -p winelib-bindgen -- --wow64 --out "$build/guest.rs" \
    BLOB MulDiv FileTimeToSystemTime SystemTimeToFileTime GetCurrentThreadId \
    GetCurrentProcess GetCurrentProcessId GetProcessId VerSetConditionMask \
    SetLastError MultiByteToWideChar "${extra[@]}"
mapfile -t pe_libs < "$build/guest.pe32.libs"
export WINELIB_GUEST_LAYOUTS="$build/guest.rs"

cc=(i686-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -Werror)
if $mixed; then cc+=(-DMIXED); fi
if $dll; then
    cc+=(-DCUSTOM_DLL)
    # A separate, loadable module without the required visit_v1 export.
    "${cc[@]}" -shared -x c - -o "$pe/missing.dll" <<< 'int unrelated(void) { return 0; }'
    mapfile -t dll_libs < "$build/wow64.pe32.libs"
    pe_libs+=("${dll_libs[@]}")
fi
"${cc[@]}" -I"$build" -shared bridge.c "$libdir/i386-windows/libwinecrt0.a" -lntdll "${pe_libs[@]}" \
    -Wl,--out-implib,"$build/bridge.a" -o "$pe/winelib_bridge.dll"
"$builder" --builtin "$pe/winelib_bridge.dll"
rustc "${rustflags[@]}" --edition 2021 --crate-type cdylib -O -C panic=abort -C link-arg=-Wl,-z,defs \
    -L "native=$libdir/x86_64-unix" -l dylib:+verbatim=ntdll.so \
    bridge.rs -o "$unix/winelib_bridge.so"

# Both isolated prefixes use the same immutable DLL and .so, but distinct EXEs.
if $mixed; then
    bash mixed/build.sh "$wine_src" "$build" "$libdir"
else
    "${cc[@]}" -Wl,--disable-large-address-aware ../../src/wow64/main.c "$build/bridge.a" -o "$pe/normal.exe"
    "${cc[@]}" -Wl,--large-address-aware ../../src/wow64/main.c "$build/bridge.a" -o "$pe/laa.exe"
fi

probe() {
    local log=$build/$1.stdout
    bash ../../src/isolated-run.sh "$app" "i386-windows/$1.exe" wow64 "$root" | tr -d '\r' > "$log"
    grep -Fxq 'Rust main: 64 WoW64 round trips passed with two live 2 MiB frames' "$log"
    grep -Eq '^WoW64 arena: reused 0x[0-9a-f]+ for 64 rounds, reclaimed 65536 bytes$' "$log"
    grep -Fxq 'WoW64 buffer: 64 in-place PE32 read/write checks passed' "$log"
    grep -Fxq 'WoW64 bindgen: scalar, handle, buffer, last-error and rejection checks passed' "$log"
    grep -Fxq 'WowBox: 64 typed PE32 packet updates passed' "$log"
    grep -Fxq 'WowBox: 64 FileTimeToSystemTime outputs verified' "$log"
    grep -Fxq 'WoW64 buffer: MEM_FREE verified' "$log"
    grep -Fxq 'clean-exit' "$log"
    if $dll; then
        grep -Fxq 'WoW64 DLL: rejected, returned and unknown distinguished for 0xc000000d' "$log"
        grep -Fxq 'WoW64 DLL: resident close, stale ID and partial load verified' "$log"
        grep -Fxq 'WoW64 DLL: 64 nested callbacks, dynamic exports and unload verified' "$log"
        if [[ $1 == laa ]]; then
            grep -Eq '^WoW64 DLL: row=0x[89a-f][0-9a-f]{7}$' "$log"
        fi
    fi
    if $mixed; then
        grep -Eq '^WoW64 mixed: Wine .+, plan=(Legacy|SplitUi|Integrated), ACP=[1-9][0-9]*$' "$log"
        grep -Fxq 'WoW64 mixed: rc=0 init=1 loads=2 calls=64,64' "$log"
        grep -Eq ' [1-9][0-9]* tests executed .*, 0 as flaky, 0 failures\), 0 skipped\.$' "$log"
        if [[ $1 == laa ]]; then
            grep -Eq '^WoW64 mixed: shared FILETIME=0x[89a-f][0-9a-f]{7}$' "$log"
        else
            grep -Eq '^WoW64 mixed: shared FILETIME=0x([1-7][0-9a-f]{7}|[1-9a-f][0-9a-f]{0,6})$' "$log"
        fi
    fi
    if [[ $1 == laa ]]; then
        # The suballocation itself must exercise bit 31, not just the parent region.
        grep -Eq '^WoW64 arena: reused 0x[89a-f][0-9a-f]{7} ' "$log"
    else
        grep -Eq '^WoW64 buffer: .* limit=0x7[0-9a-f]{7} ' "$log"
    fi
}

probe normal & normal=$!
probe laa & laa=$!
status=0
for mode in normal laa; do
    wait "${!mode}" || status=$?
    echo "PE32 probe: $mode"
    cat "$build/$mode.stdout"
done
exit "$status"
