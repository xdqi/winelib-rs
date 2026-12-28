#!/bin/bash
# Build a PE32 test and a paired Wine builtin DLL / ELF64 Unix library.
set -euo pipefail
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

cargo run --quiet --frozen -p winelib-bindgen -- --wow64 --out "$build/guest.rs" \
    BLOB MulDiv FileTimeToSystemTime SystemTimeToFileTime GetCurrentThreadId \
    GetCurrentProcess GetCurrentProcessId GetProcessId VerSetConditionMask \
    SetLastError MultiByteToWideChar
mapfile -t pe_libs < "$build/guest.pe32.libs"
export WINELIB_GUEST_LAYOUTS="$build/guest.rs"

cc=(i686-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -Werror)
"${cc[@]}" -I"$build" -shared bridge.c "$libdir/i386-windows/libwinecrt0.a" -lntdll "${pe_libs[@]}" \
    -Wl,--out-implib,"$build/bridge.a" -o "$pe/winelib_bridge.dll"
"$builder" --builtin "$pe/winelib_bridge.dll"
rustc --edition 2021 --crate-type cdylib -O -C panic=abort -C link-arg=-Wl,-z,defs \
    -L "native=$libdir/x86_64-unix" -l dylib:+verbatim=ntdll.so \
    bridge.rs -o "$unix/winelib_bridge.so"

# Both isolated prefixes use the same immutable DLL and .so, but distinct EXEs.
"${cc[@]}" -Wl,--disable-large-address-aware main.c "$build/bridge.a" -o "$pe/normal.exe"
"${cc[@]}" -Wl,--large-address-aware main.c "$build/bridge.a" -o "$pe/laa.exe"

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
