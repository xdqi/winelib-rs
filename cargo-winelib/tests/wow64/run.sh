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

cc=(i686-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -Werror)
"${cc[@]}" -shared bridge.c "$libdir/i386-windows/libwinecrt0.a" -lntdll \
    -Wl,--out-implib,"$build/bridge.a" -o "$pe/winelib_bridge.dll"
"$builder" --builtin "$pe/winelib_bridge.dll"
rustc --edition 2021 --crate-type cdylib -O -C panic=abort -C link-arg=-Wl,-z,defs \
    -L "native=$libdir/x86_64-unix" -l dylib:+verbatim=ntdll.so \
    bridge.rs -o "$unix/winelib_bridge.so"

# Only the EXE's LAA flag changes. Keep it beside the DLL for builtin discovery.
for flag in --disable-large-address-aware --large-address-aware; do
    echo "PE32 probe: $flag"
    "${cc[@]}" "-Wl,$flag" main.c "$build/bridge.a" -o "$pe/check.exe"
    bash ../../src/isolated-run.sh "$app" i386-windows/check.exe wow64 "$root" | tr -d '\r' | tee "$build/stdout"
    grep -Fxq 'Rust main: 64 WoW64 round trips passed with two live 2 MiB frames' "$build/stdout"
    grep -Fxq 'WoW64 buffer: 64 in-place PE32 read/write checks passed' "$build/stdout"
    grep -Fxq 'WoW64 buffer: MEM_FREE verified' "$build/stdout"
    grep -Fxq 'clean-exit' "$build/stdout"
    if [[ $flag == --large-address-aware ]]; then
        # Do not count this as a high-bit test if Wine fell back below 2 GiB.
        grep -Eq '^WoW64 buffer: base=0x[89a-f][0-9a-f]{7} ' "$build/stdout"
    else
        grep -Eq '^WoW64 buffer: .* limit=0x7[0-9a-f]{7} ' "$build/stdout"
    fi
done
