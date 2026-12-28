#!/bin/bash
# Build a PE32 test and a paired Wine builtin DLL / ELF64 Unix library.
set -euo pipefail
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
libdir=${WINE_LIBDIR:-/opt/wine-staging/lib/wine}
app=$build/app
pe=$app/i386-windows
unix=$app/x86_64-unix
mkdir -p "$pe" "$unix"

cc=(i686-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -Werror)
"${cc[@]}" -shared bridge.c "$libdir/i386-windows/libwinecrt0.a" -lntdll \
    -Wl,--out-implib,"$build/bridge.a" -o "$pe/winelib_bridge.dll"
winebuild --builtin "$pe/winelib_bridge.dll"
# The PE loader must find the DLL beside the EXE before Wine can pair it with the .so.
"${cc[@]}" main.c "$build/bridge.a" -o "$pe/check.exe"
rustc --edition 2021 --crate-type cdylib -O -C panic=abort -C link-arg=-Wl,-z,defs \
    -L "native=$libdir/x86_64-unix" -l dylib:+verbatim=ntdll.so \
    bridge.rs -o "$unix/winelib_bridge.so"

bash ../../src/isolated-run.sh "$app" i386-windows/check.exe wow64 | tr -d '\r' | tee "$build/stdout"
grep -Fxq 'Rust main: 64 WoW64 round trips passed with two live 2 MiB frames' "$build/stdout"
grep -Fxq 'clean-exit' "$build/stdout"
