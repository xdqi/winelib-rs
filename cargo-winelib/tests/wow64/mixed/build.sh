#!/bin/bash
# Compile a local copy of the upstream x86 test harness, not a replacement Wine DLL.
set -euo pipefail
src=$1; build=$2; libdir=$3
pe=$build/app/i386-windows
test_source=$src/dlls/ntdll/tests/wow64.c
# The helper and its local calling convention fix are specific to this test revision.
expected=5d83a9564809626a75e119b3e87e9b47ebcd467378ea2b657e10b64c5dec44c8
actual=$(sha256sum < "$test_source")
if [[ ${actual%% *} != "$expected" ]]; then
    echo 'Expected the Wine 12.0-rc3 wow64.c test harness' >&2
    exit 1
fi
# The helper returns without popping the three arguments. Only change the
# indirect PE32 declaration; WINAPI would leave ESP off by 16 bytes at -O2.
sed '/^START_TEST(wow64)/,$d
     /^#include "wine\/test.h"/i #include "wincon.h"
     s/NTSTATUS (WINAPI \*func)( ULONG64 func64/NTSTATUS (__cdecl *func)( ULONG64 func64/' \
    "$test_source" > "$build/wow64-test.h"
grep -Fq '(__cdecl *func)( ULONG64 func64' "$build/wow64-test.h"

launcher() {
    i686-w64-mingw32-gcc -std=gnu11 -O2 -DSTANDALONE -D__WINESRC__ -include io.h \
        -isystem "$src/include" -isystem "$build" -Wall -Wextra -Werror \
        -c mixed/launcher.c -o "$build/launcher.o"
    local link=(i686-w64-mingw32-gcc "$build/launcher.o" "$build/bridge.a"
                "$libdir/i386-windows/libntdll.a" -luser32 -ladvapi32)
    "${link[@]}" -Wl,--disable-large-address-aware -o "$pe/normal.exe"
    "${link[@]}" -Wl,--large-address-aware -o "$pe/laa.exe"
}
cc=(x86_64-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -Werror -shared mixed/sample.c)
launcher & a=$!
"${cc[@]}" -nostdlib -Wl,--entry,DllMain -lkernel32 -o "$pe/onlyk.dll" & b=$!
"${cc[@]}" -DUSE_CRT -o "$pe/withcrt.dll" & c=$!
status=0
for pid in "$a" "$b" "$c"; do wait "$pid" || status=$?; done
exit "$status"
