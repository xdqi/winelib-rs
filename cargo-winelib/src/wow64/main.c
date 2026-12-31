#include <windows.h>
#include <stdio.h>

#ifndef WINELIB_SINGLE
__declspec(dllimport)
#endif
int start_rust(void);

int main(void)
{
#ifdef WINELIB_PE64
    BOOL wow64 = FALSE;
    if (IsWow64Process(GetCurrentProcess(), &wow64) && wow64) {
        fprintf(stderr, "Expected a 64-bit Windows process\n");
        return 1;
    }
#else
    BOOL wow64 = FALSE;
    if (!IsWow64Process(GetCurrentProcess(), &wow64) || !wow64) {
        fprintf(stderr, "Expected a WoW64 process\n");
        return 1;
    }
#endif
    /* Initialize the user32 callback table before entering the Unix library. */
    if (!LoadLibraryW(L"user32.dll")) {
        fprintf(stderr, "Loading user32 failed: %lu\n", GetLastError());
        return 1;
    }
    return start_rust();
}
