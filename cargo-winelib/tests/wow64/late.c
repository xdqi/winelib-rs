/* Keep Wine alive after the outer Unix call without publishing another job. */
#include <windows.h>
#include <stdio.h>

int main(void)
{
    if (!LoadLibraryW(L"user32.dll")) return 2;
    HMODULE bridge = LoadLibraryW(L"winelib_bridge.dll");
    if (!bridge) return 3;
    int (*start)(void) = (void *)GetProcAddress(bridge, "start_rust");
    if (!start || start() != 37) return 4;
    /* The same entries cannot be recycled for a second runtime. */
    if (start() != 1) return 5;
    HANDLE gate = CreateFileW(L"Z:\\tmp\\after-unix-entry", GENERIC_WRITE, 0, NULL,
                              CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (gate == INVALID_HANDLE_VALUE) return 6;
    CloseHandle(gate);
    for (unsigned i = 0; i < 300; ++i) {
        if (GetFileAttributesW(L"Z:\\tmp\\low-released") != INVALID_FILE_ATTRIBUTES) {
            puts("late growth and release passed");
            return 0;
        }
        Sleep(10);
    }
    return 7;
}
