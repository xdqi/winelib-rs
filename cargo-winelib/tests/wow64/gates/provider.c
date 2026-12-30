/* Deliberately independent SDK types and field offsets. */
#include <windows.h>
#include <stddef.h>
#include <stdio.h>

typedef HANDLE (WINAPI *hook)(HANDLE, const BYTE *);
struct pair { HANDLE token; const BYTE *bytes[2]; hook hooks[2]; };
_Static_assert(sizeof(struct pair) == 20 && offsetof(struct pair, hooks) == 12, "PE32 slots");

__declspec(dllexport) DWORD WINAPI check_pair(struct pair *p, const BYTE **out)
{
    if (p->token != INVALID_HANDLE_VALUE || p->bytes[0][0] != 17 || p->bytes[1][0] != 39 ||
        p->hooks[0] == NULL || p->hooks[1] != NULL || *out != NULL) return 0;
    *out = p->bytes[1];
    p->hooks[1] = p->hooks[0];
    p->hooks[0] = NULL;
    return p->hooks[1](p->token, *out) == INVALID_HANDLE_VALUE ? 42 : 0;
}

__declspec(dllexport) DWORD WINAPI zero(void) { return 0; }

__declspec(dllexport) void WINAPI run_hook(void (WINAPI *notify)(void))
{
    if (GetLastError() != 0x5555) { SetLastError(1); return; }
    SetLastError(0x6666);
    notify();
    if (GetLastError() != 0x7777) { SetLastError(2); return; }
    SetLastError(0x8888);
}

__declspec(dllexport) void WINAPI return_data(const BYTE *(WINAPI *get)(void))
{
    (void)get();
    fputs("invalid result reached DLL\n", stderr);
}

__declspec(dllexport) DWORD WINAPI round_trip(BYTE *bytes, SIZE_T count, DWORD value,
                                                DWORD (WINAPI *nested)(DWORD))
{
    if (!bytes || count != 8193 || !nested) return 0;
    for (SIZE_T i = 0; i < count; ++i) {
        if (bytes[i] != (BYTE)(i ^ (i >> 8) ^ value)) return 0;
        bytes[i] ^= 0xa5;
    }
    return nested(MulDiv(value, 3, 1)) + 4;
}

/* Only the optional Wine upstream test launcher exports test_native. */
__declspec(dllexport) LONG WINAPI test_native(DWORD op, ULONGLONG a, ULONGLONG b, void *out)
{
    typedef LONG (WINAPI *test_fn)(DWORD, ULONGLONG, ULONGLONG, void *);
    test_fn run = (void *)GetProcAddress(GetModuleHandleW(NULL), "test_native");
    if (!run) return (LONG)0xc000007a;
    return run(op, a, b, out);
}
