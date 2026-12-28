/* Build the same PE64 sample with and without the default MinGW CRT. */
#include <windows.h>
#include <stdint.h>
#ifdef USE_CRT
#include <stdio.h>
#endif

_Static_assert(sizeof(void *) == 8, "requires PE64");
static HINSTANCE module;
static unsigned int attached, visits;

BOOL WINAPI DllMain(HINSTANCE self, DWORD reason, void *reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        module = self;
        attached++;
    }
    return TRUE;
}

struct result {
    uint64_t pid, tid, module, address, attached, visits, acp, system, user;
};

__declspec(dllexport) LONG WINAPI CheckLocale(FILETIME *out, struct result *result)
{
    WCHAR system[LOCALE_NAME_MAX_LENGTH], user[LOCALE_NAME_MAX_LENGTH], wide[3];
    if (GetSystemDefaultLocaleName(system, LOCALE_NAME_MAX_LENGTH) <= 1 ||
        GetUserDefaultLocaleName(user, LOCALE_NAME_MAX_LENGTH) <= 1 ||
        MultiByteToWideChar(CP_ACP, 0, "hi", -1, wide, 3) != 3 ||
        wide[0] != 'h' || wide[1] != 'i' || wide[2])
        return (LONG)0xc000003e; /* STATUS_DATA_ERROR */
#ifdef USE_CRT
    char buffer[32];
    if (snprintf(buffer, sizeof(buffer), "visit %u", visits) < 7) return (LONG)0xc0000001;
#endif
    GetSystemTimeAsFileTime(out);
    result->pid = GetCurrentProcessId();
    result->tid = GetCurrentThreadId();
    result->module = (uintptr_t)module;
    result->address = (uintptr_t)out;
    result->attached = attached;
    result->visits = ++visits;
    result->acp = GetACP();
    result->system = LocaleNameToLCID(system, 0);
    result->user = LocaleNameToLCID(user, 0);
    if (!result->acp || !result->system || !result->user ||
        result->system != GetSystemDefaultLCID() || result->user != GetUserDefaultLCID())
        return (LONG)0xc000003e;
    return 0;
}
