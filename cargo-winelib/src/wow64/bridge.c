/* Wine 10 Unix-call ABI. The peer is an ELF64 Rust cdylib, not a PE import. */
#include <winsock2.h>
#include <windows.h>
#include <wtypesbase.h>
#include <stdint.h>
#include <stdio.h>

extern LONG WINAPI __wine_init_unix_call(void);
extern uint64_t __wine_unixlib_handle;
extern LONG (WINAPI *__wine_unix_call_dispatcher)(uint64_t, unsigned int, void *);
#include "bridge.h"

#if !defined(WINELIB_BRIDGE_VERSION) || WINELIB_BRIDGE_VERSION != 3
#error "WoW64 protocol mismatch: rebuild with a matching winelib-bindgen"
#endif
#include "callbacks.h"

struct startup {
    uint32_t version, tag, count, windows_tid;
    int32_t exit_code;
    uint32_t control, callbacks, laa;
    uint32_t dispatchers[WINELIB_COUNT];
};
_Static_assert(sizeof(void *) == 4 && sizeof(struct startup) == 32 + 4 * WINELIB_COUNT,
               "invalid PE32 startup layout");

/* An attached DLL can end the thread before worker_entry. The creator waits
 * for either the entry handshake or thread death, not just a Rust notification. */
struct worker_start { HANDLE entered; DWORD id; };

static DWORD WINAPI worker_entry(void *arg)
{
    const struct worker_start start = *(const struct worker_start *)arg;
    uint32_t packet[] = {WINELIB_BRIDGE_VERSION, WINELIB_TAG, GetCurrentThreadId(), start.id};
    /* The creator's frame may disappear as soon as the event is signaled. */
    if (!SetEvent(start.entered)) return 1;
    if (__wine_unix_call_dispatcher(__wine_unixlib_handle, 2, packet)) {
        /* Never leave a parent blocked on an unclaimed job. */
        fputs("winelib: Wine worker entry failed\n", stderr);
        TerminateProcess(GetCurrentProcess(), 1);
    }
    return 0;
}

static LONG WINAPI create_worker(void *data, ULONG size)
{
    DWORD saved = GetLastError();
    uint64_t words[3];
    struct winelib_reply reply = {0};
    if (!data || size != sizeof(words)) return NtCallbackReturn(NULL, 0, (LONG)0xc000000d);
    memcpy(words, data, sizeof(words));
    reply.tag = words[1] >> 32;
    if ((DWORD)words[1] != GetCurrentThreadId()) return winelib_reject(reply.tag, WINELIB_WRONG_THREAD);
    if (reply.tag != 0x574c0003u || !words[2] || words[2] > UINT32_MAX)
        return winelib_reject(reply.tag, WINELIB_REJECTED);
    struct worker_start start = {CreateEventW(NULL, TRUE, FALSE, NULL), (DWORD)words[2]};
    if (start.entered) {
        HANDLE h = CreateThread(NULL, 0, worker_entry, &start, 0, NULL);
        if (h) {
            /* Event first: a fast worker may already have signaled both. */
            HANDLE handles[] = {start.entered, h};
            DWORD status = WaitForMultipleObjects(2, handles, FALSE, INFINITE);
            if (status == WAIT_OBJECT_0) reply.value = 1;
            else if (status != WAIT_OBJECT_0 + 1) {
                /* An uncertain start cannot release the borrowed frame. */
                TerminateProcess(GetCurrentProcess(), 1);
                __builtin_trap();
            }
            CloseHandle(h);
        } else reply.last_error = GetLastError();
        CloseHandle(start.entered);
    } else reply.last_error = GetLastError();
    SetLastError(saved);
    return NtCallbackReturn(&reply, sizeof(reply), 0);
}

__declspec(dllexport) int start_rust(void)
{
    LONG status = __wine_init_unix_call();
    if (status) {
        fprintf(stderr, "WoW64 Unix initialization failed: %#lx\n", (ULONG)status);
        return 1;
    }
    const BYTE *exe = (const BYTE *)GetModuleHandleW(NULL);
    const IMAGE_NT_HEADERS *nt = (const void *)(exe + ((const IMAGE_DOS_HEADER *)exe)->e_lfanew);
    DWORD laa = !!(nt->FileHeader.Characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE);
    if (laa != WINELIB_LAA) {
        fputs("winelib: wrong PE32 address policy\n", stderr);
        return 1;
    }
    struct startup args = {
        WINELIB_BRIDGE_VERSION, WINELIB_TAG, WINELIB_COUNT, GetCurrentThreadId(), 1,
        (uintptr_t)create_worker, WINELIB_CALLBACKS, laa, { WINELIB_DISPATCHERS }
    };
    status = __wine_unix_call_dispatcher(__wine_unixlib_handle, 0, &args);
    if (status || GetCurrentThreadId() != args.windows_tid) {
        fprintf(stderr, "WoW64 Rust startup failed: %#lx (check paired bindings and memory policy)\n", (ULONG)status);
        return 1;
    }
    return args.exit_code;
}
