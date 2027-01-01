/* The same three Wine Unix calls serve both packaging modes. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <windows.h>
#include <wtypesbase.h>
#include <stdint.h>
#include <stdio.h>

typedef LONG (WINAPI *dispatch_fn)(uint64_t, unsigned, void *);
static dispatch_fn __wine_unix_call_dispatcher;
static uint64_t __wine_unixlib_handle;

#ifdef WINELIB_SINGLE
#include "boot.h"

static int bind_application(void)
{
    const struct ticket *ticket = &winelib_ticket;
    struct binding record;
    SIZE_T n;
    MEMORY_BASIC_INFORMATION info;
    if (VirtualQuery(ticket, &info, sizeof(info)) != sizeof(info) ||
        info.AllocationBase != GetModuleHandleW(NULL) || info.Protect != PAGE_READONLY ||
        ticket->version != 1 || !ticket->page || ticket->page > INT32_MAX || ticket->page % 4096)
        return 0;
    /* A launch-specific, read-only page owned by the ELF. Use a checked
     * copy so a detached/replayed PE cannot dereference an absent page. */
    if (!ReadProcessMemory(GetCurrentProcess(), (const void *)(uintptr_t)ticket->page,
                           &record, sizeof(record), &n) || n != sizeof(record) ||
        memcmp(ticket, &record.ticket, sizeof(*ticket)) || !record.table || record.table % 8)
        return 0;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    dispatch_fn *slot = nt ? (void *)GetProcAddress(nt, "__wine_unix_call_dispatcher") : NULL;
    if (!slot || !*slot) return 0;
    __wine_unix_call_dispatcher = *slot;
    __wine_unixlib_handle = record.table;
    return 1;
}
#else
extern const IMAGE_DOS_HEADER __ImageBase;

/* Clean-room replacement for libwinecrt0's __wine_init_unix_call: ask the
 * paired x86_64-unix side to load this builtin DLL's own ELF module. */
static LONG init_paired_unix_call(void)
{
    NTSTATUS (NTAPI *query_vm)(HANDLE, const void *, ULONG, void *, SIZE_T, SIZE_T *);
    dispatch_fn *slot;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    LONG status;

    if (!nt) return (LONG)0xc0000139;
    query_vm = (void *)(uintptr_t)GetProcAddress(nt, "NtQueryVirtualMemory");
    slot = (void *)(uintptr_t)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    if (!query_vm || !slot || !*slot) return (LONG)0xc0000139;
    status = query_vm(GetCurrentProcess(), &__ImageBase, 1000, &__wine_unixlib_handle,
                      sizeof(__wine_unixlib_handle), NULL);
    if (status) return status;
    __wine_unix_call_dispatcher = *slot;
    return 0;
}
#endif
#include "bridge.h"

#ifdef WINELIB_PE64
#if !defined(WINELIB_BRIDGE_VERSION) || WINELIB_BRIDGE_VERSION != 4
#error "PE64 protocol mismatch: rebuild with a matching winelib-bindgen"
#endif
#include "callbacks.h"

struct startup {
    uint32_t version, tag, count, windows_tid;
    int32_t exit_code;
    uint32_t reserved;
    uint64_t control, callbacks;
    uint64_t dispatchers[WINELIB_COUNT];
};
_Static_assert(sizeof(void *) == 8 && sizeof(struct startup) == 40 + 8 * WINELIB_COUNT,
               "invalid PE64 startup layout");
#else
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
#endif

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

#ifndef WINELIB_SINGLE
__declspec(dllexport)
#endif
int start_rust(void)
{
    LONG status;
#ifdef WINELIB_SINGLE
    if (!bind_application()) {
        fputs("winelib: missing live WoW64 host or dispatcher\n", stderr);
        return 1;
    }
#else
    status = init_paired_unix_call();
    if (status) {
        fprintf(stderr, "WoW64 Unix initialization failed: %#lx\n", (ULONG)status);
        return 1;
    }
#endif
#ifdef WINELIB_PE64
#ifdef WINELIB_AARCH64
    const uint32_t pe64_arch = 2u;
#else
    const uint32_t pe64_arch = 0u;
#endif
    struct startup args = {
        WINELIB_BRIDGE_VERSION, WINELIB_TAG, WINELIB_COUNT, GetCurrentThreadId(), 1, pe64_arch,
        (uintptr_t)create_worker, WINELIB_CALLBACKS, { WINELIB_DISPATCHERS }
    };
#else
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
#endif
    status = __wine_unix_call_dispatcher(__wine_unixlib_handle, 0, &args);
    if (status || GetCurrentThreadId() != args.windows_tid) {
        fprintf(stderr, "WoW64 Rust startup failed: %#lx (check paired bindings and memory policy)\n", (ULONG)status);
        return 1;
    }
    return args.exit_code;
}
