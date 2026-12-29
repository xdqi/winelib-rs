/* PE32 half of the WoW64 round-trip test. */
#include <windows.h>
#include <wtypesbase.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "guest.pe32.h"

/* Wine 10 winecrt0 private Unix-call ABI. */
extern LONG WINAPI __wine_init_unix_call(void);
extern uint64_t __wine_unixlib_handle;
extern LONG (WINAPI *__wine_unix_call_dispatcher)(uint64_t, unsigned int, void *);

enum { START, NESTED, DLL_CALLBACK };
#ifdef CUSTOM_DLL
#include "wow64.pe32.h"
static LONG winelib_Sample_callback(void *packet)
{
    return __wine_unix_call_dispatcher(__wine_unixlib_handle, DLL_CALLBACK, packet);
}
#endif
struct startup {
    uint64_t callback;
    uint64_t api_callback;
    uint32_t windows_tid;
    int32_t exit_code;
#ifdef MIXED
    uint64_t native_callback;
#elif defined(CUSTOM_DLL)
    uint64_t dll_callback;
#endif
};
struct packet {
    BLOB data;
    uint32_t value;
    uint32_t product;
    SYSTEMTIME *time;
};
struct call {
    uint64_t callback; /* Wine dispatch_callback_params */
    struct packet *packet;
    uint32_t windows_tid;
};
struct reply {
    uint32_t value;
    uint32_t linux_tid;
};
_Static_assert(sizeof(void *) == 4, "requires PE32");
#ifdef MIXED
_Static_assert(sizeof(struct startup) == 32 && offsetof(struct startup, native_callback) == 24,
               "mixed startup layout");
#elif defined(CUSTOM_DLL)
_Static_assert(sizeof(struct startup) == 32 && offsetof(struct startup, dll_callback) == 24,
               "custom DLL startup layout");
#else
_Static_assert(sizeof(struct startup) == 24, "startup layout");
#endif
_Static_assert(sizeof(struct call) == 16 &&
               offsetof(struct call, packet) == 8 && sizeof(struct reply) == 8, "wire layout");
_Static_assert(sizeof(struct packet) == 20 && _Alignof(struct packet) == 4 &&
               offsetof(struct packet, product) == 12 && offsetof(struct packet, time) == 16,
               "packet layout");
_Static_assert(sizeof(BLOB) == 8 && offsetof(BLOB, pBlobData) == 4, "BLOB layout");
_Static_assert(sizeof(SYSTEMTIME) == 16 && _Alignof(SYSTEMTIME) == 2 &&
               offsetof(SYSTEMTIME, wMilliseconds) == 14, "SYSTEMTIME layout");

static int writable(const void *ptr, uint32_t length)
{
    MEMORY_BASIC_INFORMATION info;
    if (!ptr || !length || VirtualQuery(ptr, &info, sizeof(info)) != sizeof(info) ||
        info.State != MEM_COMMIT || info.Protect != PAGE_READWRITE)
        return 0;

    /* Suballocations can start in the middle of the page reported by VirtualQuery. */
    uintptr_t offset = (uintptr_t)ptr - (uintptr_t)info.BaseAddress;
    return offset < info.RegionSize && length <= info.RegionSize - offset;
}

static LONG WINAPI dispatch(void *data, ULONG size)
{
    const struct call *call = data;
    if (size != sizeof(*call) || call->windows_tid != GetCurrentThreadId())
        return NtCallbackReturn(NULL, 0, (LONG)0xc000000d); /* STATUS_INVALID_PARAMETER */

    struct packet *packet = call->packet;
    if ((uintptr_t)packet % _Alignof(struct packet) || !writable(packet, sizeof(*packet)) ||
        (uintptr_t)packet->time % _Alignof(SYSTEMTIME) || !writable(packet->time, sizeof(*packet->time)) ||
        !writable(packet->data.pBlobData, packet->data.cbSize))
        return NtCallbackReturn(NULL, 0, (LONG)0xc000000d); /* STATUS_INVALID_PARAMETER */

    /* Rust has already called the generated Windows bindings on this thread. */
    if (packet->product != 3 * packet->value || packet->time->wMilliseconds != packet->value)
        return NtCallbackReturn(NULL, 0, (LONG)0xc000003e);

    uint8_t *bytes = packet->data.pBlobData;
    for (uint32_t i = 0; i < packet->data.cbSize; ++i) {
        if (bytes[i] != (uint8_t)(i ^ (i >> 8) ^ packet->value))
            return NtCallbackReturn(NULL, 0, (LONG)0xc000003e); /* STATUS_DATA_ERROR */
        bytes[i] ^= 0xa5;
    }

    struct reply reply = { packet->product, 0 };
    LONG status = __wine_unix_call_dispatcher(__wine_unixlib_handle, NESTED, &reply);
    if (status) return NtCallbackReturn(NULL, 0, status);
    packet->product = reply.value; /* Write back the nested result. */
    reply.value += 4;
    return NtCallbackReturn(&reply, sizeof(reply), 0);
}

#ifdef MIXED
__declspec(dllexport) int start_mixed(uintptr_t native_callback)
#else
__declspec(dllexport) int start_rust(void)
#endif
{
    LONG status = __wine_init_unix_call();
    if (status) {
        fprintf(stderr, "Unix library initialization failed: %#lx\n", (ULONG)status);
        return 1;
    }

    struct startup startup = {
        (uintptr_t)dispatch, (uintptr_t)winelib_wow64_dispatch, GetCurrentThreadId(), 1,
#ifdef MIXED
        native_callback,
#elif defined(CUSTOM_DLL)
        (uintptr_t)winelib_Sample_dispatch,
#endif
    };
    status = __wine_unix_call_dispatcher(__wine_unixlib_handle, START, &startup);
    if (status || GetCurrentThreadId() != startup.windows_tid) {
        fprintf(stderr, "Rust bridge failed: status=%#lx\n", (ULONG)status);
        return 1;
    }
    return startup.exit_code;
}
