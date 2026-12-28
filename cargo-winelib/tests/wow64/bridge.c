/* PE32 half of the WoW64 round-trip test. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>

/* Wine 10 winecrt0 private Unix-call ABI. */
extern LONG WINAPI __wine_init_unix_call(void);
extern uint64_t __wine_unixlib_handle;
extern LONG (WINAPI *__wine_unix_call_dispatcher)(uint64_t, unsigned int, void *);
NTSYSAPI LONG NTAPI NtCallbackReturn(void *, ULONG, LONG);

enum { START, NESTED };
struct startup {
    uint64_t callback;
    uint32_t windows_tid;
    int32_t exit_code;
};
struct call {
    uint64_t callback; /* Wine dispatch_callback_params */
    uint32_t value;
    uint32_t windows_tid;
    uint32_t buffer;
    uint32_t length;
};
struct reply {
    uint32_t value;
    uint32_t linux_tid;
};
_Static_assert(sizeof(void *) == 4, "requires PE32");
_Static_assert(sizeof(struct startup) == 16 && sizeof(struct call) == 24 &&
               sizeof(struct reply) == 8, "wire layout");

static LONG WINAPI dispatch(void *data, ULONG size)
{
    const struct call *call = data;
    if (size != sizeof(*call) || call->windows_tid != GetCurrentThreadId())
        return NtCallbackReturn(NULL, 0, (LONG)0xc000000d); /* STATUS_INVALID_PARAMETER */

    uint8_t *bytes = (uint8_t *)(uintptr_t)call->buffer;
    MEMORY_BASIC_INFORMATION info;
    if (!bytes || !call->length || VirtualQuery(bytes, &info, sizeof(info)) != sizeof(info) ||
        info.State != MEM_COMMIT || info.Protect != PAGE_READWRITE)
        return NtCallbackReturn(NULL, 0, (LONG)0xc000000d); /* STATUS_INVALID_PARAMETER */

    /* Suballocations can start in the middle of the page reported by VirtualQuery. */
    uintptr_t offset = (uintptr_t)bytes - (uintptr_t)info.BaseAddress;
    if (offset >= info.RegionSize || call->length > info.RegionSize - offset)
        return NtCallbackReturn(NULL, 0, (LONG)0xc000000d); /* STATUS_INVALID_PARAMETER */

    for (uint32_t i = 0; i < call->length; ++i) {
        if (bytes[i] != (uint8_t)(i ^ (i >> 8) ^ call->value))
            return NtCallbackReturn(NULL, 0, (LONG)0xc000003e); /* STATUS_DATA_ERROR */
        bytes[i] ^= 0xa5;
    }

    struct reply reply = { MulDiv(call->value, 3, 1), 0 };
    LONG status = __wine_unix_call_dispatcher(__wine_unixlib_handle, NESTED, &reply);
    if (status) return NtCallbackReturn(NULL, 0, status);
    reply.value += 4;
    return NtCallbackReturn(&reply, sizeof(reply), 0);
}

__declspec(dllexport) int start_rust(void)
{
    LONG status = __wine_init_unix_call();
    if (status) {
        fprintf(stderr, "Unix library initialization failed: %#lx\n", (ULONG)status);
        return 1;
    }

    struct startup startup = { (uintptr_t)dispatch, GetCurrentThreadId(), 1 };
    status = __wine_unix_call_dispatcher(__wine_unixlib_handle, START, &startup);
    if (status || GetCurrentThreadId() != startup.windows_tid) {
        fprintf(stderr, "Rust bridge failed: status=%#lx\n", (ULONG)status);
        return 1;
    }
    return startup.exit_code;
}
