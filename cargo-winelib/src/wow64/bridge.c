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

#if !defined(WINELIB_BRIDGE_VERSION) || WINELIB_BRIDGE_VERSION != 2
#error "WoW64 protocol mismatch: rebuild with a matching winelib-bindgen"
#endif

struct startup {
    uint32_t version, tag, count, windows_tid;
    int32_t exit_code;
    uint32_t dispatchers[WINELIB_COUNT];
};
_Static_assert(sizeof(void *) == 4 && sizeof(struct startup) == 20 + 4 * WINELIB_COUNT,
               "invalid PE32 startup layout");

__declspec(dllexport) int start_rust(void)
{
    LONG status = __wine_init_unix_call();
    if (status) {
        fprintf(stderr, "WoW64 Unix initialization failed: %#lx\n", (ULONG)status);
        return 1;
    }
    struct startup args = {
        WINELIB_BRIDGE_VERSION, WINELIB_TAG, WINELIB_COUNT, GetCurrentThreadId(), 1,
        { WINELIB_DISPATCHERS }
    };
    status = __wine_unix_call_dispatcher(__wine_unixlib_handle, 0, &args);
    if (status || GetCurrentThreadId() != args.windows_tid) {
        fprintf(stderr, "WoW64 Rust startup failed: %#lx (check paired bindings)\n", (ULONG)status);
        return 1;
    }
    return args.exit_code;
}
