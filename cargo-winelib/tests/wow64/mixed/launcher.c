/* Extend the matching Wine x86 self-test, not the production Winelib entry. */
#include "wow64-test.h"
#include "winnls.h"
#include <stdint.h>

__declspec(dllimport) int start_mixed(uintptr_t);
#define PTR(p) ((ULONG64)(ULONG_PTR)(p))

struct info {
    ULONG64 base, clock, lcid;
    ULONG acp, ui_export;
    char version[32];
};
struct result {
    ULONG64 pid, tid, module, address, attached, visits, acp, system, user;
};
struct sample {
    const WCHAR *name;
    ULONG64 module, proc;
    ULONG calls;
};
static struct sample samples[] = {{.name = L"onlyk.dll"}, {.name = L"withcrt.dll"}};
static ULONG64 acp, lcid, load_dll, find_proc;
static unsigned int init_count, loads;
static BOOL initialized;
_Static_assert(sizeof(void *) == 4 && sizeof(struct info) == 64 && sizeof(struct result) == 72,
               "mixed wire layout");

static BOOL read_acp(ULONG *value)
{
    ULONG64 read = 0;
    return !pNtWow64ReadVirtualMemory64(GetCurrentProcess(), acp, value, sizeof(*value), &read) &&
           read == sizeof(*value);
}

static NTSTATUS inspect(struct info *info)
{
    /* Query the running Wine version via PE32 and cross-check the PE64 UI export. */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const char *(__cdecl *version)(void) = (void *)GetProcAddress(ntdll, "wine_get_version");
    if (!version) return STATUS_PROCEDURE_NOT_FOUND;
    const char *text = version();
    if (!text || strlen(text) >= sizeof(info->version)) return STATUS_INVALID_PARAMETER;
    memcpy(info->version, text, strlen(text) + 1);
    info->base = modules.ntdll;
    info->clock = get_proc_address64(modules.ntdll, "NtQuerySystemTime");
    info->lcid = lcid;
    info->ui_export = !!get_proc_address64(modules.ntdll, "RtlpQueryDefaultUILanguage");
    if (!info->clock || !read_acp(&info->acp)) return STATUS_UNSUCCESSFUL;
    return 0;
}

/* Both initializers return void, so check actual state and both locale queries.
 * Never retry a partial initialization or issue a PE32 callback inside call_func64. */
static NTSTATUS initialize(ULONG64 actctx, ULONG64 locale, ULONG out[4])
{
    ULONG64 empty[4] = {0};
    if (init_count || loads || !locale || !read_acp(out) || out[0]) return STATUS_INVALID_PARAMETER;
    init_count++;
    if (actctx) call_func64(actctx, 0, empty);
    call_func64(locale, 0, empty);
    if (!read_acp(out) || !out[0]) return STATUS_UNSUCCESSFUL;
    for (unsigned int i = 0; i < 2; ++i) {
        WCHAR buffer[LOCALE_NAME_MAX_LENGTH] = {0};
        UNICODE_STRING64 str = {0, sizeof(buffer), PTR(buffer)};
        ULONG64 args[] = {i ? LOCALE_CUSTOM_UI_DEFAULT : LOCALE_CUSTOM_DEFAULT, PTR(&str), 2, FALSE};
        NTSTATUS status = call_func64(lcid, 4, args);
        if (status && !i) return status;
        if (!status && (!str.Length || str.Length >= sizeof(buffer) || str.Length % sizeof(WCHAR) ||
                        buffer[str.Length / sizeof(WCHAR)] || str.Length != lstrlenW(buffer) * sizeof(WCHAR)))
            return STATUS_DATA_ERROR;
        if (i) out[2] = status; /* Rust checks the version-specific UI contract. */
        out[i ? 3 : 1] = str.Length;
    }
    initialized = TRUE;
    return 0;
}

static NTSTATUS load_sample(struct sample *sample)
{
    USHORT len = lstrlenW(sample->name) * sizeof(WCHAR);
    UNICODE_STRING64 path = {len, len + sizeof(WCHAR), PTR(sample->name)};
    static const char name[] = "CheckLocale";
    /* ANSI_STRING64 has the same wire layout, with lengths in bytes. */
    UNICODE_STRING64 ascii = {sizeof(name) - 1, sizeof(name), PTR(name)};
    ULONG64 args[] = {0, 0, PTR(&path), PTR(&sample->module)};
    loads++;
    NTSTATUS status = call_func64(load_dll, 4, args);
    if (status) return status;
    if (!sample->module) return STATUS_DLL_NOT_FOUND;
    ULONG64 lookup[] = {sample->module, PTR(&ascii), 0, PTR(&sample->proc)};
    status = call_func64(find_proc, 4, lookup);
    if (status) return status;
    if (!sample->proc || sample->proc != get_proc_address64(sample->module, name))
        return STATUS_PROCEDURE_NOT_FOUND;
    return 0;
}

static NTSTATUS visit(ULONG64 request, ULONG64 address, ULONG64 out[2])
{
    ULONG index = (ULONG)request, round = request >> 32;
    if (!initialized || index >= ARRAY_SIZE(samples) || !address || (address & 7) ||
        address > UINT32_MAX - 7 || round != samples[index].calls) return STATUS_INVALID_PARAMETER;
    struct sample *sample = &samples[index];
    NTSTATUS status;
    if (!round && (status = load_sample(sample))) return status;
    struct result result = {0};
    ULONG64 args[] = {address, PTR(&result)};
    status = call_func64(sample->proc, 2, args);
    if (status) return status;
    if (result.pid != GetCurrentProcessId() || result.tid != GetCurrentThreadId() ||
        result.module != sample->module || result.address != address || result.attached != 1 ||
        result.visits != round + 1 || result.acp != GetACP() || result.system != GetSystemDefaultLCID() ||
        result.user != GetUserDefaultLCID()) return STATUS_DATA_ERROR;
    sample->calls++;
    out[0] = result.address;
    memcpy(&out[1], (const void *)(ULONG_PTR)address, sizeof(out[1]));
    return 0;
}

static NTSTATUS WINAPI dispatch_native(void *data, ULONG size)
{
    ULONG64 words[4];
    union { struct info info; ULONG init[4]; ULONG64 sample[2]; } reply = {0};
    ULONG len;
    NTSTATUS status;
    if (!data || size != sizeof(words)) return NtCallbackReturn(NULL, 0, STATUS_INVALID_PARAMETER);
    memcpy(words, data, size);
    if ((ULONG)words[1] != GetCurrentThreadId()) return NtCallbackReturn(NULL, 0, STATUS_INVALID_PARAMETER);
    switch (words[1] >> 32) {
    case 0: status = inspect(&reply.info); len = sizeof(reply.info); break;
    case 1: status = initialize(words[2], words[3], reply.init); len = sizeof(reply.init); break;
    case 2: status = visit(words[2], words[3], reply.sample); len = sizeof(reply.sample); break;
    default: return NtCallbackReturn(NULL, 0, STATUS_INVALID_PARAMETER);
    }
    if (status) return NtCallbackReturn(NULL, 0, status);
    return NtCallbackReturn(&reply, len, 0);
}

START_TEST(wow64)
{
    init();
    ok(is_wow64 && native_machine == IMAGE_FILE_MACHINE_AMD64 && code_mem &&
       pNtWow64ReadVirtualMemory64 && LoadLibraryW(L"user32.dll"), "Missing WoW64 prerequisites\n");
    if (winetest_get_failures()) return;
    test_modules();
    test_cpu_area();
    if (winetest_get_failures()) return;
    acp = get_proc_address64(modules.ntdll, "NlsAnsiCodePage");
    lcid = get_proc_address64(modules.ntdll, "RtlLcidToLocaleName");
    load_dll = get_proc_address64(modules.ntdll, "LdrLoadDll");
    find_proc = get_proc_address64(modules.ntdll, "LdrGetProcedureAddress");
    ok(acp && lcid && load_dll && find_proc, "Missing PE64 ntdll exports\n");
    if (winetest_get_failures()) return;
    int rc = start_mixed((uintptr_t)dispatch_native);
    printf("WoW64 mixed: rc=%d init=%u loads=%u calls=%lu,%lu\n", rc, init_count, loads,
           samples[0].calls, samples[1].calls);
    ok(!rc && init_count == 1 && loads == 2 && samples[0].calls == 64 && samples[1].calls == 64,
       "Incomplete mixed round trip\n");
}
