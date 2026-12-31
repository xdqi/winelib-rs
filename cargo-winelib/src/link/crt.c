/* Clean-room minimal Wine EXE CRT for winelib-rs.
 *
 * Wine's PE loader maps the .exe.so, relocates it against
 * __wine_spec_pe_header and calls AddressOfEntryPoint (a Win32 call, with
 * the PEB as the first argument). The Unix loader has already run every
 * glibc constructor except the ones that cargo-winelib deferred by renaming
 * their dynamic tags; those run here, on the Wine main thread and after the
 * Windows environment is usable, before the application's main.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(__x86_64__)
#define WINELIB_ABI __attribute__((ms_abi, force_align_arg_pointer))
#elif defined(__i386__)
#define WINELIB_ABI __attribute__((stdcall, force_align_arg_pointer))
#else
#error "winelib-rs supports only x86_64 and i386 Unix sides"
#endif

/* Private thunks emitted by the generated import spec. They never share a
 * name with libc or with the application's own imports. */
extern char *WINELIB_ABI __winelib_crt_GetCommandLineA(void);
extern void WINELIB_ABI __winelib_crt_ExitProcess(unsigned int status)
    __attribute__((noreturn));
extern int WINELIB_ENTRY_MAIN(int argc, char **argv);

/* Dynamic tags that glibc does not interpret. soname.rs renames DT_INIT,
 * DT_INIT_ARRAY and DT_INIT_ARRAYSZ to these values in the module's own
 * PT_DYNAMIC so that glibc skips them. */
#define DT_DEFERRED_INIT 0x60009996u
#define DT_DEFERRED_INIT_ARRAY 0x60009994u
#define DT_DEFERRED_INIT_ARRAYSZ 0x60009995u

static int has_tag(const ElfW(Dyn) *entry, uint64_t tag)
{
    return (uint64_t)(ElfW(Addr))entry->d_tag == tag;
}

static void run_deferred_ctors(int argc, char **argv, char **envp)
{
    Dl_info info;
    struct link_map *map = NULL;
    const ElfW(Dyn) *dynamic;
    const ElfW(Addr) *init_array = NULL;
    size_t init_array_size = 0;

    if (!dladdr1((void *)&run_deferred_ctors, &info, (void **)&map, RTLD_DL_LINKMAP)
        || !map || !map->l_ld)
        return;

    for (dynamic = map->l_ld; dynamic->d_tag != DT_NULL; dynamic++)
    {
        if (has_tag(dynamic, DT_DEFERRED_INIT))
        {
            /* DT_INIT holds an address relative to the load base. */
            if (dynamic->d_un.d_ptr)
                ((void (*)(int, char **, char **))(uintptr_t)(map->l_addr + dynamic->d_un.d_ptr))(
                    argc, argv, envp);
        }
        else if (has_tag(dynamic, DT_DEFERRED_INIT_ARRAY))
            init_array = (const ElfW(Addr) *)(uintptr_t)(map->l_addr + dynamic->d_un.d_ptr);
        else if (has_tag(dynamic, DT_DEFERRED_INIT_ARRAYSZ))
            init_array_size = dynamic->d_un.d_val;
    }

    /* Entries were relocated by the Unix loader; skip padding and the
     * MIPS-style -1 terminator some linkers emit. Pass (argc, argv, envp)
     * matching glibc's call_init so Rust's ARGV_INIT_ARRAY captures args. */
    if (init_array)
    {
        size_t i, count = init_array_size / sizeof(*init_array);
        for (i = 0; i < count; i++)
        {
            uintptr_t function = (uintptr_t)init_array[i];
            if (function && function != (uintptr_t)-1)
                ((void (*)(int, char **, char **))function)(argc, argv, envp);
        }
    }
}

/* Copy one argument from *cursor to *store (when store is non-NULL) using the
 * Win32 command-line rules: whitespace outside quotes separates arguments,
 * a doubled quote inside quotes is a literal quote, and 2n backslashes
 * before a quote yield n backslashes while 2n+1 yield n backslashes and a
 * literal quote. Returns 0 at the end of the command line. */
static int next_argument(const char **cursor, char **store)
{
    const char *p = *cursor;
    char *out = store ? *store : NULL;
    size_t length = 0;
    int quoted = 0;
    int literal_quote = 0;

    while (*p == ' ' || *p == '\t') p++;
    if (!*p)
    {
        *cursor = p;
        return 0;
    }

    for (; *p; p++)
    {
        if (!quoted && (*p == ' ' || *p == '\t')) break;

        if (*p == '\\')
        {
            size_t backslashes = 1;
            size_t keep;
            while (p[backslashes] == '\\') backslashes++;
            keep = p[backslashes] == '"' ? backslashes / 2 : backslashes;
            literal_quote = p[backslashes] == '"' && (backslashes & 1);
            if (out)
                while (keep--) out[length++] = '\\';
            else
                length += keep;
            p += backslashes - 1;
            continue;
        }

        if (*p == '"')
        {
            if (literal_quote)
                literal_quote = 0;
            else if (quoted && p[1] == '"')
            {
                p++;
            }
            else
            {
                quoted = !quoted;
                continue;
            }
        }

        if (out)
            out[length++] = *p;
        else
            length++;
    }

    *cursor = p;
    if (out)
    {
        out[length] = 0;
        *store = out + length + 1;
    }
    return 1;
}

/* Build a Unix style argv from a Win32 command line. The result is
 * NULL-terminated and owned by the caller. */
static char **parse_cmdline(const char *cmd, int *out_argc)
{
    char **argv;
    char *store;
    int argc = 0;
    size_t size;
    size_t i;

    const char *start = cmd;

    if (!cmd) cmd = "";
    start = cmd;
    size = strlen(cmd) + 1;
    while (next_argument(&cmd, NULL)) argc++;

    /* Unquoting never lengthens an argument; one NUL per argument is enough. */
    argv = (char **)malloc(((size_t)argc + 1) * sizeof(*argv) + size + (size_t)argc);
    if (!argv) return NULL;
    store = (char *)(argv + argc + 1);
    cmd = start;
    for (i = 0; (int)i < argc; i++)
    {
        argv[i] = store;
        if (!next_argument(&cmd, &store)) break;
    }
    argv[i] = NULL;
    *out_argc = (int)i;
    return argv;
}

__attribute__((visibility("hidden"))) void WINELIB_ABI __wine_spec_exe_entry(void *peb)
{
    int argc = 0;
    char **argv;
    int status;

    (void)peb;
    argv = parse_cmdline(__winelib_crt_GetCommandLineA(), &argc);
    if (!argv)
        __winelib_crt_ExitProcess(1);
    run_deferred_ctors(argc, argv, environ);
    status = WINELIB_ENTRY_MAIN(argc, argv);
    /* Keep argv alive until ExitProcess terminates the process in case any
     * deferred destructor or exit handler inspects std::env::args(). */
    __winelib_crt_ExitProcess((unsigned int)status);
}
