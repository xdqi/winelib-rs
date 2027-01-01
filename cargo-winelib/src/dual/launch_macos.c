/* Lightweight macOS launcher for mixed-memory default-bundle dual applications.
 * Loads the application dylib once, runs pre-Wine selection, then boots Wine in
 * the chosen backend reusing the same already-loaded dylib instance. */
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#include <dlfcn.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "ntdll.h"

struct wine_preload_info {
    void *addr;
    size_t size;
};

__asm__(
    ".zerofill WINE_RESERVE,WINE_RESERVE,_winelib_reserve,0x1fffff000,12\n"
    ".zerofill WINE_TOP_DOWN,WINE_TOP_DOWN,_winelib_top_down,0x1ff0000,12\n"
);

static const struct wine_preload_info preload_table[] = {
    { (void *)0x0000000000001000ULL, 0x1fffff000ULL },
    { (void *)0x00007ff000000000ULL, 0x001ff0000ULL },
    { NULL, 0 },
};

__attribute__((used, visibility("default")))
const struct wine_preload_info *wine_main_preload_info = preload_table;

#ifndef UNIX_ARCH_DIR
#define UNIX_ARCH_DIR "x86_64-unix"
#endif

static void *load(const char *path)
{
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    if (!handle) {
        fprintf(stderr, "winelib: dlopen(%s): %s\n", path, dlerror());
        exit(1);
    }
    return handle;
}

/* Rosetta 2 keeps an extra idle runtime thread in translated processes, so
 * compare against the thread count captured before running user selection. */
static int thread_count(void)
{
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) return -1;
    for (mach_msg_type_number_t i = 0; i < count; ++i)
        mach_port_deallocate(mach_task_self(), threads[i]);
    if (threads)
        mach_vm_deallocate(mach_task_self(), (mach_vm_address_t)threads,
                           (mach_vm_size_t)count * sizeof(thread_t));
    return (int)count;
}

static int prepend_winedllpath(const char *dir)
{
    const char *old_path = getenv("WINEDLLPATH");
    if (old_path && *old_path) {
        char *joined = NULL;
        if (asprintf(&joined, "%s:%s", dir, old_path) < 0) return 0;
        int rc = setenv("WINEDLLPATH", joined, 1);
        free(joined);
        return rc == 0;
    }
    return setenv("WINEDLLPATH", dir, 1) == 0;
}

static int is_exec_file(const char *path)
{
    struct stat st;
    return !stat(path, &st) && S_ISREG(st.st_mode) && !access(path, X_OK);
}

static int extract_wine_root(const char *ntdll_dir, char *root_out, size_t cap)
{
    static const char *const suffixes[] = {
        "/lib/wine/x86_64-unix",
        "/lib64/wine/x86_64-unix",
        "/lib/x86_64-linux-gnu/wine/x86_64-unix",
    };
    size_t dlen = strlen(ntdll_dir);
    for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); ++i) {
        size_t slen = strlen(suffixes[i]);
        if (dlen >= slen && !strcmp(ntdll_dir + dlen - slen, suffixes[i])) {
            size_t rlen = dlen - slen;
            if (!rlen) {
                if (cap < 2) return 0;
                strcpy(root_out, "/");
                return 1;
            }
            if (rlen >= cap) return 0;
            memcpy(root_out, ntdll_dir, rlen);
            root_out[rlen] = 0;
            return 1;
        }
    }
    const char *env_root = getenv("WINELIB_WINE_ROOT");
    if (env_root && *env_root && strlen(env_root) < cap) {
        strcpy(root_out, env_root);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    for (size_t i = 0; preload_table[i].size; ++i) {
        if (mmap(preload_table[i].addr, preload_table[i].size, PROT_NONE,
                 MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) != preload_table[i].addr) {
            fputs("winelib: cannot reserve Wine address space\n", stderr);
            return 1;
        }
    }

    uint32_t size = PATH_MAX;
    char *raw = malloc(size);
    if (!raw) return 1;
    if (_NSGetExecutablePath(raw, &size) != 0) {
        if (!size) {
            free(raw);
            return 1;
        }
        char *grown = realloc(raw, size);
        if (!grown) {
            free(raw);
            return 1;
        }
        raw = grown;
        if (_NSGetExecutablePath(raw, &size) != 0) {
            free(raw);
            return 1;
        }
    }
    char *dir = realpath(raw, NULL);
    free(raw);
    if (!dir || !strrchr(dir, '/')) return 1;
    *strrchr(dir, '/') = 0;

    char *so_path = NULL, *pe_win64 = NULL, *pe_wow64 = NULL;
    if (asprintf(&so_path, "%s/%s", dir, APP_SO_NAME) < 0 ||
        asprintf(&pe_win64, "%s/%s", dir, APP_PE_WIN64) < 0 ||
        asprintf(&pe_wow64, "%s/%s", dir, APP_PE_WOW64) < 0)
        return 1;
    if (dlopen(so_path, RTLD_NOLOAD | RTLD_NOW)) {
        fprintf(stderr, "winelib: unexpected preloaded application\n");
        return 1;
    }
    void *image = load(so_path);
    int (*select_fn)(int *) = dlsym(image, "winelib_dual_select");
    void *win64_table = dlsym(image, "__wine_unix_call_funcs");
    void *wow64_table = dlsym(image, "__wine_unix_call_wow64_funcs");
    Dl_info info, table_info;
    if (!select_fn || !win64_table || !wow64_table ||
        !dladdr((const void *)(uintptr_t)select_fn, &info) || !info.dli_fbase ||
        !dladdr(win64_table, &table_info) || table_info.dli_fbase != info.dli_fbase ||
        !dladdr(wow64_table, &table_info) || table_info.dli_fbase != info.dli_fbase) {
        fprintf(stderr, "winelib: missing or foreign winelib_dual_select\n");
        return 1;
    }

    int baseline = thread_count();
    if (baseline < 1) {
        fputs("winelib: cannot count process threads\n", stderr);
        return 1;
    }
    int exit_code = 1;
    int choice = select_fn(&exit_code);
    if (choice == 0) return exit_code;
    if (choice != 1 && choice != 2) {
        fprintf(stderr, "winelib: dual backend selection failed\n");
        return 1;
    }
    if (thread_count() != baseline) {
        fprintf(stderr, "winelib: dual selection must not leave background threads running\n");
        return 1;
    }

    int wow64 = choice == 2;
    void *nt = winelib_load_ntdll(UNIX_ARCH_DIR);
    if (!nt) return 1;
    void (*init)(int, char **) = dlsym(nt, "__wine_main");
    if (!init) {
        fprintf(stderr, "winelib: unsupported Wine startup ABI: %s\n", dlerror());
        return 1;
    }

    char loader_buf[PATH_MAX];
    char *loader_arg = argv[0];
    Dl_info nt_info;
    if (dladdr((const void *)(uintptr_t)init, &nt_info) && nt_info.dli_fname) {
        char real_nt[PATH_MAX];
        const char *nt_path = realpath(nt_info.dli_fname, real_nt) ? real_nt : nt_info.dli_fname;
        const char *slash = strrchr(nt_path, '/');
        if (slash && slash > nt_path) {
            size_t dlen = (size_t)(slash - nt_path);
            char ntdll_dir[PATH_MAX];
            if (dlen < sizeof(ntdll_dir)) {
                memcpy(ntdll_dir, nt_path, dlen);
                ntdll_dir[dlen] = 0;
                int ln = snprintf(loader_buf, sizeof(loader_buf), "%s/wine", ntdll_dir);
                if (ln > 0 && (size_t)ln < sizeof(loader_buf) && is_exec_file(loader_buf)) {
                    loader_arg = loader_buf;
                }
                char wine_root[PATH_MAX];
                if (extract_wine_root(ntdll_dir, wine_root, sizeof(wine_root))) {
                    const char *rsep = !strcmp(wine_root, "/") ? "" : "/";
                    char tool[PATH_MAX];
                    if (!getenv("WINELOADER") &&
                        snprintf(tool, sizeof(tool), "%s%sbin/wine", wine_root, rsep) < (int)sizeof(tool) &&
                        is_exec_file(tool) && setenv("WINELOADER", tool, 0)) {
                        return 1;
                    }
                    if (!getenv("WINESERVER") &&
                        snprintf(tool, sizeof(tool), "%s%sbin/wineserver", wine_root, rsep) < (int)sizeof(tool) &&
                        is_exec_file(tool) && setenv("WINESERVER", tool, 0)) {
                        return 1;
                    }
                }
            }
        }
    }

    if (setenv("WINELOADERNOEXEC", "1", 1)) return 1;
    if (setenv("WINEARCH", wow64 ? "wow64" : "win64", 0)) return 1;
    if (!prepend_winedllpath(dir)) return 1;
    char *entry = wow64 ? pe_wow64 : pe_win64;

    char **args = calloc((size_t)argc + 2, sizeof(*args));
    if (!args) return 1;
    args[0] = loader_arg;
    args[1] = entry;
    for (int i = 1; i < argc; ++i) args[i + 1] = argv[i];
    init(argc + 1, args);
    fprintf(stderr, "winelib: Wine startup unexpectedly returned\n");
    return 1;
}
