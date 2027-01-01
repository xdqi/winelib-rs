/* Lightweight Linux launcher for mixed-memory default-bundle dual applications.
 * Loads the application DSO once, runs pre-Wine selection, then boots Wine in
 * the chosen backend reusing the same already-loaded DSO instance. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "ntdll.h"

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

static int is_single_threaded(void)
{
    DIR *tasks = opendir("/proc/self/task");
    if (!tasks) return 0;
    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(tasks))) {
        if (ent->d_name[0] == '.') continue;
        if (++count > 1) break;
    }
    closedir(tasks);
    return count == 1;
}

static int prepend_winedllpath(const char *dir)
{
    const char *old_path = getenv("WINEDLLPATH");
    if (old_path && *old_path) {
        char *joined = NULL;
        if (asprintf(&joined, "%s:%s", dir, old_path) < 0 || setenv("WINEDLLPATH", joined, 1))
            return 0;
    } else if (setenv("WINEDLLPATH", dir, 1)) {
        return 0;
    }
    return 1;
}

int main(int argc, char **argv)
{
    char *dir = realpath("/proc/self/exe", NULL);
    if (!dir || !strrchr(dir, '/')) return 1;
    *strrchr(dir, '/') = 0;

    char *so_path = NULL;
    if (asprintf(&so_path, "%s/%s", dir, APP_SO_NAME) < 0) return 1;
#ifdef DUAL_ARM64
    char *pe_win64 = NULL, *pe_wow64 = NULL, *pe_aarch64 = NULL;
    if (asprintf(&pe_win64, "%s/%s", dir, APP_PE_WIN64) < 0 ||
        asprintf(&pe_wow64, "%s/%s", dir, APP_PE_WOW64) < 0 ||
        asprintf(&pe_aarch64, "%s/%s", dir, APP_PE_AARCH64) < 0)
        return 1;
#else
    char *pe_path = NULL;
    if (asprintf(&pe_path, "%s/%s", dir, APP_PE_NAME) < 0) return 1;
#endif
    if (dlopen(so_path, RTLD_NOLOAD | RTLD_NOW)) {
        fprintf(stderr, "winelib: unexpected preloaded application\n");
        return 1;
    }
    void *image = load(so_path);
    struct link_map *map = NULL;
    int (*select_fn)(int *) = dlsym(image, "winelib_dual_select");
    Dl_info info;
    void *owner = NULL;
    if (!select_fn || dlinfo(image, RTLD_DI_LINKMAP, &map) ||
        !dladdr1((const void *)(uintptr_t)select_fn, &info, &owner, RTLD_DL_LINKMAP) ||
        owner != map) {
        fprintf(stderr, "winelib: missing or foreign winelib_dual_select\n");
        return 1;
    }

    int exit_code = 1;
    int choice = select_fn(&exit_code);
    if (choice == 0) return exit_code;
#ifdef DUAL_ARM64
    if (choice < 1 || choice > 3) {
        fprintf(stderr, "winelib: dual backend selection failed\n");
        return 1;
    }
#else
    if (choice != 1 && choice != 2) {
        fprintf(stderr, "winelib: dual backend selection failed\n");
        return 1;
    }
#endif
    if (!is_single_threaded()) {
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

    if (setenv("WINELOADERNOEXEC", "1", 1)) return 1;
#ifdef DUAL_ARM64
    if (wow64 && setenv("WINEARCH", "wow64", 0)) return 1;
    if (!prepend_winedllpath(dir)) return 1;
    char *entry = choice == 1 ? pe_win64 : (choice == 2 ? pe_wow64 : pe_aarch64);
#else
    if (wow64) {
        if (setenv("WINEARCH", "wow64", 0)) return 1;
        if (!prepend_winedllpath(dir)) return 1;
    }
    char *entry = wow64 ? pe_path : so_path;
#endif

    char **args = calloc((size_t)argc + 2, sizeof(*args));
    if (!args) return 1;
    args[0] = argv[0];
    args[1] = entry;
    for (int i = 1; i < argc; ++i) args[i + 1] = argv[i];
    init(argc + 1, args);
    fprintf(stderr, "winelib: Wine startup unexpectedly returned\n");
    return 1;
}
