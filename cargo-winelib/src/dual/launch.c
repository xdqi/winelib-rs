/* Lightweight Linux launcher for mixed-memory default-bundle dual applications.
 * Loads app/<name>.exe.so once, runs pre-Wine selection, then boots Wine in the
 * chosen backend reusing the same already-loaded DSO instance. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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

int main(int argc, char **argv)
{
    char *dir = realpath("/proc/self/exe", NULL);
    if (!dir || !strrchr(dir, '/')) return 1;
    *strrchr(dir, '/') = 0;

    char *so_path = NULL, *pe_path = NULL;
    if (asprintf(&so_path, "%s/%s", dir, APP_SO_NAME) < 0 ||
        asprintf(&pe_path, "%s/%s", dir, APP_PE_NAME) < 0)
        return 1;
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
    if (choice != 1 && choice != 2) {
        fprintf(stderr, "winelib: dual backend selection failed\n");
        return 1;
    }
    if (!is_single_threaded()) {
        fprintf(stderr, "winelib: dual selection must not leave background threads running\n");
        return 1;
    }

    int wow64 = choice == 2;
    const char *lib = getenv("WINE_LIBDIR");
    char *ntdll = DEFAULT_NTDLL;
    if (lib && *lib && asprintf(&ntdll, "%s/x86_64-unix/ntdll.so", lib) < 0) return 1;
    void *nt = load(ntdll);
    void (*init)(int, char **) = dlsym(nt, "__wine_main");
    if (!init) {
        fprintf(stderr, "winelib: unsupported Wine startup ABI: %s\n", dlerror());
        return 1;
    }

    if (setenv("WINELOADERNOEXEC", "1", 1)) return 1;
    if (wow64) {
        if (setenv("WINEARCH", "wow64", 0)) return 1;
        const char *old_path = getenv("WINEDLLPATH");
        if (old_path && *old_path) {
            char *joined = NULL;
            if (asprintf(&joined, "%s:%s", dir, old_path) < 0 || setenv("WINEDLLPATH", joined, 1))
                return 1;
        } else if (setenv("WINEDLLPATH", dir, 1)) {
            return 1;
        }
    }

    char **args = calloc((size_t)argc + 2, sizeof(*args));
    if (!args) return 1;
    args[0] = argv[0];
    args[1] = wow64 ? pe_path : so_path;
    for (int i = 1; i < argc; ++i) args[i + 1] = argv[i];
    init(argc + 1, args);
    fprintf(stderr, "winelib: Wine startup unexpectedly returned\n");
    return 1;
}
