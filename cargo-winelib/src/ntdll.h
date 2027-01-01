/* Runtime-only discovery of Wine's Unix ntdll.so. No build-time Wine path is
 * ever baked into an artifact. Callers define _GNU_SOURCE before including.
 *
 * Resolution order (shared with cargo-winelib's Wine::discover_runtime):
 *  1. WINE_LIBDIR, WINELIB_WINE_ROOT, WINELOADER: explicit, fail-closed.
 *  2. Otherwise: PATH (wine64 then wine per directory), /opt/wine-devel,
 *     /opt/wine-staging, /opt/wine-stable, /Applications/Wine *.app (macOS),
 *     then the distribution defaults.
 */
#ifndef WINELIB_NTDLL_H
#define WINELIB_NTDLL_H

#ifdef __APPLE__
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#endif

#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int winelib_ntdll_regular(const char *path)
{
    struct stat st;
    return !stat(path, &st) && S_ISREG(st.st_mode);
}

/* Concatenate with exactly one slash; empty components are not expected. */
static char *winelib_ntdll_join(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    while (la > 1 && a[la - 1] == '/') --la;
    int need_slash = !(la == 1 && a[0] == '/');
    char *out = malloc(la + (size_t)need_slash + lb + 1);
    if (!out) return NULL;
    memcpy(out, a, la);
    if (need_slash) out[la] = '/';
    memcpy(out + la + (size_t)need_slash, b, lb + 1);
    return out;
}

static char *winelib_ntdll_under(const char *a, const char *b, const char *c)
{
    char *ab = winelib_ntdll_join(a, b);
    if (!ab) return NULL;
    char *out = winelib_ntdll_join(ab, c);
    free(ab);
    return out;
}

/* Arch-appropriate library directories under a Wine prefix, in order. */
static const char *const *winelib_ntdll_subdirs(const char *arch_dir)
{
    static const char *const x86_64[] = { "lib/wine", "lib64/wine", "lib/x86_64-linux-gnu/wine", NULL };
    static const char *const aarch64[] = { "lib/wine", "lib64/wine", "lib/aarch64-linux-gnu/wine", NULL };
    static const char *const i386[] = { "lib/wine", "lib32/wine", "lib/i386-linux-gnu/wine", NULL };
    if (!strcmp(arch_dir, "i386-unix")) return i386;
    if (!strcmp(arch_dir, "aarch64-unix")) return aarch64;
    return x86_64;
}

/* First <root>/<subdir>/<arch_dir>/ntdll.so that is a regular file. */
static char *winelib_ntdll_find(const char *root, const char *arch_dir)
{
    for (const char *const *sub = winelib_ntdll_subdirs(arch_dir); *sub; ++sub) {
        char *dir = winelib_ntdll_under(root, *sub, arch_dir);
        if (!dir) return NULL;
        char *path = winelib_ntdll_join(dir, "ntdll.so");
        free(dir);
        if (!path) return NULL;
        if (winelib_ntdll_regular(path)) return path;
        free(path);
    }
    return NULL;
}

/* Takes ownership of path. */
static void *winelib_ntdll_open(char *path)
{
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    if (!handle) fprintf(stderr, "winelib: dlopen(%s): %s\n", path, dlerror());
    free(path);
    return handle;
}

/* Loader names to probe inside one PATH directory. */
static const char *const *winelib_ntdll_names(const char *arch_dir)
{
    static const char *const x86_64[] = { "wine64", "wine", NULL };
    static const char *const i386[] = { "wine", NULL };
    return strcmp(arch_dir, "i386-unix") ? x86_64 : i386;
}

/* Prefix of a loader <root>/bin/<name>, <root>/lib{,64,32}/wine/<name> (Debian,
 * Proton) or <root>/lib{,64,32}/wine/<arch_dir>/<name> (Wine 12, where the
 * loader sits beside ntdll.so). */
static char *winelib_ntdll_root(const char *loader, const char *arch_dir)
{
    const char *cut = strrchr(loader, '/');
    if (!cut || cut == loader) return NULL;
    size_t len = (size_t)(cut - loader);
    char *dir = malloc(len + 1);
    if (!dir) return NULL;
    memcpy(dir, loader, len);
    dir[len] = 0;
    char arch_lib[64], arch_wide[64], arch_multi[96];
    const char *wide = strcmp(arch_dir, "i386-unix") ? "lib64" : "lib32";
    const char *multi = strcmp(arch_dir, "i386-unix") ? "lib/x86_64-linux-gnu" : "lib/i386-linux-gnu";
    if (snprintf(arch_lib, sizeof(arch_lib), "/lib/wine/%s", arch_dir) >= (int)sizeof(arch_lib) ||
        snprintf(arch_wide, sizeof(arch_wide), "/%s/wine/%s", wide, arch_dir) >= (int)sizeof(arch_wide) ||
        snprintf(arch_multi, sizeof(arch_multi), "/%s/wine/%s", multi, arch_dir) >= (int)sizeof(arch_multi)) {
        free(dir);
        return NULL;
    }
    const char *const strips[] = {
        arch_lib, arch_wide, arch_multi,
        "/lib/wine", "/lib64/wine", "/lib32/wine",
        "/lib/x86_64-linux-gnu/wine", "/lib/i386-linux-gnu/wine",
        "/bin-wow64", "/bin"
    };
    for (size_t i = 0; i < sizeof(strips) / sizeof(strips[0]); ++i) {
        size_t sl = strlen(strips[i]);
        if (len < sl || memcmp(dir + len - sl, strips[i], sl)) continue;
        size_t rl = len - sl;
        while (rl > 1 && dir[rl - 1] == '/') --rl;
        if (rl == 0) {
            dir[0] = '/';
            dir[1] = 0;
        } else {
            dir[rl] = 0;
        }
        return dir;
    }
    free(dir);
    return NULL;
}

/* Resolve a loader pathname to ntdll.so: try realpath, then the given path. */
static char *winelib_ntdll_from_loader(const char *loader, const char *arch_dir)
{
    char *real = realpath(loader, NULL);
    char *found = NULL;
    if (real) {
        char *root = winelib_ntdll_root(real, arch_dir);
        if (root) {
            found = winelib_ntdll_find(root, arch_dir);
            free(root);
        }
        free(real);
    }
    if (!found && strcmp(loader, "/")) {
        char *root = winelib_ntdll_root(loader, arch_dir);
        if (root) {
            found = winelib_ntdll_find(root, arch_dir);
            free(root);
        }
    }
    return found;
}

/* Load <arch_dir>/ntdll.so ("x86_64-unix" or "i386-unix") from the runtime
 * Wine installation. Returns NULL after printing the reason. */
static void *winelib_load_ntdll(const char *arch_dir)
{
    /* Explicit overrides: fail closed, never fall back to another prefix. */
    const char *lib = getenv("WINE_LIBDIR");
    if (lib) {
        if (!*lib) {
            fprintf(stderr, "winelib: WINE_LIBDIR is empty\n");
            return NULL;
        }
        char *path = winelib_ntdll_join(lib, arch_dir);
        if (!path) return NULL;
        char *ntdll = winelib_ntdll_join(path, "ntdll.so");
        free(path);
        if (!ntdll) return NULL;
        if (!winelib_ntdll_regular(ntdll)) {
            fprintf(stderr, "winelib: %s is not a Wine Unix library directory: %s missing\n", lib, ntdll);
            free(ntdll);
            return NULL;
        }
        return winelib_ntdll_open(ntdll);
    }
    const char *root = getenv("WINELIB_WINE_ROOT");
    if (root) {
        if (!*root) {
            fprintf(stderr, "winelib: WINELIB_WINE_ROOT is empty\n");
            return NULL;
        }
        char *ntdll = winelib_ntdll_find(root, arch_dir);
        if (!ntdll) {
            fprintf(stderr, "winelib: WINELIB_WINE_ROOT=%s has no %s/ntdll.so\n", root, arch_dir);
            return NULL;
        }
        return winelib_ntdll_open(ntdll);
    }
    const char *loader = getenv("WINELOADER");
    if (loader) {
        if (!*loader) {
            fprintf(stderr, "winelib: WINELOADER is empty\n");
            return NULL;
        }
        char *ntdll = winelib_ntdll_from_loader(loader, arch_dir);
        if (!ntdll) {
            fprintf(stderr, "winelib: WINELOADER=%s does not belong to a Wine installation with %s/ntdll.so\n",
                    loader, arch_dir);
            return NULL;
        }
        return winelib_ntdll_open(ntdll);
    }

    /* Automatic discovery: PATH first, per directory. */
    const char *path = getenv("PATH");
    if (path) {
        char *copy = strdup(path);
        if (!copy) return NULL;
        char *save = NULL;
        for (char *entry = strtok_r(copy, ":", &save); entry; entry = strtok_r(NULL, ":", &save)) {
            if (!*entry) continue;
            for (const char *const *name = winelib_ntdll_names(arch_dir); *name; ++name) {
                char *cand = winelib_ntdll_join(entry, *name);
                if (!cand) break;
                struct stat st;
                int ok = !stat(cand, &st) && S_ISREG(st.st_mode) && !access(cand, X_OK);
                if (ok) {
                    char *ntdll = winelib_ntdll_from_loader(cand, arch_dir);
                    if (ntdll) {
                        free(cand);
                        free(copy);
                        return winelib_ntdll_open(ntdll);
                    }
                }
                free(cand);
            }
        }
        free(copy);
    }
    static const char *const opt[] = { "/opt/wine-devel", "/opt/wine-staging", "/opt/wine-stable" };
    for (size_t i = 0; i < 3; ++i) {
        char *ntdll = winelib_ntdll_find(opt[i], arch_dir);
        if (ntdll) return winelib_ntdll_open(ntdll);
    }
#ifdef __APPLE__
    static const char *const macos[] = {
        "/Applications/Wine Devel.app/Contents/Resources/wine",
        "/Applications/Wine Staging.app/Contents/Resources/wine",
        "/Applications/Wine Stable.app/Contents/Resources/wine",
        "/Applications/Wine Crossover.app/Contents/Resources/wine"
    };
    for (size_t i = 0; i < sizeof(macos) / sizeof(macos[0]); ++i) {
        char *ntdll = winelib_ntdll_find(macos[i], arch_dir);
        if (ntdll) return winelib_ntdll_open(ntdll);
    }
#endif
    static const char *const distro_x86_64[] = { "/usr/lib/x86_64-linux-gnu/wine", "/usr/lib64/wine", "/usr/lib/wine", NULL };
    static const char *const distro_i386[] = { "/usr/lib/i386-linux-gnu/wine", "/usr/lib32/wine", "/usr/lib/wine", NULL };
    const char *const *distro = strcmp(arch_dir, "i386-unix") ? distro_x86_64 : distro_i386;
    for (; *distro; ++distro) {
        char *ntdll = winelib_ntdll_under(*distro, arch_dir, "ntdll.so");
        if (!ntdll) return NULL;
        if (winelib_ntdll_regular(ntdll)) return winelib_ntdll_open(ntdll);
        free(ntdll);
    }
#ifdef __APPLE__
    fprintf(stderr, "winelib: cannot find %s/ntdll.so on PATH, under /opt/wine-{devel,staging,stable}, "
                    "/Applications/Wine *.app or the system library directories; set WINE_LIBDIR or WINELIB_WINE_ROOT\n", arch_dir);
#else
    fprintf(stderr, "winelib: cannot find %s/ntdll.so on PATH, under /opt/wine-{devel,staging,stable} "
                    "or the system library directories; set WINE_LIBDIR or WINELIB_WINE_ROOT\n", arch_dir);
#endif
    return NULL;
}

#endif /* WINELIB_NTDLL_H */
