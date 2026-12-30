/* The Linux and Winelib entry points share this one mapping. */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

extern const char __wine_spec_nt_header[];
extern int winelib_rust_main(int, char **);
#ifdef CONSTRAINED
extern int winelib_prepare_image(void);
#endif

/* winebuild --fixup-ctors defers the executable's constructors until the
 * Wine CRT runs. In particular they must not run once per entry point. */
static unsigned constructors;
static pid_t startup_tid;

static void __attribute__((constructor)) count_initialization(void)
{
    ++constructors;
}

int __attribute__((force_align_arg_pointer)) winelib_crt_main(int argc, char **argv)
{
    if (constructors != 1 || gettid() != startup_tid) {
        fprintf(stderr, "winelib: unexpected Wine CRT initialization or thread\n");
        return 1;
    }
    return winelib_rust_main(argc, argv);
}

/* name.ld reserves two whole pages at the end of .dynstr. Only the private
 * copy in the current process is ever changed; the ELF is relocatable. */
static const char storage[8192] __attribute__((section(".winelib_name"), aligned(4096), used))
    = "Winelib-application-name";
extern char winelib_name_slot[], winelib_name_limit[];

static int same_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

/* Wine translates argv[1] to a DOS path and then calls dlopen with the
 * corresponding dosdevices path. Match its deepest mounted ancestor, with
 * ties broken by drive letter. Do not create or change any drive mappings. */
static int wine_alias(char *path, char *alias)
{
    struct stat exe, st, drives[26];
    int present[26], count = 0;
    if (stat("/proc/self/exe", &exe) || stat(path, &st) || !same_file(&exe, &st)) return 0;
    const char *prefix = getenv("WINEPREFIX");
    const char *base = prefix ? prefix : getenv("HOME");
    if (!base || *base != '/') return 0;
    int n = snprintf(alias, sizeof(storage), "%s%s", base, prefix ? "" : "/.wine");
    if (n < 0 || (size_t)n + sizeof("/dosdevices/a:") > sizeof(storage)) return 0;
    while (n > 1 && alias[n - 1] == '/') --n;
    strcpy(alias + n, "/dosdevices/a:");
    n += sizeof("/dosdevices/a:") - 1;
    char *letter = alias + n - 2;
    for (int i = 0; i < 26; ++i) {
        *letter = 'a' + i;
        present[i] = !stat(alias, &drives[i]);
        count += present[i];
    }

    /* On first boot Wine creates Z: pointing at /. */
    const char *tail = path;
    if (count) {
        int drive = -1;
        for (char *cut = path + strlen(path); cut > path && drive < 0;) {
            if (*--cut != '/') continue;
            *cut = 0;
            int rc = stat(*path ? path : "/", &st);
            *cut = '/';
            if (rc) return 0;
            for (int i = 0; i < 26; ++i) {
                if (present[i] && same_file(&st, &drives[i])) {
                    drive = i;
                    tail = cut;
                    break;
                }
            }
        }
        if (drive < 0) return 0;
        *letter = 'a' + drive;
    } else *letter = 'z';
    if (strlen(tail) >= sizeof(storage) - n) return 0;
    strcpy(alias + n, tail);
    return !count || (!stat(alias, &st) && same_file(&exe, &st));
}

/* glibc can reuse the main executable by SONAME, but cannot dlopen a PIE
 * again by inode. Verify both the handle and the exported Wine header before
 * entering Wine, and never let the check load a second copy. */
static int install_alias(const char *alias)
{
    const char *strings = NULL;
    size_t name = 0, size = 0;
    for (ElfW(Dyn) *d = _DYNAMIC; d->d_tag; ++d) {
        if (d->d_tag == DT_STRTAB) strings = (const char *)d->d_un.d_ptr;
        if (d->d_tag == DT_STRSZ) size = d->d_un.d_val;
        if (d->d_tag == DT_SONAME) name = d->d_un.d_val;
    }
    if (!strings || !name || name >= size || size - name != sizeof(storage) ||
        strings + name != winelib_name_slot || (uintptr_t)winelib_name_slot % 4096 ||
        (uintptr_t)winelib_name_limit - (uintptr_t)winelib_name_slot != sizeof(storage) ||
        sysconf(_SC_PAGESIZE) != 4096 || strcmp(winelib_name_slot, "Winelib-application-name")) return 0;
    if (mprotect(winelib_name_slot, sizeof(storage), PROT_READ | PROT_WRITE)) return 0;
    memcpy(winelib_name_slot, alias, strlen(alias) + 1);
    if (mprotect(winelib_name_slot, sizeof(storage), PROT_READ)) return 0;
    void *handle = dlopen(alias, RTLD_NOW | RTLD_NOLOAD);
    return handle && handle == dlopen(NULL, RTLD_NOW) &&
           dlsym(handle, "__wine_spec_nt_header") == __wine_spec_nt_header;
}

int main(int argc, char **argv)
{
    char *path = realpath("/proc/self/exe", NULL);
    char alias[sizeof(storage)];
    if (constructors || !path || !wine_alias(path, alias) || !install_alias(alias)) {
        fprintf(stderr, "winelib: cannot establish native Wine application identity\n");
        return 1;
    }
    const char *lib = getenv("WINE_LIBDIR");
    char *ntdll = DEFAULT_NTDLL;
    if (lib && asprintf(&ntdll, "%s%s", lib, NTDLL_PATH) < 0) return 1;
    void *nt = dlopen(ntdll, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    if (!nt) {
        fprintf(stderr, "winelib: dlopen(%s): %s\n", ntdll, dlerror());
        return 1;
    }
    void (*init)(int, char **) = dlsym(nt, "__wine_main");
    if (!init) {
        fprintf(stderr, "winelib: unsupported Wine startup ABI: %s\n", dlerror());
        return 1;
    }
    char **args = calloc((size_t)argc + 2, sizeof(*args));
    if (!args || setenv("WINELOADERNOEXEC", "1", 1)) return 1;
    args[0] = argv[0];
    args[1] = path;
    for (int i = 1; i < argc; ++i) args[i + 1] = argv[i];
#ifdef CONSTRAINED
    if (!winelib_prepare_image()) return 1;
#endif
    startup_tid = gettid();
    init(argc + 1, args);
    fprintf(stderr, "winelib: Wine startup unexpectedly returned\n");
    return 1;
}
