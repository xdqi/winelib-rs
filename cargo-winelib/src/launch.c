/* Constrained ELF64 startup. Use glibc for the actual application, including
 * dependencies, TLS, relocations and protections. Never replace a mapping. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <link.h>
#include <openssl/sha.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <limits.h>
#include <unistd.h>

struct artifact {
    const char *name;
    unsigned char digest[SHA256_DIGEST_LENGTH];
    char *path;
    dev_t dev;
    ino_t ino;
};
#include "launch.h"
#if defined(DUAL) && !defined(SINGLE_ELF)
#include <dirent.h>
#endif
#ifdef SINGLE_ELF
#include <sys/auxv.h>
#if !WOW64
extern const char __wine_spec_pe_header[];
#define NATIVE_PE_HEADER (((uintptr_t)__wine_spec_pe_header + 65535UL) & ~65535UL)
#endif
#endif

static void *image;
static int ready;
#ifdef DUAL
static int wine_started;
static int dual_wow64;
#ifndef SINGLE_ELF
static char *bridge_dir;
static char *bridge_link;
#endif
#endif

/* Check contents before dlopen, and both contents and identity again after
 * constructors and on application entry. Keep the real pathname for $ORIGIN. */
static int check_files(const char *dir)
{
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        struct artifact *f = &files[i];
        if (dir && f->name && asprintf(&f->path, "%s/%s", dir, f->name) < 0) return 0;
        int fd = open(f->path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) return 0;
        struct stat st;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0) {
            close(fd);
            return 0;
        }
        void *data = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (data == MAP_FAILED) return 0;
        unsigned char digest[SHA256_DIGEST_LENGTH];
        int ok = SHA256(data, st.st_size, digest) != NULL;
        munmap(data, st.st_size);
#ifdef SINGLE_ELF
        if (dir && !i) {
            struct stat self;
            if (stat("/proc/self/exe", &self) || st.st_dev != self.st_dev || st.st_ino != self.st_ino)
                return 0;
            if (!ok) return 0;
            memcpy(f->digest, digest, sizeof(digest));
        }
#endif
        if (!ok || memcmp(digest, f->digest, sizeof(digest)) || (!dir && (st.st_dev != f->dev || st.st_ino != f->ino))) return 0;
        if (dir) {
            f->dev = st.st_dev;
            f->ino = st.st_ino;
        }
    }
#if defined(DUAL) && !defined(SINGLE_ELF)
    if (dir) {
        if (asprintf(&bridge_dir, "%s/x86_64-unix", dir) < 0 ||
            asprintf(&bridge_link, "%s/x86_64-unix/winelib_bridge.so", dir) < 0)
            return 0;
    }
    struct stat dir_st, link_st, target_st;
    char link_target[PATH_MAX];
    ssize_t link_len = readlink(bridge_link, link_target, sizeof(link_target));
    if (lstat(bridge_dir, &dir_st) || !S_ISDIR(dir_st.st_mode) ||
        lstat(bridge_link, &link_st) || !S_ISLNK(link_st.st_mode) ||
        link_len < 0 || (size_t)link_len != strlen(BRIDGE_LINK_TARGET) ||
        memcmp(link_target, BRIDGE_LINK_TARGET, (size_t)link_len) ||
        stat(bridge_link, &target_st) ||
        target_st.st_dev != files[0].dev || target_st.st_ino != files[0].ino)
        return 0;
#endif
    return 1;
}

/* A link_map name plus a second stat of the path does not identify what
 * dlopen actually mapped. Check the backing file and offset of each file page,
 * and the protections through the anonymous BSS tail, including after Wine
 * startup. glibc legitimately removes write access on whole RELRO pages. */
static int mapped(const ElfW(Phdr) *load, uintptr_t addr, uintptr_t last,
                  uintptr_t ro_start, uintptr_t ro_end)
{
    FILE *maps = fopen("/proc/self/maps", "re");
    if (!maps) return 0;
    char *line = NULL;
    size_t cap = 0;
    uintptr_t cursor = addr;
    while (cursor <= last && getline(&line, &cap, maps) >= 0) {
        uintptr_t start, end, offset;
        ino_t ino;
        char mode[5];
        if (sscanf(line, "%lx-%lx %4s %lx %*x:%*x %lu", &start, &end, mode,
                   &offset, &ino) != 5) break;
        if (end <= cursor) continue;
        if (start > cursor) break;
        uintptr_t next = end < last + 1 ? end : last + 1;
#if !WOW64
        /* Native Wine installs the PE header in winebuild's .init padding.
         * This is not Rust code or data. No exception before Wine starts. */
#ifdef DUAL
        if (wine_started && !dual_wow64 && NATIVE_PE_HEADER &&
#else
        if (ready && NATIVE_PE_HEADER &&
#endif
            cursor == NATIVE_PE_HEADER && start == cursor && end - start == 4096 &&
            load->p_flags == (PF_R | PF_X) && !ino && !strcmp(mode, "rw-p") &&
            !memcmp((void *)cursor, "MZ", 2)) {
            cursor = next;
            continue;
        }
#endif
        int writable = (load->p_flags & PF_W) && !(cursor >= ro_start && next <= ro_end);
        if (mode[0] != 'r' || mode[1] != (writable ? 'w' : '-') ||
            mode[2] != (load->p_flags & PF_X ? 'x' : '-') || mode[3] != 'p') break;
        if (cursor - addr < load->p_filesz) {
            /* The device in maps may differ from st_dev on Btrfs subvolumes.
             * Check the kernel's pathname, not the escaped text in maps. */
            char link[64], path[PATH_MAX];
            snprintf(link, sizeof(link), "/proc/self/map_files/%lx-%lx", start, end);
            ssize_t len = readlink(link, path, sizeof(path));
            if (len < 0 || (size_t)len != strlen(files[0].path) ||
                memcmp(path, files[0].path, len) || ino != files[0].ino ||
                offset + (cursor - start) != load->p_offset + (cursor - addr)) break;
        }
        cursor = next;
    }
    if (cursor <= last)
        fprintf(stderr, "winelib: unexpected image mapping at %#lx (flags=%x)\n", cursor, load->p_flags);
    free(line);
    fclose(maps);
    return cursor > last;
}

static int check_image(const void *anchor, uintptr_t limit)
{
    struct link_map *map;
    const ElfW(Phdr) *ph;
    int count = dlinfo(image, RTLD_DI_PHDR, &ph);
    if (count <= 0 || dlinfo(image, RTLD_DI_LINKMAP, &map)) return 0;
#ifdef SINGLE_ELF
    if (map->l_name[0] || (uintptr_t)ph != getauxval(AT_PHDR)) return 0;
#else
    if (strcmp(map->l_name, files[0].path)) return 0;
#endif
    if (anchor) {
        Dl_info info;
        void *owner = NULL;
        if (!dladdr1(anchor, &info, &owner, RTLD_DL_LINKMAP) || owner != map) return 0;
    }
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || (page & (page - 1))) return 0;
    if (limit > IMAGE_LIMIT) limit = IMAGE_LIMIT;
    uintptr_t ro_start = 0, ro_end = 0;
    for (int i = 0; i < count; ++i) {
        if (ph[i].p_type != PT_GNU_RELRO) continue;
        if (__builtin_add_overflow(map->l_addr, ph[i].p_vaddr, &ro_start) ||
            __builtin_add_overflow(ro_start, ph[i].p_memsz, &ro_end)) return 0;
        ro_start &= ~(uintptr_t)(page - 1);
        ro_end &= ~(uintptr_t)(page - 1);
    }
    int loaded = 0;
    for (int i = 0; i < count; ++i) {
        if (ph[i].p_type != PT_LOAD) continue;
        uintptr_t addr, last;
        if (__builtin_add_overflow(map->l_addr, ph[i].p_vaddr, &addr) ||
            (!loaded && addr != IMAGE_BASE) || addr < IMAGE_BASE || addr > limit ||
            !ph[i].p_memsz || ph[i].p_filesz > ph[i].p_memsz ||
            (ph[i].p_flags & (PF_W | PF_X)) == (PF_W | PF_X)) return 0;
        if (__builtin_add_overflow(addr, ph[i].p_memsz - 1, &last) ||
            (last | (uintptr_t)(page - 1)) > limit ||
            !mapped(&ph[i], addr, last, ro_start, ro_end)) return 0;
        loaded = 1;
    }
    return loaded && check_files(NULL);
}

/* Only the executable exports this symbol. A different DSO (including a
 * second copy of the application) cannot use the original's approval. */
int winelib_verify_image_v3(const void *anchor, uintptr_t limit)
{
#ifdef DUAL
    return ready && wine_started && anchor && check_image(anchor, limit);
#else
    return ready && anchor && check_image(anchor, limit);
#endif
}

#ifdef SINGLE_ELF
int winelib_prepare_image(void)
{
    files[0].path = realpath("/proc/self/exe", NULL);
    if (!files[0].path) return 0;
    char *dir = strdup(files[0].path);
    if (!dir) return 0;
    *strrchr(dir, '/') = 0;
    image = dlopen(NULL, RTLD_NOW);
    ready = image && check_files(dir) && check_image(NULL, IMAGE_LIMIT);
    free(dir);
    if (!ready) fprintf(stderr, "winelib: invalid main ELF placement or application artifact\n");
    return ready;
}

#ifdef DUAL
int winelib_recheck_image(void)
{
    return ready && !wine_started && check_image(NULL, IMAGE_LIMIT);
}

void winelib_enter_wine(int wow64)
{
    dual_wow64 = wow64 != 0;
    wine_started = 1;
}
#endif
#else
static void *load(const char *path)
{
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    if (!handle) {
        fprintf(stderr, "winelib: dlopen(%s): %s\n", path, dlerror());
        exit(1);
    }
    return handle;
}

#ifdef DUAL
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
    if (!check_files(dir)) {
        fprintf(stderr, "winelib: missing or substituted application artifacts\n");
        return 1;
    }
    if (dlopen(files[0].path, RTLD_NOLOAD | RTLD_NOW)) {
        fprintf(stderr, "winelib: unexpected preloaded application\n");
        return 1;
    }
    image = load(files[0].path);
    if (!check_image(NULL, IMAGE_LIMIT)) {
        fprintf(stderr, "winelib: invalid image placement or identity (expected base %#lx)\n", IMAGE_BASE);
        return 1;
    }
    int (*select_fn)(int *) = dlsym(image, "winelib_dual_select");
    if (!select_fn || !check_image((const void *)(uintptr_t)select_fn, IMAGE_LIMIT)) {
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
    if (!check_image(NULL, IMAGE_LIMIT)) {
        fprintf(stderr, "winelib: image verification failed after selection\n");
        return 1;
    }
    int wow64 = choice == 2;
    /* WINE_LIBDIR selects an alternate installation for the same bundle. */
    const char *lib = getenv("WINE_LIBDIR");
    char *ntdll = DEFAULT_NTDLL;
    if (lib && *lib && asprintf(&ntdll, "%s/x86_64-unix/ntdll.so", lib) < 0) return 1;
    void *nt = load(ntdll);
    void (*init)(int, char **) = dlsym(nt, "__wine_main");
    if (!init) {
        fprintf(stderr, "winelib: unsupported Wine startup ABI: %s\n", dlerror());
        return 1;
    }
    char **args = calloc((size_t)argc + 2, sizeof(char *));
    if (!args || setenv("WINELOADERNOEXEC", "1", 1) ||
        (wow64 && (setenv("WINEARCH", "wow64", 0) || setenv("WINEDLLPATH", dir, 1)))) return 1;
    args[0] = argv[0];
    args[1] = strdup(files[wow64].path);
    if (!args[1]) return 1;
    for (int i = 1; i < argc; ++i) args[i + 1] = argv[i];
    dual_wow64 = wow64;
    ready = 1;
    wine_started = 1;
    init(argc + 1, args);
    fprintf(stderr, "winelib: Wine startup unexpectedly returned\n");
    return 1;
}
#else
int main(int argc, char **argv)
{
    char *dir = realpath("/proc/self/exe", NULL);
    if (!dir || !strrchr(dir, '/')) return 1;
    *strrchr(dir, '/') = 0;
    if (!check_files(dir)) {
        fprintf(stderr, "winelib: missing or substituted application artifacts\n");
        return 1;
    }
    /* WINE_LIBDIR selects an alternate installation for the same bundle. */
    const char *lib = getenv("WINE_LIBDIR");
    char *ntdll = DEFAULT_NTDLL;
    if (lib && asprintf(&ntdll, "%s/x86_64-unix/ntdll.so", lib) < 0) return 1;
    void *nt = load(ntdll);
    void (*init)(int, char **) = dlsym(nt, "__wine_main");
    if (!init) {
        fprintf(stderr, "winelib: unsupported Wine startup ABI: %s\n", dlerror());
        return 1;
    }
    if (dlopen(files[0].path, RTLD_NOLOAD | RTLD_NOW)) {
        fprintf(stderr, "winelib: unexpected preloaded application\n");
        return 1;
    }
    image = load(files[0].path);
    if (!check_image(NULL, IMAGE_LIMIT)) {
        fprintf(stderr, "winelib: invalid image placement or identity (expected base %#lx)\n", IMAGE_BASE);
        return 1;
    }
    char **args = calloc((size_t)argc + 2, sizeof(char *));
    if (!args || setenv("WINELOADERNOEXEC", "1", 1) ||
        (WOW64 && setenv("WINEDLLPATH", dir, 1))) return 1;
    args[0] = argv[0];
    args[1] = strdup(files[WOW64].path);
    if (!args[1]) return 1;
    for (int i = 1; i < argc; ++i) args[i + 1] = argv[i];
    ready = 1;
    init(argc + 1, args);
    fprintf(stderr, "winelib: Wine startup unexpectedly returned\n");
    return 1;
}
#endif
#endif
