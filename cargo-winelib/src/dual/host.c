/* Linux entry for a single-ELF dual application (2-way Win64+WoW64 on x86-64,
 * or 3-way Win64/ARM64EC + WoW64 + AArch64 on aarch64).
 * Constructors run once via glibc before main(); user Rust code selects the
 * Windows backend before ntdll.so is loaded or Wine environment variables are read. */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#include "boot.h"
#include "ntdll.h"

#ifndef UNIX_ARCH_DIR
#define UNIX_ARCH_DIR "x86_64-unix"
#endif

extern int winelib_dual_select(int *);
extern int (*const __wine_unix_call_wow64_funcs[3])(void *);
#ifdef DUAL_ARM64
extern int (*const __wine_unix_call_funcs[3])(void *);
extern const unsigned char guest_win64_begin[], guest_win64_end[];
extern const unsigned char guest_wow64_begin[], guest_wow64_end[];
extern const unsigned char guest_aarch64_begin[], guest_aarch64_end[];
#else
extern const char __wine_spec_nt_header[];
extern int winelib_rust_main(int, char **);
extern const unsigned char guest_begin[], guest_end[];
#endif
#ifdef CONSTRAINED
extern int winelib_prepare_image(void);
extern int winelib_recheck_image(void);
extern void winelib_enter_wine(int);
#endif

static unsigned constructors;
#ifndef DUAL_ARM64
static pid_t startup_tid;
#endif

static void __attribute__((constructor)) count_initialization(void)
{
    ++constructors;
}

#ifndef DUAL_ARM64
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
#endif

static int owned(const void *addr, void *base)
{
    Dl_info info;
    return dladdr(addr, &info) && info.dli_fbase == base;
}

static struct binding *alloc_binding_page(void)
{
#ifdef MAP_32BIT
    struct binding *b = mmap(NULL, sizeof(*b), PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (b != MAP_FAILED && (uintptr_t)b && (uintptr_t)b <= INT32_MAX) return b;
    if (b != MAP_FAILED) munmap(b, sizeof(*b));
#endif
#ifdef MAP_FIXED_NOREPLACE
    for (uintptr_t addr = 0x6ff00000UL; addr >= 0x10000000UL; addr -= 0x10000UL) {
        struct binding *b = mmap((void *)addr, sizeof(*b), PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (b != MAP_FAILED) {
            if ((uintptr_t)b == addr && (uintptr_t)b <= INT32_MAX) return b;
            munmap(b, sizeof(*b));
        }
    }
#endif
    return NULL;
}

static const struct ticket *bind_table(int (*const funcs[3])(void *))
{
    Dl_info owner;
    if (!dladdr((const void *)(uintptr_t)bind_table, &owner) ||
        !owned(funcs, owner.dli_fbase))
        return NULL;
    for (int i = 0; i < 3; i++)
        if (!owned((const void *)(uintptr_t)funcs[i], owner.dli_fbase)) return NULL;

    /* Only a locator and a per-launch nonce cross the file boundary. The
     * full 64-bit table handle stays in this process, also for mixed PIE. */
    struct binding *b = alloc_binding_page();
    if (!b) return NULL;
    b->table = (uintptr_t)funcs;
    b->ticket.version = 1;
    b->ticket.page = (uintptr_t)b;
    if (getrandom(b->ticket.nonce, sizeof(b->ticket.nonce), 0) != sizeof(b->ticket.nonce) ||
        mprotect(b, sizeof(*b), PROT_READ)) return NULL;
    return &b->ticket;
}

static int write_all(int fd, const void *data, size_t n)
{
    const unsigned char *p = data;
    while (n) {
        ssize_t written = write(fd, p, n);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return 0;
        p += written;
        n -= written;
    }
    return 1;
}

static int prepare_guest_image(const unsigned char *begin, const unsigned char *end_ptr,
                               size_t offset, const struct ticket *ticket)
{
    const size_t len = (uintptr_t)end_ptr - (uintptr_t)begin;
    const size_t end = offset + sizeof(*ticket);
    const int seals = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
    const struct ticket empty = { 1, 0, {0} };
    if (end > len || memcmp(begin + offset, &empty, sizeof(empty))) {
        errno = EINVAL;
        return -1;
    }
    int fd = memfd_create("winelib.exe", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0 || fchmod(fd, 0400) || ftruncate(fd, len)) return -1;
    char name[64];
    snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
    int reader = open(name, O_RDONLY | O_CLOEXEC);
    if (reader < 0) return -1;
    /* Lock the shared pages before writing; no named-file or swap fallback. */
    const unsigned char *view = mmap(NULL, len, PROT_READ, MAP_SHARED, reader, 0);
    if (view == MAP_FAILED || mlock(view, len) || !write_all(fd, begin, offset) ||
        !write_all(fd, ticket, sizeof(*ticket)) || !write_all(fd, begin + end, len - end) ||
        fcntl(fd, F_ADD_SEALS, seals) || close(fd)) return -1;
    struct stat st;
    if (fstat(reader, &st)) return -1;
    if (st.st_nlink || (size_t)st.st_size != len || (fcntl(reader, F_GET_SEALS) != seals) ||
        memcmp(view, begin, offset) || memcmp(view + offset, ticket, sizeof(*ticket)) ||
        memcmp(view + end, begin + end, len - end)) {
        errno = EIO;
        return -1;
    }
    return reader;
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

static int maybe_set_winedllpath(const char *pe_subdir)
{
    if (getenv("WINEDLLPATH")) return 1;
    char *exe_real = realpath("/proc/self/exe", NULL);
    if (!exe_real) return 1;
    char *slash = strrchr(exe_real, '/');
    if (slash) {
        if (slash == exe_real) slash[1] = 0;
        else *slash = 0;
        char dll_dir[PATH_MAX];
        struct stat st;
        const char *dsep = !strcmp(exe_real, "/") ? "" : "/";
        if (snprintf(dll_dir, sizeof(dll_dir), "%s%s%s", exe_real, dsep, pe_subdir) < (int)sizeof(dll_dir) &&
            !stat(dll_dir, &st) && S_ISDIR(st.st_mode)) {
            if (setenv("WINEDLLPATH", exe_real, 0)) {
                free(exe_real);
                return 0;
            }
        }
    }
    free(exe_real);
    return 1;
}

int main(int argc, char **argv)
{
    if (constructors != 1) {
        fprintf(stderr, "winelib: unexpected constructor initialization\n");
        return 1;
    }
#ifdef CONSTRAINED
    if (!winelib_prepare_image()) return 1;
#endif
    int exit_code = 1;
    int choice = winelib_dual_select(&exit_code);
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

    char *entry = NULL;
#ifdef DUAL_ARM64
    int (*const *funcs)(void *) = NULL;
    const unsigned char *begin = NULL, *end_ptr = NULL;
    size_t offset = 0;
    const char *pe_subdir = NULL;
    if (choice == 1) {
        funcs = __wine_unix_call_funcs;
        begin = guest_win64_begin;
        end_ptr = guest_win64_end;
        offset = TICKET_OFFSET_WIN64;
        pe_subdir = "x86_64-windows";
    } else if (choice == 2) {
        funcs = __wine_unix_call_wow64_funcs;
        begin = guest_wow64_begin;
        end_ptr = guest_wow64_end;
        offset = TICKET_OFFSET_WOW64;
        pe_subdir = "i386-windows";
    } else {
        funcs = __wine_unix_call_funcs;
        begin = guest_aarch64_begin;
        end_ptr = guest_aarch64_end;
        offset = TICKET_OFFSET_AARCH64;
        pe_subdir = "aarch64-windows";
    }
    const struct ticket *ticket = bind_table(funcs);
    if (!ticket) {
        fputs("winelib: cannot bind the application table\n", stderr);
        return 1;
    }
    int fd = prepare_guest_image(begin, end_ptr, offset, ticket);
    if (fd < 0) {
        perror("winelib: cannot prepare locked PE memfd");
        return 1;
    }
    if (!maybe_set_winedllpath(pe_subdir)) return 1;
    if (asprintf(&entry, "/proc/%ld/fd/%d", (long)getpid(), fd) < 0) return 1;
#else
    if (choice == 1) {
        char *path = realpath("/proc/self/exe", NULL);
        char alias[sizeof(storage)];
        if (!path || !wine_alias(path, alias) || !install_alias(alias)) {
            fprintf(stderr, "winelib: cannot establish native Wine application identity\n");
            return 1;
        }
        if (!maybe_set_winedllpath("x86_64-windows")) return 1;
        entry = path;
    } else {
        const struct ticket *ticket = bind_table(__wine_unix_call_wow64_funcs);
        if (!ticket) {
            fputs("winelib: cannot bind the WoW64 application table\n", stderr);
            return 1;
        }
        int fd = prepare_guest_image(guest_begin, guest_end, TICKET_OFFSET, ticket);
        if (fd < 0) {
            perror("winelib: cannot prepare locked PE32 memfd");
            return 1;
        }
        if (!maybe_set_winedllpath("i386-windows")) return 1;
        if (asprintf(&entry, "/proc/%ld/fd/%d", (long)getpid(), fd) < 0) return 1;
    }
#endif
#ifdef CONSTRAINED
    if (!winelib_recheck_image()) {
        fprintf(stderr, "winelib: image verification failed after selection\n");
        return 1;
    }
#endif

    void *nt = winelib_load_ntdll(UNIX_ARCH_DIR);
    if (!nt) return 1;
    void (*init)(int, char **) = dlsym(nt, "__wine_main");
    if (!init) {
        fprintf(stderr, "winelib: unsupported Wine startup ABI: %s\n", dlerror());
        return 1;
    }
    char **args = calloc((size_t)argc + 2, sizeof(*args));
    if (!args || setenv("WINELOADERNOEXEC", "1", 1) ||
        (choice == 2 && setenv("WINEARCH", "wow64", 0))) return 1;
    args[0] = argv[0];
    args[1] = entry;
    for (int i = 1; i < argc; ++i) args[i + 1] = argv[i];
#ifdef CONSTRAINED
    winelib_enter_wine(choice == 2);
#endif
#ifndef DUAL_ARM64
    startup_tid = gettid();
#endif
    init(argc + 1, args);
    fprintf(stderr, "winelib: Wine startup unexpectedly returned\n");
    return 1;
}
