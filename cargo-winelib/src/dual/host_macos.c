/* macOS entry for a single-Mach-O dual application (PE64 Win64 + PE32 WoW64
 * bridges). Reserves Wine address ranges via Mach-O zerofill segments plus
 * PROT_NONE mmaps, keeps a 64 KiB gap below 2 GiB for the read-only binding
 * page, and extracts the selected guest.exe privately. */
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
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
#include "boot.h"
#include "ntdll.h"

#ifndef UNIX_ARCH_DIR
#define UNIX_ARCH_DIR "x86_64-unix"
#endif

extern int winelib_dual_select(int *);
extern int (*const __wine_unix_call_funcs[3])(void *);
extern int (*const __wine_unix_call_wow64_funcs[3])(void *);
extern const unsigned char guest_win64_begin[], guest_win64_end[];
extern const unsigned char guest_wow64_begin[], guest_wow64_end[];
#ifdef CONSTRAINED
extern int winelib_prepare_image(void);
extern int winelib_recheck_image(void);
extern void winelib_enter_wine(int);
#endif

struct wine_preload_info {
    void *addr;
    size_t size;
};

#if defined(WINELIB_LOW31)
#define BINDING_ADDR 0x30ff0000ULL
__asm__(
    ".zerofill WINE_RES_LO,WINE_RES_LO,_winelib_res_lo,0x30fff000,12\n"
    ".zerofill WINE_RES_HI,WINE_RES_HI,_winelib_res_hi,0x1c8000000,12\n"
    ".zerofill WINE_TOP_DOWN,WINE_TOP_DOWN,_winelib_top_down,0x1ff0000,12\n"
);
static const struct wine_preload_info preload_table[] = {
    { (void *)0x0000000000001000ULL, 0x30ff0000ULL - 0x1000ULL },
    { (void *)0x0000000038000000ULL, 0x200000000ULL - 0x38000000ULL },
    { (void *)0x00007ff000000000ULL, 0x01ff0000ULL },
    { NULL, 0 },
};
#elif defined(WINELIB_LOW32)
#define BINDING_ADDR 0x6ff00000ULL
__asm__(
    ".zerofill WINE_RES_LO,WINE_RES_LO,_winelib_res_lo,0xb0fff000,12\n"
    ".zerofill WINE_RES_HI,WINE_RES_HI,_winelib_res_hi,0x148000000,12\n"
    ".zerofill WINE_TOP_DOWN,WINE_TOP_DOWN,_winelib_top_down,0x1ff0000,12\n"
);
static const struct wine_preload_info preload_table[] = {
    { (void *)0x0000000000001000ULL, 0x6ff00000ULL - 0x1000ULL },
    { (void *)0x000000006ff10000ULL, 0xb1000000ULL - 0x6ff10000ULL },
    { (void *)0x00000000b8000000ULL, 0x200000000ULL - 0xb8000000ULL },
    { (void *)0x00007ff000000000ULL, 0x01ff0000ULL },
    { NULL, 0 },
};
#else
#ifdef CONSTRAINED
#error "macOS CONSTRAINED build requires WINELIB_LOW31 or WINELIB_LOW32"
#endif
#define BINDING_ADDR 0x6ff00000ULL
__asm__(
    ".zerofill WINE_RESERVE,WINE_RESERVE,_winelib_reserve,0x1fffff000,12\n"
    ".zerofill WINE_TOP_DOWN,WINE_TOP_DOWN,_winelib_top_down,0x1ff0000,12\n"
);
static const struct wine_preload_info preload_table[] = {
    { (void *)0x0000000000001000ULL, 0x6ff00000ULL - 0x1000ULL },
    { (void *)0x000000006ff10000ULL, 0x200000000ULL - 0x6ff10000ULL },
    { (void *)0x00007ff000000000ULL, 0x01ff0000ULL },
    { NULL, 0 },
};
#endif

__attribute__((used, visibility("default")))
const struct wine_preload_info *wine_main_preload_info = preload_table;

static char guest_dir_buf[PATH_MAX];
static char guest_path_buf[PATH_MAX];

static void cleanup_guest(void)
{
    if (guest_path_buf[0]) {
        unlink(guest_path_buf);
        guest_path_buf[0] = 0;
    }
    if (guest_dir_buf[0]) {
        rmdir(guest_dir_buf);
        guest_dir_buf[0] = 0;
    }
}

static int win64_entry(void *arg)
{
    cleanup_guest();
    return __wine_unix_call_funcs[0](arg);
}

static int win64_cb(void *arg)
{
    return __wine_unix_call_funcs[1](arg);
}

static int win64_worker(void *arg)
{
    return __wine_unix_call_funcs[2](arg);
}

static int (*const win64_funcs[3])(void *) = {
    win64_entry,
    win64_cb,
    win64_worker,
};

static int wow64_entry(void *arg)
{
    cleanup_guest();
    return __wine_unix_call_wow64_funcs[0](arg);
}

static int wow64_cb(void *arg)
{
    return __wine_unix_call_wow64_funcs[1](arg);
}

static int wow64_worker(void *arg)
{
    return __wine_unix_call_wow64_funcs[2](arg);
}

static int (*const wow64_funcs[3])(void *) = {
    wow64_entry,
    wow64_cb,
    wow64_worker,
};

static int owned(const void *addr, void *base)
{
    Dl_info info;
    return dladdr(addr, &info) && info.dli_fbase == base;
}

static const struct ticket *bind_table(int (*const wrapper[3])(void *),
                                       int (*const host[3])(void *))
{
    Dl_info owner;
    if (!dladdr((const void *)(uintptr_t)bind_table, &owner) ||
        !owned(wrapper, owner.dli_fbase))
        return NULL;
    for (int i = 0; i < 3; i++)
        if (!owned((const void *)(uintptr_t)wrapper[i], owner.dli_fbase) ||
            !owned((const void *)(uintptr_t)host[i], owner.dli_fbase))
            return NULL;

    /* Carve the single read-only ticket page inside the 64 KiB gap below
     * 2 GiB so the 32-bit guest can read it via ReadProcessMemory. */
    struct binding *b = mmap((void *)BINDING_ADDR, 4096, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_FIXED | MAP_ANON, -1, 0);
    if (b == MAP_FAILED || (uintptr_t)b != BINDING_ADDR || (uintptr_t)b > INT32_MAX) return NULL;
    b->table = (uintptr_t)wrapper;
    b->ticket.version = 1;
    b->ticket.page = (uint32_t)BINDING_ADDR;
    arc4random_buf(b->ticket.nonce, sizeof(b->ticket.nonce));
    if (mprotect(b, 4096, PROT_READ)) return NULL;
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
        n -= (size_t)written;
    }
    return 1;
}

static int prepare_guest(const unsigned char *begin, const unsigned char *end_ptr,
                         size_t offset, const struct ticket *ticket)
{
    const size_t len = (size_t)((uintptr_t)end_ptr - (uintptr_t)begin);
    const size_t end = offset + sizeof(*ticket);
    const struct ticket empty = { 1, 0, {0} };
    if (end > len || memcmp(begin + offset, &empty, sizeof(empty))) {
        errno = EINVAL;
        return -1;
    }
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = "/tmp";
    size_t tlen = strlen(tmp);
    while (tlen > 1 && tmp[tlen - 1] == '/') --tlen;
    const char *sep = (tlen == 1 && tmp[0] == '/') ? "" : "/";
    int dir_n = snprintf(guest_dir_buf, sizeof(guest_dir_buf), "%.*s%swinelib-XXXXXX",
                         (int)tlen, tmp, sep);
    if (dir_n < 0 || (size_t)dir_n >= sizeof(guest_dir_buf)) {
        guest_dir_buf[0] = 0;
        errno = ENAMETOOLONG;
        return -1;
    }
    if (!mkdtemp(guest_dir_buf)) {
        guest_dir_buf[0] = 0;
        return -1;
    }
    if (atexit(cleanup_guest)) {
        int saved = errno ? errno : ENOMEM;
        cleanup_guest();
        errno = saved;
        return -1;
    }
    int path_n = snprintf(guest_path_buf, sizeof(guest_path_buf), "%s/guest.exe", guest_dir_buf);
    if (path_n < 0 || (size_t)path_n >= sizeof(guest_path_buf)) {
        guest_path_buf[0] = 0;
        cleanup_guest();
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = open(guest_path_buf, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) {
        int saved = errno;
        guest_path_buf[0] = 0;
        cleanup_guest();
        errno = saved;
        return -1;
    }
    if (!write_all(fd, begin, offset) ||
        !write_all(fd, ticket, sizeof(*ticket)) ||
        !write_all(fd, begin + end, len - end) ||
        fchmod(fd, 0400)) {
        int saved = errno;
        close(fd);
        cleanup_guest();
        errno = saved;
        return -1;
    }
    const unsigned char *view = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    if (view == MAP_FAILED) {
        int saved = errno;
        close(fd);
        cleanup_guest();
        errno = saved;
        return -1;
    }
    struct stat st;
    int mismatch = fstat(fd, &st) || (size_t)st.st_size != len ||
                   memcmp(view, begin, offset) ||
                   memcmp(view + offset, ticket, sizeof(*ticket)) ||
                   memcmp(view + end, begin + end, len - end);
    munmap((void *)(uintptr_t)view, len);
    if (close(fd) || mismatch) {
        int saved = mismatch ? EIO : errno;
        cleanup_guest();
        errno = saved;
        return -1;
    }
    return 0;
}

static char *self_realpath(void)
{
    uint32_t sz = PATH_MAX;
    char *raw = malloc(sz);
    if (!raw) return NULL;
    if (_NSGetExecutablePath(raw, &sz) != 0) {
        if (!sz) {
            free(raw);
            return NULL;
        }
        char *grown = realloc(raw, sz);
        if (!grown) {
            free(raw);
            return NULL;
        }
        raw = grown;
        if (_NSGetExecutablePath(raw, &sz) != 0) {
            free(raw);
            return NULL;
        }
    }
    char *resolved = realpath(raw, NULL);
    free(raw);
    return resolved;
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

static int maybe_set_winedllpath(const char *pe_subdir)
{
    if (getenv("WINEDLLPATH")) return 1;
    char *exe_real = self_realpath();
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
#ifdef CONSTRAINED
    if (!winelib_prepare_image()) return 1;
#endif
    for (const struct wine_preload_info *p = wine_main_preload_info; p->size; ++p) {
        if (mmap(p->addr, p->size, PROT_NONE,
                 MAP_PRIVATE | MAP_FIXED | MAP_NORESERVE | MAP_ANON, -1, 0) != p->addr) {
            perror("winelib: cannot reserve Wine address space");
            return 1;
        }
    }
    int baseline = thread_count();
    if (baseline < 1) {
        fputs("winelib: cannot count process threads\n", stderr);
        return 1;
    }
    int exit_code = 1;
    int choice = winelib_dual_select(&exit_code);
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
    const unsigned char *begin = wow64 ? guest_wow64_begin : guest_win64_begin;
    const unsigned char *end_ptr = wow64 ? guest_wow64_end : guest_win64_end;
    size_t offset = wow64 ? TICKET_OFFSET_WOW64 : TICKET_OFFSET_WIN64;
    const char *pe_subdir = wow64 ? "i386-windows" : "x86_64-windows";
    int (*const *wrapper)(void *) = wow64 ? wow64_funcs : win64_funcs;
    int (*const *host)(void *) = wow64 ? __wine_unix_call_wow64_funcs : __wine_unix_call_funcs;
    const struct ticket *ticket = bind_table(wrapper, host);
    if (!ticket) {
        fputs("winelib: cannot bind the application table\n", stderr);
        return 1;
    }
    if (prepare_guest(begin, end_ptr, offset, ticket) < 0) {
        perror("winelib: cannot prepare PE guest image");
        return 1;
    }
    if (!maybe_set_winedllpath(pe_subdir)) {
        cleanup_guest();
        return 1;
    }
#ifdef CONSTRAINED
    if (!winelib_recheck_image()) {
        fprintf(stderr, "winelib: image verification failed after selection\n");
        cleanup_guest();
        return 1;
    }
#endif

    void *nt = winelib_load_ntdll(UNIX_ARCH_DIR);
    if (!nt) {
        cleanup_guest();
        return 1;
    }
    void (*init)(int, char **) = dlsym(nt, "__wine_main");
    if (!init) {
        cleanup_guest();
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
                        cleanup_guest();
                        return 1;
                    }
                    if (!getenv("WINESERVER") &&
                        snprintf(tool, sizeof(tool), "%s%sbin/wineserver", wine_root, rsep) < (int)sizeof(tool) &&
                        is_exec_file(tool) && setenv("WINESERVER", tool, 0)) {
                        cleanup_guest();
                        return 1;
                    }
                }
            }
        }
    }

    char **args = calloc((size_t)argc + 2, sizeof(*args));
    if (!args) {
        cleanup_guest();
        return 1;
    }
    args[1] = strdup(guest_path_buf);
    if (!args[1] || setenv("WINEARCH", wow64 ? "wow64" : "win64", 0) ||
        setenv("WINELOADERNOEXEC", "1", 1)) {
        cleanup_guest();
        return 1;
    }
    args[0] = loader_arg;
    for (int i = 1; i < argc; ++i) args[i + 1] = argv[i];
#ifdef CONSTRAINED
    winelib_enter_wine(wow64);
#endif
    init(argc + 1, args);
    cleanup_guest();
    fputs("winelib: Wine startup unexpectedly returned\n", stderr);
    return 1;
}
