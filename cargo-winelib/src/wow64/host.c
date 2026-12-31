/* Linux x86-64 entry for a WoW64 application. All bootstrap storage lives
 * until process exit, including while Wine runs thread and DLL teardown. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#include "boot.h"
#include "ntdll.h"

extern int (*const __wine_unix_call_wow64_funcs[3])(void *);
extern const unsigned char guest_begin[], guest_end[];
#ifdef CONSTRAINED
extern int winelib_prepare_image(void);
#endif

static int owned(const void *addr, void *base)
{
    Dl_info info;
    return dladdr(addr, &info) && info.dli_fbase == base;
}

static const struct ticket *bind_application(void)
{
    Dl_info owner;
    if (!dladdr(bind_application, &owner) || !owned(__wine_unix_call_wow64_funcs, owner.dli_fbase))
        return NULL;
    for (int i = 0; i < 3; i++)
        if (!owned(__wine_unix_call_wow64_funcs[i], owner.dli_fbase)) return NULL;

    /* Only a locator and a per-launch nonce cross the file boundary. The
     * full 64-bit table handle stays in this process, also for mixed PIE. */
    struct binding *b = mmap(NULL, sizeof(*b), PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (b == MAP_FAILED || !(uintptr_t)b || (uintptr_t)b > INT32_MAX) return NULL;
    b->table = (uintptr_t)__wine_unix_call_wow64_funcs;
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

static int prepare_guest(const struct ticket *ticket)
{
    const size_t len = (uintptr_t)guest_end - (uintptr_t)guest_begin;
    const size_t offset = TICKET_OFFSET;
    const size_t end = offset + sizeof(*ticket);
    const int seals = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
    const struct ticket empty = { 1, 0, {0} };
    if (end > len || memcmp(guest_begin + offset, &empty, sizeof(empty))) {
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
    if (view == MAP_FAILED || mlock(view, len) || !write_all(fd, guest_begin, offset) ||
        !write_all(fd, ticket, sizeof(*ticket)) || !write_all(fd, guest_begin + end, len - end) ||
        fcntl(fd, F_ADD_SEALS, seals) || close(fd)) return -1;
    struct stat st;
    if (fstat(reader, &st)) return -1;
    if (st.st_nlink || (size_t)st.st_size != len || (fcntl(reader, F_GET_SEALS) != seals) ||
        memcmp(view, guest_begin, offset) || memcmp(view + offset, ticket, sizeof(*ticket)) ||
        memcmp(view + end, guest_begin + end, len - end)) {
        errno = EIO;
        return -1;
    }
    return reader;
}

int main(int argc, char **argv)
{
#ifdef CONSTRAINED
    if (!winelib_prepare_image()) return 1;
#endif
    const struct ticket *ticket = bind_application();
    if (!ticket) {
        fputs("winelib: cannot bind the WoW64 application table\n", stderr);
        return 1;
    }
    int fd = prepare_guest(ticket);
    if (fd < 0) {
        perror("winelib: cannot prepare locked PE32 memfd");
        return 1;
    }
    /* The server opens our descriptor, not its own. */
    char **args = calloc((size_t)argc + 2, sizeof(*args));
    if (!args || asprintf(&args[1], "/proc/%ld/fd/%d", (long)getpid(), fd) < 0 ||
        setenv("WINEARCH", "wow64", 0) || setenv("WINELOADERNOEXEC", "1", 1)) return 1;
    args[0] = argv[0];
    for (int i = 1; i < argc; ++i) args[i + 1] = argv[i];
    void *nt = winelib_load_ntdll("x86_64-unix");
    if (!nt) return 1;
    void (*init)(int, char **) = dlsym(nt, "__wine_main");
    if (!init) {
        fprintf(stderr, "winelib: unsupported Wine startup ABI: %s\n", dlerror());
        return 1;
    }
    init(argc + 1, args);
    fputs("winelib: Wine startup unexpectedly returned\n", stderr);
    return 1;
}
