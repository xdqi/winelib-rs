#ifdef __APPLE__
/* Constrained Mach-O x86-64 startup verification for single-executable images. */
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#include <CommonCrypto/CommonDigest.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_region.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

struct artifact {
    const char *name;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH]
#if defined(__has_attribute)
#if __has_attribute(nonstring)
        __attribute__((nonstring))
#endif
#endif
        ;
    char *path;
    dev_t dev;
    ino_t ino;
};
#include "launch.h"

#ifndef SINGLE_ELF
#error "macOS constrained mode requires SINGLE_ELF"
#endif

#if defined(WINELIB_LOW31)
#define WINELIB_WINDOW_END 0x38000000ULL
#elif defined(WINELIB_LOW32)
#define WINELIB_WINDOW_END 0xb8000000ULL
#else
#error "macOS constrained mode requires WINELIB_LOW31 or WINELIB_LOW32"
#endif

static int ready;
#ifdef DUAL
static int wine_started;
#endif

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

static int sha256_bytes(const void *data, size_t len, unsigned char out[CC_SHA256_DIGEST_LENGTH])
{
    CC_SHA256_CTX ctx;
    if (!CC_SHA256_Init(&ctx)) return 0;
    const unsigned char *p = data;
    while (len) {
        CC_LONG chunk = len > (size_t)UINT32_MAX ? (CC_LONG)UINT32_MAX : (CC_LONG)len;
        if (!CC_SHA256_Update(&ctx, p, chunk)) return 0;
        p += chunk;
        len -= (size_t)chunk;
    }
    return CC_SHA256_Final(out, &ctx) != 0;
}

/* Pin the executable and all staged DLLs on startup, and re-verify file
 * identity and contents on every subsequent verification check. */
static int check_files(const char *dir)
{
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        struct artifact *f = &files[i];
        if (dir && f->name && asprintf(&f->path, "%s/%s", dir, f->name) < 0) return 0;
        if (!f->path) return 0;
        int fd = open(f->path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) return 0;
        struct stat st;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
            (uintmax_t)st.st_size > (uintmax_t)SIZE_MAX) {
            close(fd);
            return 0;
        }
        size_t map_len = (size_t)st.st_size;
        void *data = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (data == MAP_FAILED) return 0;
        unsigned char digest[CC_SHA256_DIGEST_LENGTH];
        int ok = sha256_bytes(data, map_len, digest);
        munmap(data, map_len);
        if (dir && !i) {
            char *self_path = self_realpath();
            struct stat self;
            int same = self_path && !stat(self_path, &self) &&
                       st.st_dev == self.st_dev && st.st_ino == self.st_ino;
            free(self_path);
            if (!same || !ok) return 0;
            memcpy(f->digest, digest, sizeof(digest));
        }
        if (!ok || memcmp(digest, f->digest, sizeof(digest)) ||
            (!dir && (st.st_dev != f->dev || st.st_ino != f->ino)))
            return 0;
        if (dir) {
            f->dev = st.st_dev;
            f->ino = st.st_ino;
        }
    }
    return 1;
}

static int segname_eq(const struct segment_command_64 *seg, const char *name)
{
    size_t n = strlen(name);
    if (n > sizeof(seg->segname)) return 0;
    if (memcmp(seg->segname, name, n) != 0) return 0;
    return n == sizeof(seg->segname) || seg->segname[n] == '\0';
}

/* Classify link-time zero-fill reservation segments, tracking each unique slot
 * so missing, duplicated, or non-empty reservation segments are rejected. */
static int match_reserved_segment(const struct segment_command_64 *seg,
                                  int *saw_pz, int *saw_lo, int *saw_hi, int *saw_td)
{
    if (segname_eq(seg, "__PAGEZERO")) {
        if (*saw_pz || seg->vmaddr != 0 || seg->vmsize != 0x1000ULL ||
            seg->filesize != 0 || seg->initprot != 0)
            return -1;
        *saw_pz = 1;
        return 1;
    }
#if defined(WINELIB_LOW31)
    if (segname_eq(seg, "WINE_RES_LO")) {
        if (*saw_lo || seg->vmaddr != 0x1000ULL || seg->vmsize != 0x30fff000ULL || seg->filesize != 0)
            return -1;
        *saw_lo = 1;
        return 1;
    }
    if (segname_eq(seg, "WINE_RES_HI")) {
        if (*saw_hi || seg->vmaddr != 0x38000000ULL || seg->vmsize != 0x1c8000000ULL || seg->filesize != 0)
            return -1;
        *saw_hi = 1;
        return 1;
    }
#elif defined(WINELIB_LOW32)
    if (segname_eq(seg, "WINE_RES_LO")) {
        if (*saw_lo || seg->vmaddr != 0x1000ULL || seg->vmsize != 0xb0fff000ULL || seg->filesize != 0)
            return -1;
        *saw_lo = 1;
        return 1;
    }
    if (segname_eq(seg, "WINE_RES_HI")) {
        if (*saw_hi || seg->vmaddr != 0xb8000000ULL || seg->vmsize != 0x148000000ULL || seg->filesize != 0)
            return -1;
        *saw_hi = 1;
        return 1;
    }
#endif
    if (segname_eq(seg, "WINE_TOP_DOWN")) {
        if (*saw_td || seg->vmaddr != 0x7ff000000000ULL || seg->vmsize != 0x1ff0000ULL || seg->filesize != 0)
            return -1;
        *saw_td = 1;
        return 1;
    }
    return 0;
}

static int mapped_macho(const struct segment_command_64 *seg)
{
    vm_prot_t expect = (seg->flags & SG_READ_ONLY)
        ? VM_PROT_READ
        : (vm_prot_t)(seg->initprot & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE));
    if ((expect & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE))
        return 0;
    uint64_t end;
    if (__builtin_add_overflow(seg->vmaddr, seg->vmsize, &end)) return 0;
    uint64_t cursor = seg->vmaddr;
    while (cursor < end) {
        mach_vm_address_t r_addr = (mach_vm_address_t)cursor;
        mach_vm_size_t r_size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = mach_vm_region(mach_task_self(), &r_addr, &r_size,
                                          VM_REGION_BASIC_INFO_64,
                                          (vm_region_info_t)&info, &count, &obj);
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        if (kr != KERN_SUCCESS || !r_size) return 0;
        uint64_t r_end;
        if (__builtin_add_overflow((uint64_t)r_addr, (uint64_t)r_size, &r_end)) return 0;
        if ((uint64_t)r_addr > cursor || r_end <= cursor) return 0;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE)) != expect)
            return 0;
        cursor = r_end < end ? r_end : end;
    }
    return 1;
}

static int check_image(const void *anchor, uintptr_t limit)
{
    const struct mach_header_64 *hdr =
        (const struct mach_header_64 *)_dyld_get_image_header(0);
    if (!hdr || hdr->magic != MH_MAGIC_64 || hdr->cputype != CPU_TYPE_X86_64 ||
        hdr->filetype != MH_EXECUTE || (hdr->flags & MH_PIE) ||
        _dyld_get_image_vmaddr_slide(0) != 0 || (uintptr_t)hdr != IMAGE_BASE)
        return 0;
    if (anchor) {
        Dl_info info;
        if (!dladdr(anchor, &info) || info.dli_fbase != (const void *)hdr) return 0;
    }
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || (page & (page - 1))) return 0;
    if (limit > IMAGE_LIMIT) limit = IMAGE_LIMIT;

    const uint8_t *cmds = (const uint8_t *)(hdr + 1);
    const uint8_t *endcmds = cmds + hdr->sizeofcmds;
    if ((uintptr_t)endcmds < (uintptr_t)cmds) return 0;
    const uint8_t *p = cmds;
    int loaded = 0;
    int saw_pz = 0, saw_lo = 0, saw_hi = 0, saw_td = 0;
    int anchor_ok = anchor == NULL;
    uintptr_t a = (uintptr_t)anchor;

    for (uint32_t i = 0; i < hdr->ncmds; ++i) {
        if ((size_t)(endcmds - p) < sizeof(struct load_command)) return 0;
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmdsize < sizeof(*lc) || (lc->cmdsize % 4) != 0 ||
            (size_t)(endcmds - p) < lc->cmdsize)
            return 0;
        if (lc->cmd == LC_SEGMENT_64) {
            if (lc->cmdsize < sizeof(struct segment_command_64)) return 0;
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if ((uint64_t)seg->nsects * sizeof(struct section_64) +
                    sizeof(struct segment_command_64) !=
                lc->cmdsize)
                return 0;
            int res = match_reserved_segment(seg, &saw_pz, &saw_lo, &saw_hi, &saw_td);
            if (res < 0) return 0;
            if (!res) {
                if (!loaded && (!segname_eq(seg, "__TEXT") || seg->vmaddr != IMAGE_BASE))
                    return 0;
                uint64_t last_u64;
                if (seg->vmaddr > (uint64_t)UINTPTR_MAX || seg->vmaddr < IMAGE_BASE ||
                    seg->vmaddr > limit || !seg->vmsize || seg->filesize > seg->vmsize ||
                    __builtin_add_overflow(seg->vmaddr, seg->vmsize - 1, &last_u64) ||
                    last_u64 > (uint64_t)UINTPTR_MAX ||
                    ((uintptr_t)last_u64 | (uintptr_t)(page - 1)) > limit ||
                    ((uintptr_t)last_u64 | (uintptr_t)(page - 1)) >= WINELIB_WINDOW_END ||
                    (seg->initprot & (VM_PROT_WRITE | VM_PROT_EXECUTE)) ==
                        (VM_PROT_WRITE | VM_PROT_EXECUTE) ||
                    !mapped_macho(seg))
                    return 0;
                if (anchor && a >= (uintptr_t)seg->vmaddr && a <= (uintptr_t)last_u64)
                    anchor_ok = 1;
                loaded = 1;
            }
        }
        p += lc->cmdsize;
    }
    if (p != endcmds) return 0;
    return loaded && saw_pz && saw_lo && saw_hi && saw_td && anchor_ok && check_files(NULL);
}

/* Only the main executable exports this symbol; re-entry from another Mach-O
 * image cannot reuse this binary's startup approval. */
__attribute__((used, visibility("default")))
int winelib_verify_image_v3(const void *anchor, uintptr_t limit)
{
#ifdef DUAL
    return ready && wine_started && anchor && check_image(anchor, limit);
#else
    return ready && anchor && check_image(anchor, limit);
#endif
}

int winelib_prepare_image(void)
{
    free(files[0].path);
    files[0].path = self_realpath();
    if (!files[0].path) return 0;
    char *dir = strdup(files[0].path);
    if (!dir) return 0;
    char *slash = strrchr(dir, '/');
    if (!slash) {
        free(dir);
        return 0;
    }
    if (slash == dir) slash[1] = 0;
    else *slash = 0;
    ready = check_files(dir) && check_image(NULL, IMAGE_LIMIT);
    free(dir);
    if (!ready)
        fprintf(stderr, "winelib: invalid main Mach-O placement or application artifact\n");
    return ready;
}

#ifdef DUAL
int winelib_recheck_image(void)
{
    return ready && !wine_started && check_image(NULL, IMAGE_LIMIT);
}

void winelib_enter_wine(int wow64)
{
    (void)wow64;
    wine_started = 1;
}
#endif
#else
/* Constrained ELF64 startup. Use glibc for the actual application, including
 * dependencies, TLS, relocations and protections. Never replace a mapping. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <limits.h>
#include <unistd.h>
#ifdef WINELIB_BUILTIN_SHA256
#define SHA256_DIGEST_LENGTH 32
static void winelib_sha256_block(uint32_t h[8], const unsigned char b[64])
{
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)b[i * 4] << 24) | ((uint32_t)b[i * 4 + 1] << 16) |
               ((uint32_t)b[i * 4 + 2] << 8) | (uint32_t)b[i * 4 + 3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ((w[i - 15] >> 7) | (w[i - 15] << 25)) ^
                      ((w[i - 15] >> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >> 3);
        uint32_t s1 = ((w[i - 2] >> 17) | (w[i - 2] << 15)) ^
                      ((w[i - 2] >> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], bb = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7));
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + k[i] + w[i];
        uint32_t S0 = ((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10));
        uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = bb; bb = a; a = t1 + t2;
    }
    h[0] += a; h[1] += bb; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static int winelib_sha256(const void *data, size_t len, unsigned char out[32])
{
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    const unsigned char *p = (const unsigned char *)data;
    size_t rem = len;
    while (rem >= 64) {
        winelib_sha256_block(h, p);
        p += 64;
        rem -= 64;
    }
    unsigned char tail[128];
    memset(tail, 0, sizeof(tail));
    if (rem) memcpy(tail, p, rem);
    tail[rem] = 0x80u;
    size_t pad = rem < 56 ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; ++i)
        tail[pad - 1 - (size_t)i] = (unsigned char)(bits >> (i * 8));
    winelib_sha256_block(h, tail);
    if (pad == 128) winelib_sha256_block(h, tail + 64);
    for (int i = 0; i < 8; ++i) {
        out[i * 4] = (unsigned char)(h[i] >> 24);
        out[i * 4 + 1] = (unsigned char)(h[i] >> 16);
        out[i * 4 + 2] = (unsigned char)(h[i] >> 8);
        out[i * 4 + 3] = (unsigned char)h[i];
    }
    return 1;
}
#else
#include <openssl/sha.h>
static int winelib_sha256(const void *data, size_t len, unsigned char out[SHA256_DIGEST_LENGTH])
{
    return SHA256((const unsigned char *)data, len, out) != NULL;
}
#endif

struct artifact {
    const char *name;
    unsigned char digest[SHA256_DIGEST_LENGTH];
    char *path;
    dev_t dev;
    ino_t ino;
};
#include "launch.h"
#ifndef UNIX_ARCH_DIR
#define UNIX_ARCH_DIR "x86_64-unix"
#endif
#ifndef PAIRED_LAUNCH
#define PAIRED_LAUNCH WOW64
#endif
#ifndef SINGLE_ELF
#include "ntdll.h"
#endif
#if defined(DUAL) && !defined(SINGLE_ELF)
#include <dirent.h>
#endif
#ifdef SINGLE_ELF
#include <sys/auxv.h>
#if !defined(WINELIB_NO_NATIVE_SPEC) && !WOW64
extern const char __wine_spec_pe_header[];
#define NATIVE_PE_HEADER (((uintptr_t)__wine_spec_pe_header + 65535UL) & ~65535UL)
#endif
#endif

static void *image;
static int ready;
#ifdef DUAL
static int wine_started;
#ifndef WINELIB_NO_NATIVE_SPEC
static int dual_wow64;
#endif
#if !defined(SINGLE_ELF) && defined(BRIDGE_LINK_TARGET)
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
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
            (uintmax_t)st.st_size > (uintmax_t)SIZE_MAX) {
            close(fd);
            return 0;
        }
        size_t map_len = (size_t)st.st_size;
        void *data = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (data == MAP_FAILED) return 0;
        unsigned char digest[SHA256_DIGEST_LENGTH];
        int ok = winelib_sha256(data, map_len, digest);
        munmap(data, map_len);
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
#if defined(DUAL) && !defined(SINGLE_ELF) && defined(BRIDGE_LINK_TARGET)
    if (dir) {
        if (asprintf(&bridge_dir, "%s/%s", dir, UNIX_ARCH_DIR) < 0 ||
            asprintf(&bridge_link, "%s/%s/%s", dir, UNIX_ARCH_DIR, BRIDGE_LINK_NAME) < 0)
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
#if !defined(WINELIB_NO_NATIVE_SPEC) && !WOW64
        /* Native Wine installs the PE header in the spec's .init padding.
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
#ifndef WINELIB_NO_NATIVE_SPEC
    dual_wow64 = wow64 != 0;
#else
    (void)wow64;
#endif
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
    if (!check_image(NULL, IMAGE_LIMIT)) {
        fprintf(stderr, "winelib: image verification failed after selection\n");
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
    char **args = calloc((size_t)argc + 2, sizeof(char *));
#ifdef DUAL_ARM64
    if (!args || setenv("WINELOADERNOEXEC", "1", 1) ||
        setenv("WINEDLLPATH", dir, 1) ||
        (wow64 && setenv("WINEARCH", "wow64", 0))) return 1;
    args[0] = argv[0];
    args[1] = strdup(files[choice].path);
#else
    if (!args || setenv("WINELOADERNOEXEC", "1", 1) ||
        (wow64 && (setenv("WINEARCH", "wow64", 0) || setenv("WINEDLLPATH", dir, 1)))) return 1;
    args[0] = argv[0];
    args[1] = strdup(files[wow64].path);
#endif
    if (!args[1]) return 1;
    for (int i = 1; i < argc; ++i) args[i + 1] = argv[i];
#ifndef WINELIB_NO_NATIVE_SPEC
    dual_wow64 = wow64;
#endif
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
    void *nt = winelib_load_ntdll(UNIX_ARCH_DIR);
    if (!nt) return 1;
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
        (PAIRED_LAUNCH && setenv("WINEDLLPATH", dir, 1))) return 1;
    args[0] = argv[0];
    args[1] = strdup(files[PAIRED_LAUNCH].path);
    if (!args[1]) return 1;
    for (int i = 1; i < argc; ++i) args[i + 1] = argv[i];
    ready = 1;
    init(argc + 1, args);
    fprintf(stderr, "winelib: Wine startup unexpectedly returned\n");
    return 1;
}
#endif
#endif
#endif
