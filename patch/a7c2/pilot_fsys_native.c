/* A7C II 2.01 original Fsys binding. No mount/remount or synthetic epoch.
 * Library identity and mapped code are checked before calling private RVAs.
 * ABI evidence: original libInfraFsys.so, SHA 33451a884b65f946ac8aca44b620cd3c
 * ec677d05752c52f2ff0e212a01824bfa. No old loader/shim is linked or resumed.
 * SHA implementation is the existing MIT tools/runtime/pilot_sha256.c.
 */
#define _GNU_SOURCE
#include "pilot_internal.h"
#include "pilot_startup_diagnostic.h"
#include "../../tools/runtime/pilot_sha256.h"
#include <dlfcn.h>
#include <link.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>

#define FS_G 0x12f770u
#define FS_RW_LO 0xb2cc0u
#define FS_RW_HI 0x15b250u
#define FS_RX_BYTES 0xa22c7u

struct pilot_fsys_native {
    uintptr_t base, context;
    uint64_t epoch;
    pilot_fsys_epoch_fn current;
    void *userdata;
    unsigned drive, device, mutex, layout_ok, bound, poisoned;
};
static struct pilot_fsys_native native_binding;

static struct pilot_startup_diagnostic startup_diagnostic;
const struct pilot_startup_diagnostic *pilot_fsys_startup_diagnostic(void)
{ return &startup_diagnostic; }
static PilotStatus observe_result(PilotStatus rc, unsigned stage)
{
    ++startup_diagnostic.observe_calls;
    startup_diagnostic.observe_rc = rc;
    startup_diagnostic.observe_stage = stage;
    if (rc) { ++startup_diagnostic.observe_failures;startup_diagnostic.observe_failure_stage = stage; }
    if (rc == PILOT_STATUS_CONFLICT) ++startup_diagnostic.observe_busy;
    return rc;
}
static PilotStatus discover_result(PilotStatus rc, unsigned stage)
{
    ++startup_diagnostic.discover_calls;
    startup_diagnostic.discover_rc = rc;
    startup_diagnostic.discover_stage = stage;
    if (rc) { ++startup_diagnostic.discover_failures;startup_diagnostic.discover_failure_stage = stage; }
    if (stage == PD_NO_SD) ++startup_diagnostic.no_sd;
    if (stage == PD_MULTIPLE) ++startup_diagnostic.multiple;
    if (stage == PD_CONTEXT_RANGE) ++startup_diagnostic.context_range;
    if (stage == PD_NAME_UNTERMINATED) ++startup_diagnostic.name_unterminated;
    return rc;
}

struct observer_slot { uintptr_t address, original, replacement, lazy; };
static struct {
    struct observer_slot slots[6];
    uintptr_t detect, common;
    uint64_t epoch;
    unsigned ready, pending, failed;
    pilot_fsys_media_lost_fn lost;
    void *userdata;
} observer;

static uint64_t u64(uintptr_t p) { uint64_t x; memcpy(&x, (const void *)p, 8); return x; }
static uint32_t u32(uintptr_t p) { uint32_t x; memcpy(&x, (const void *)p, 4); return x; }
static uint16_t u16(uintptr_t p) { uint16_t x; memcpy(&x, (const void *)p, 2); return x; }
static int inside(uintptr_t p, size_t n, uintptr_t lo, uintptr_t hi)
{ return p >= lo && p <= hi && n <= hi - p; }

static int hex_number(const char **p, uintptr_t *n)
{
    uintptr_t value = 0; unsigned count = 0;
    for (;;) {
        unsigned char c = (unsigned char)**p;
        unsigned d = c >= '0' && c <= '9' ? c - '0' :
            c >= 'a' && c <= 'f' ? c - 'a' + 10 : 16;
        if (d == 16) break;
        if (value > (UINTPTR_MAX - d) / 16) return 0;
        value = value * 16 + d; ++*p; ++count;
    }
    *n = value; return count != 0;
}

/* Contexts may be heap allocated. Check actual readable/writable VM ranges
 * before dereferencing them; the native device lock pins their FS ownership. */
static int range(const struct pilot_fsys_native *n, uintptr_t p, size_t bytes)
{
    if (!p || !bytes || bytes > UINTPTR_MAX - p) return 0;
    if (inside(p, bytes, n->base + FS_RW_LO, n->base + FS_RW_HI)) return 1;
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char block[4096], line[1024]; size_t used = 0, total = 0; int found = 0, failed = 0;
    for (;;) {
        ssize_t count = read(fd, block, sizeof(block));
        if (count < 0) { failed = 1; break; }
        if (!count) break;
        total += (size_t)count;
        if (total > 256u * 1024u) { failed = 1; break; }
        for (ssize_t i = 0; i < count; ++i) {
            if (block[i] != '\n') {
                if (used + 1 >= sizeof(line)) { failed = 1; break; }
                line[used++] = block[i]; continue;
            }
            line[used] = 0; used = 0; const char *cursor = line; uintptr_t lo, hi;
            if (!hex_number(&cursor, &lo) || *cursor++ != '-' || !hex_number(&cursor, &hi)) continue;
            while (*cursor == ' ') ++cursor;
            if (cursor[0] == 'r' && cursor[1] == 'w' && inside(p, bytes, lo, hi)) found = 1;
        }
        if (failed || found) break;
    }
    if (close(fd)) failed = 1;
    return found && !failed;
}

struct find_library { uintptr_t base; unsigned matches, valid; };
static int library_callback(struct dl_phdr_info *info, size_t bytes, void *opaque)
{
    (void)bytes; struct find_library *f = opaque;
    const char *name = info->dlpi_name ? strrchr(info->dlpi_name, '/') : NULL;
    name = name ? name + 1 : info->dlpi_name;
    if (!name || strcmp(name, "libInfraFsys.so")) return 0;
    ++f->matches; unsigned loads = 0, good = 0;
    for (unsigned i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *p = &info->dlpi_phdr[i];
        if (p->p_type != PT_LOAD) continue;
        ++loads;
        if (p->p_vaddr == 0 && p->p_offset == 0 && p->p_filesz == FS_RX_BYTES &&
            p->p_memsz == FS_RX_BYTES && p->p_flags == (PF_R | PF_X)) good |= 1;
        if (p->p_vaddr == FS_RW_LO && p->p_offset == 0xa2cc0 && p->p_filesz == 0x4aa8 &&
            p->p_memsz == 0xa8590 && p->p_flags == (PF_R | PF_W)) good |= 2;
    }
    if (loads == 2 && good == 3 && info->dlpi_addr &&
        info->dlpi_addr <= UINTPTR_MAX - FS_RW_HI) { f->base = info->dlpi_addr; f->valid = 1; }
    return 0;
}

static int export_at(uintptr_t base, const char *name, uintptr_t rva, void *out)
{
    void *symbol = dlsym(RTLD_DEFAULT, name);
    if ((uintptr_t)symbol != base + rva) return 0;
    memcpy(out, &symbol, sizeof(symbol)); return 1;
}

int pilot_fsys_native_resolve(struct pilot_fsys_api *api, const char **missing)
{
    if (missing) *missing = "stock_libInfraFsys_identity";
    if (!api) return 0;
#if !defined(PILOT_MODEL_A7C2)
    return 0;
#else
    static const uint8_t file_sha[32] = {0x33,0x45,0x1a,0x88,0x4b,0x65,0xf9,0x46,0xac,0x8a,0xca,0x44,0xb6,0x20,0xcd,0x3c,0xec,0x67,0x7d,0x05,0x75,0x2c,0x52,0xf2,0xff,0x0e,0x21,0x2a,0x01,0x82,0x4b,0xfa};
    static const uint8_t rx_sha[32] = {0x57,0x70,0xaa,0x47,0xea,0x1a,0x54,0x5b,0xd4,0x2d,0x13,0xd3,0xd0,0xd2,0x16,0x39,0xdf,0x68,0x28,0x9e,0x02,0xb0,0xa1,0x40,0x95,0x4c,0x4c,0xd4,0x97,0x61,0x76,0x61};
    struct find_library f = {0}; uint8_t digest[32];
    if (dl_iterate_phdr(library_callback, &f) || f.matches != 1 || !f.valid ||
        pilot_sha256_file("/usr/lib/libInfraFsys.so", 687960, digest) || memcmp(digest, file_sha, 32)) return 0;
    pilot_sha256_bytes((const void *)f.base, FS_RX_BYTES, digest);
    if (memcmp(digest, rx_sha, 32)) return 0;
    if (u64(f.base + 0xb4fa8) != f.base + FS_G ||
        u64(f.base + 0xb4f88) != f.base + 0x157d28 ||
        u64(f.base + 0xb4f20) != f.base + 0x158530 ||
        u64(f.base + 0xb4f00) != f.base + 0xb4620 ||
        u16(f.base + 0xb4620) != 38 || u64(f.base + 0xb4628) != f.base + 0xb4638) return 0;
    for (unsigned i = 0; i < 38; ++i) {
        uintptr_t descriptor = f.base + 0xb4638 + i * 0x28;
        uintptr_t name = u64(descriptor);
        if (!inside(name, 128, f.base, f.base + FS_RX_BYTES) ||
            !memchr((const void *)name, 0, 128) ||
            *(const uint8_t *)(descriptor + 8) >= 38 ||
            *(const uint8_t *)(descriptor + 9) >= 16) return 0;
    }
    if (native_binding.layout_ok && native_binding.base != f.base) return 0;
    native_binding.base = f.base;
#define RESOLVE(name, field, rva) do { \
    if (!export_at(f.base, name, rva, &api->field)) { if (missing) *missing = name; return 0; } \
} while (0)
    RESOLVE("Fsys_Stat", stat_path, 0x34764);
    RESOLVE("Fsys_Open", open_file, 0x322c0);
    RESOLVE("Fsys_Read", read_file, 0x325bc);
    RESOLVE("Fsys_Write", write_file, 0x327d8);
    RESOLVE("Fsys_Seek", seek_file, 0x3307c);
    RESOLVE("Fsys_Flush", flush_file, 0x33494);
    RESOLVE("Fsys_Close", close_file, 0x3246c);
    RESOLVE("Fsys_Lock", lock_file, 0x383f8);
    RESOLVE("Fsys_GetDriveInfo", get_drive_info, 0x31db4);
    RESOLVE("Fsys_FlushVolume", flush_volume, 0x38c28);
    RESOLVE("pf2_inerrnum", pf2_inerrnum, 0x55484);
    RESOLVE("pf2_errnum", pf2_errnum, 0x55470);
    RESOLVE("Fsys_Mkdir", mkdir_path, 0x34114);
#undef RESOLVE
    native_binding.layout_ok = 1; api->native = &native_binding;
    if (missing) *missing = NULL;
    return 1;
#endif
}

void pilot_fsys_native_poison(const struct pilot_fsys_api *api)
{ if (api && api->native) __atomic_store_n(&api->native->poisoned, 1, __ATOMIC_RELEASE); }

static PilotStatus valid(struct pilot_fsys_native *n)
{
    if (!n || !n->layout_ok || !__atomic_load_n(&n->bound, __ATOMIC_ACQUIRE) || !n->current || !n->epoch) return PILOT_STATUS_UNSUPPORTED;
    if (__atomic_load_n(&n->poisoned, __ATOMIC_ACQUIRE)) return PILOT_STATUS_IO;
    if (n->current(n->userdata, n->drive) != n->epoch) {
        __atomic_store_n(&n->poisoned, 1, __ATOMIC_RELEASE); return PILOT_STATUS_CONFLICT;
    }
    return PILOT_STATUS_OK;
}

static uintptr_t owner(const struct pilot_fsys_native *n)
{ return n->base + FS_G + 0x28488 + (uintptr_t)n->mutex * 8; }

static int sd_device(uintptr_t base, const char *name)
{
    static const char *const names[] = {"/dev/mmca","/dev/mmcaa","/dev/mmcab","/dev/mmcb",
        "/dev/mmcba","/dev/mmcbb","/dev/mmcbc","/dev/mmcbd","/dev/satauhs","/dev/satauhsa","/dev/satauhsb"};
    for (unsigned i = 0; i < sizeof(names) / sizeof(*names); ++i) if (!strcmp(name, names[i])) return 1;
    static const char *const rm[] = {"/nondev/rm1", "/nondev/rm2", "/nondev/rm3"};
    for (unsigned i = 0; i < 3; ++i) if (!strcmp(name, rm[i])) {
        uintptr_t d = base + 0xb4638 + i * 0x28;
        return u64(d) == base + 0x9dd12 + i * 12 &&
            *(const uint8_t *)(d + 8) == i && *(const uint8_t *)(d + 9) == i ? (int)i + 2 : 0;
    }
    return 0;
}

static void media_event(void)
{
    uint64_t old = __atomic_fetch_add(&observer.epoch, 1, __ATOMIC_ACQ_REL);
    if (old == UINT64_MAX) __atomic_store_n(&observer.failed, 1, __ATOMIC_RELEASE);
    if (__atomic_load_n(&native_binding.bound, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&native_binding.poisoned, 1, __ATOMIC_RELEASE);
        if (observer.lost) observer.lost(observer.userdata);
    }
}

static int lifecycle_call(unsigned which, uintptr_t context)
{
    /* The real PrFILE caller owns this native context; each of these four
     * functions reads it too. No heap/map query or file I/O on native threads. */
    int tracked = context &&
        ((__atomic_load_n(&native_binding.bound, __ATOMIC_ACQUIRE) && context == native_binding.context) ||
         (memchr((void *)(context + 0x17d8), 0, 0x410) &&
          sd_device(native_binding.base, (const char *)(context + 0x17d8))));
    if (tracked) {
        __atomic_add_fetch(&observer.pending, 1, __ATOMIC_ACQ_REL);
        media_event();
    }
    int result = ((int (*)(uintptr_t))observer.slots[which].original)(context);
    if (tracked) __atomic_sub_fetch(&observer.pending, 1, __ATOMIC_RELEASE);
    return result;
}
static int observe_attach(uintptr_t c) { return lifecycle_call(0, c); }
static int observe_mount(uintptr_t c) { return lifecycle_call(1, c); }
static int observe_unmount(uintptr_t c) { return lifecycle_call(2, c); }
static int observe_detach(uintptr_t c) { return lifecycle_call(3, c); }
static int observe_reject(uintptr_t handle, unsigned flags)
{
    __atomic_add_fetch(&observer.pending, 1, __ATOMIC_ACQ_REL); media_event();
    int result = ((int (*)(uintptr_t, unsigned))observer.slots[4].original)(handle, flags);
    __atomic_sub_fetch(&observer.pending, 1, __ATOMIC_RELEASE); return result;
}
static void observe_inout(uintptr_t self, unsigned device, unsigned recipient,
                          signed char state, signed char protect, unsigned char type, unsigned short detail)
{
    __atomic_add_fetch(&observer.pending, 1, __ATOMIC_ACQ_REL); media_event();
    ((void (*)(uintptr_t,unsigned,unsigned,signed char,signed char,unsigned char,unsigned short))
      observer.slots[5].original)(self, device, recipient, state, protect, type, detail);
    __atomic_sub_fetch(&observer.pending, 1, __ATOMIC_RELEASE);
}

uint64_t pilot_fsys_native_epoch(void *unused, unsigned drive)
{
    (void)unused;
    if (drive < 'A' || drive > 'Z' || !__atomic_load_n(&observer.ready, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&observer.failed, __ATOMIC_ACQUIRE)) return 0;
    uint64_t epoch = __atomic_load_n(&observer.epoch, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&observer.pending, __ATOMIC_ACQUIRE)) return 0;
    for (unsigned i = 0; i < 6; ++i)
        if (__atomic_load_n((uintptr_t *)observer.slots[i].address, __ATOMIC_ACQUIRE) != observer.slots[i].replacement) return 0;
    return epoch == __atomic_load_n(&observer.epoch, __ATOMIC_ACQUIRE) ? epoch : 0;
}

struct observer_library {
    const char *name, *disk, *file_hash, *rx_hash;
    size_t file_size, rx_size, rw_offset, rw_va, rw_size, rw_memory;
    uintptr_t base; unsigned matches, valid;
};
static int observer_library_callback(struct dl_phdr_info *info, size_t bytes, void *data)
{
    (void)bytes; struct observer_library *lib = data;
    const char *leaf = info->dlpi_name ? strrchr(info->dlpi_name, '/') : NULL;
    leaf = leaf ? leaf + 1 : info->dlpi_name;
    if (!leaf || strcmp(leaf, lib->name)) return 0;
    ++lib->matches; unsigned loads = 0, good = 0;
    for (unsigned i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *p = &info->dlpi_phdr[i];
        if (p->p_type != PT_LOAD) continue;
        ++loads;
        if (p->p_flags == (PF_R|PF_X) && p->p_offset == 0 && p->p_vaddr == 0 &&
            p->p_filesz == lib->rx_size && p->p_memsz == lib->rx_size) good |= 1;
        if (p->p_flags == (PF_R|PF_W) && p->p_offset == lib->rw_offset && p->p_vaddr == lib->rw_va &&
            p->p_filesz == lib->rw_size && p->p_memsz == lib->rw_memory) good |= 2;
    }
    if (loads == 2 && good == 3 && info->dlpi_addr && !(info->dlpi_addr & 0xfff) &&
        info->dlpi_addr <= UINTPTR_MAX - lib->rw_va - lib->rw_memory) {
        lib->base = info->dlpi_addr;lib->valid = 1;
    }
    return 0;
}
static int hash_is(const uint8_t hash[32], const char *hex)
{
    static const char digits[] = "0123456789abcdef";
    for (unsigned i = 0; i < 32; ++i)
        if (hex[i*2] != digits[hash[i] >> 4] || hex[i*2+1] != digits[hash[i] & 15]) return 0;
    return 1;
}
static int observer_library_resolve(struct observer_library *lib)
{
    uint8_t hash[32];
    if (dl_iterate_phdr(observer_library_callback, lib) || lib->matches != 1 || !lib->valid ||
        pilot_sha256_file(lib->disk, lib->file_size, hash) || !hash_is(hash, lib->file_hash)) return 0;
    pilot_sha256_bytes((const void *)lib->base, lib->rx_size, hash);
    return hash_is(hash, lib->rx_hash);
}

/* Startup-only barrier. It does not wait or take a recursive native mutex. */
static PilotStatus all_devices_lock(uintptr_t base, unsigned *held)
{
    *held = 0; uintptr_t self = (uintptr_t)pthread_self();
    if (!self || !(u16(base + 0xb7810) & 1)) return PILOT_STATUS_CONFLICT;
    for (unsigned i = 0; i < 16; ++i) {
        if (u64(base + FS_G + 0x28488 + i * 8) == self) return PILOT_STATUS_CONFLICT;
        int status = ((int (*)(unsigned))(base + 0x46d9c))(i);
        if ((uint32_t)status == 0x80000000u) return PILOT_STATUS_CONFLICT;
        if (status) return PILOT_STATUS_IO;
        ++*held;
        if (u64(base + FS_G + 0x28488 + i * 8) != self) return PILOT_STATUS_IO;
    }
    return PILOT_STATUS_OK;
}
static PilotStatus all_devices_unlock(uintptr_t base, unsigned held, PilotStatus rc)
{
    while (held) if (((int (*)(unsigned))(base + 0x46d5c))(--held)) rc = PILOT_STATUS_IO;
    return rc;
}

PilotStatus pilot_fsys_native_observe(const struct pilot_fsys_api *api,
                                     pilot_fsys_media_lost_fn lost, void *userdata)
{
    if (!api || api->native != &native_binding || !native_binding.layout_ok || !lost)
        return observe_result(PILOT_STATUS_INVALID_ARGUMENT, PD_ARGUMENT);
    if (__atomic_load_n(&observer.failed, __ATOMIC_ACQUIRE)) return observe_result(PILOT_STATUS_IO, PD_STICKY_FAILURE);
    if (__atomic_load_n(&observer.ready, __ATOMIC_ACQUIRE))
        return observe_result(observer.lost == lost && observer.userdata == userdata && pilot_fsys_native_epoch(NULL, 'A') ?
            PILOT_STATUS_OK : PILOT_STATUS_CONFLICT, PD_READY_EPOCH);
    struct observer_library detect = {"libInfraMediaDetect.so","/usr/lib/libInfraMediaDetect.so",
        "4c1dbb303cf9d2d762723e0eb2266309c83aefe7d50f050fc8baa3964e4ea70d",
        "ccfcd3b62c9d6d4ad47e45aa7f124cca786d9b5a9e005c44c4e3d85103b45f30",
        98224,88440,90688,156224,5504,5568,0,0,0};
    struct observer_library common = {"libInfraMediaCommon.so","/usr/lib/libInfraMediaCommon.so",
        "d7cd602e9348e51703a6d3da396cfda949ea306856df7fa0deb62df1ff4ca974",
        "5ef7f0ea73d8748eb57ffbe7950dcfb67506c1fd8537858dba13589ece1ad7a2",
        435520,395588,398808,464344,34764,45688,0,0,0};
    if (!observer_library_resolve(&detect) || !observer_library_resolve(&common)) return observe_result(PILOT_STATUS_UNSUPPORTED, PD_LIBRARY_IDENTITY);
    uintptr_t base = native_binding.base;
    static const char *const names[] = {"PrFILE_Attach","PrFILE_Mount","PrFILE_Unmount","PrFILE_Detach",
        "mcmn_drv_reject","_ZN26InfraMediaDetectThreadBase16NotifyInOutEventEjjaaht"};
    const uintptr_t offsets[] = {0xb6b90,0xb6840,0xb5b48,0xb6930,0x270e8,0x27160};
    const uintptr_t originals[] = {base+0x3dce0,base+0x3e3ec,base+0x3ee1c,base+0x3e34c,common.base+0x1ab1c,detect.base+0xd40c};
    const uintptr_t replacements[] = {(uintptr_t)observe_attach,(uintptr_t)observe_mount,(uintptr_t)observe_unmount,
        (uintptr_t)observe_detach,(uintptr_t)observe_reject,(uintptr_t)observe_inout};
    struct pilot_fsys_native maps_only = {0};
    for (unsigned i = 0; i < 6; ++i) {
        uintptr_t library = i < 4 ? base : detect.base;
        struct observer_slot s = {library + offsets[i], originals[i], replacements[i], library + (i < 4 ? 0x20d40 : 0x8ca0)};
        if ((uintptr_t)dlsym(RTLD_DEFAULT, names[i]) != s.original || !range(&maps_only, s.address, 8)) return observe_result(PILOT_STATUS_CONFLICT, PD_SLOT_PRECONDITION);
        uintptr_t current = __atomic_load_n((uintptr_t *)s.address, __ATOMIC_ACQUIRE);
        if (current != s.original && current != s.lazy) return observe_result(PILOT_STATUS_CONFLICT, PD_SLOT_PRECONDITION);
        observer.slots[i] = s;
    }
    unsigned held;PilotStatus rc = all_devices_lock(base, &held);
    if (rc) return observe_result(all_devices_unlock(base, held, rc), PD_LOCK);
    observer.detect = detect.base;observer.common = common.base;observer.lost = lost;observer.userdata = userdata;
    __atomic_store_n(&observer.epoch, 1, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < 6; ++i) {
        struct observer_slot *s = &observer.slots[i];
        uintptr_t expected = __atomic_load_n((uintptr_t *)s->address, __ATOMIC_ACQUIRE);
        if ((expected != s->original && expected != s->lazy) ||
            !__atomic_compare_exchange_n((uintptr_t *)s->address, &expected, s->replacement, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&observer.failed, 1, __ATOMIC_RELEASE);rc = PILOT_STATUS_CONFLICT;break;
        }
    }
    /* Partial/uncertain installation is never retried; installed callbacks
     * retain their original target and remain safe to forward while inactive. */
    if (!rc) __atomic_store_n(&observer.ready, 1, __ATOMIC_RELEASE);
    unsigned stage = rc ? PD_INSTALL : PD_OK;
    PilotStatus before_unlock = rc;
    rc = all_devices_unlock(base, held, rc);
    if (rc != before_unlock) stage = PD_UNLOCK;
    if (rc) __atomic_store_n(&observer.failed, 1, __ATOMIC_RELEASE);
    return observe_result(rc, stage);
}

PilotStatus pilot_fsys_native_discover(struct pilot_fsys_api *api, unsigned *drive)
{
    if (!api || !api->native || !drive) return discover_result(PILOT_STATUS_INVALID_ARGUMENT, PD_ARGUMENT);
    *drive = 0;uint64_t epoch = pilot_fsys_native_epoch(NULL, 'A');
    if (!epoch) return discover_result(PILOT_STATUS_CONFLICT, PD_EPOCH);
    uintptr_t base = api->native->base;unsigned held, candidate = 0;
    PilotStatus rc = all_devices_lock(base, &held);
    if (rc) return discover_result(all_devices_unlock(base, held, rc), PD_LOCK);
    unsigned stage = PD_OK;
    startup_diagnostic.scan_call = startup_diagnostic.discover_calls + 1;
    startup_diagnostic.context_count = 0;startup_diagnostic.candidates = 0;
    startup_diagnostic.detail_count = 0;startup_diagnostic.detail_omitted = 0;
    memset(startup_diagnostic.details, 0, sizeof(startup_diagnostic.details));
    for (unsigned i = 0; i < 26 && !rc; ++i) {
        uintptr_t context = u64(base + FS_G + i * 8);
        if (!context) continue;
        struct pilot_startup_context *detail = &startup_diagnostic.contexts[startup_diagnostic.context_count++];
        memset(detail, 0, sizeof(*detail));detail->drive = i + 'A';
        if (!range(api->native, context, 0x66b8)) {
            rc = PILOT_STATUS_CONFLICT;stage = PD_CONTEXT_RANGE;break;
        }
        if (startup_diagnostic.detail_count < 4) {
            struct pilot_startup_detail *raw = &startup_diagnostic.details[startup_diagnostic.detail_count++];
            raw->drive = i + 'A';raw->context_valid = 1;
            raw->fs_type = u16(context + 0x17c0);raw->gate6574 = u32(context + 0x6574);
            raw->gate65a0 = u32(context + 0x65a0);raw->io63e0 = u32(context + 0x63e0);
            uintptr_t media = u64(context + 0x63b8);raw->media_pointer = media;
            /* Reuse already-proven ranges only: fixed stock RW LOAD or this
             * complete locked context. Other media pointers remain unknown;
             * no additional maps query or private native call is introduced. */
            if (inside(media, 4, base + FS_RW_LO, base + FS_RW_HI)) raw->media_flags_scope = 1;
            else if (inside(media, 4, context, context + 0x66b8)) raw->media_flags_scope = 2;
            if (raw->media_flags_scope) raw->media_flags = u32(media);
        } else ++startup_diagnostic.detail_omitted;
        if (!memchr((void *)(context + 0x17d8), 0, 0x410)) {
            rc = PILOT_STATUS_CONFLICT;stage = PD_NAME_UNTERMINATED;break;
        }
        /* Copy only bytes already covered by the original range/name checks,
         * while the original 16 locks remain held. No extra native call. */
        detail->name_valid = 1;
        for (unsigned j = 0; j < sizeof(detail->name_prefix) - 1; ++j) {
            unsigned char c = *(const unsigned char *)(context + 0x17d8 + j);
            if (!c) break;
            detail->name_prefix[j] = c >= 0x21 && c <= 0x7e && c != '=' && c != ',' ? (char)c : '?';
        }
        if (!sd_device(base, (const char *)(context + 0x17d8))) continue;
        ++startup_diagnostic.candidates;
        if (candidate) { rc = PILOT_STATUS_CONFLICT;stage = PD_MULTIPLE;break; }
        candidate = i + 'A';
    }
    PilotStatus before_unlock = rc;
    rc = all_devices_unlock(base, held, rc);if (rc) return discover_result(rc, rc != before_unlock ? PD_UNLOCK : stage);
    if (!candidate) return discover_result(PILOT_STATUS_NOT_FOUND, PD_NO_SD);
    rc = pilot_fsys_native_bind(api, candidate, epoch, pilot_fsys_native_epoch, NULL);
    if (!rc) *drive = candidate;
    return discover_result(rc, PD_BIND);
}

static PilotStatus check_locked(struct pilot_fsys_native *n, int writing)
{
    PilotStatus rc = valid(n); if (rc) return rc;
    uintptr_t b = n->base, c = n->context;
    if (!(u16(b + 0xb7810) & 1) || !range(n, c, 0x66b8) ||
        u64(b + FS_G + (n->drive - 'A') * 8) != c ||
        u64(b + FS_G + (26 + n->device) * 8) != c || *(const uint8_t *)(c + 0x13) != n->drive ||
        !range(n, u64(c + 0x298), 0x2710)) return PILOT_STATUS_CONFLICT;
    const char *device = (const char *)(c + 0x17d8);
    int kind = memchr(device, 0, 0x410) ? sd_device(b, device) : 0;
    if (!kind || (kind >= 2 && (n->device != (unsigned)kind - 2 || n->mutex != (unsigned)kind - 2)) ||
        ((int (*)(const char *))(b + 0x2e504))(device) != (int)n->device ||
        ((int (*)(const char *))(b + 0x2e848))(device) != (int)n->mutex) return PILOT_STATUS_CONFLICT;
    uintptr_t media = u64(c + 0x63b8);
    if (!range(n, media, 0xe8)) return PILOT_STATUS_CONFLICT;
    unsigned fs = u16(c + 0x17c0), flags = u32(media);
    if (fs < 1 || fs > 4 || (flags & (writing ? 0x147u : 0x140u)) ||
        u32(c + 0x6574)) return PILOT_STATUS_UNSUPPORTED;
    if (u32(c + 0x63e0)) return PILOT_STATUS_IO;
    if (u64(b + 0x158530 + (n->drive - 'A') * 0x158 + 0xf8)) return PILOT_STATUS_CONFLICT;
    return PILOT_STATUS_OK;
}

static PilotStatus release(struct pilot_fsys_native *n, uintptr_t self, PilotStatus result)
{
    if ((uintptr_t)pthread_self() != self || u64(owner(n)) != self ||
        ((int (*)(unsigned))(n->base + 0x46d5c))(n->mutex)) {
        __atomic_store_n(&n->poisoned, 1, __ATOMIC_RELEASE); return PILOT_STATUS_IO;
    }
    PilotStatus rc = valid(n); return rc ? rc : result;
}

static PilotStatus acquire(struct pilot_fsys_native *n, int writing, uintptr_t *self)
{
    PilotStatus rc = valid(n); if (rc) return rc;
    if (!(u16(n->base + 0xb7810) & 1)) return PILOT_STATUS_CONFLICT;
    *self = (uintptr_t)pthread_self();
    if (!*self || u64(owner(n)) == *self) return PILOT_STATUS_CONFLICT;
    int result = ((int (*)(unsigned))(n->base + 0x46d9c))(n->mutex);
    if ((uint32_t)result == 0x80000000u) return PILOT_STATUS_CONFLICT;
    if (result || u64(owner(n)) != *self) {
        __atomic_store_n(&n->poisoned, 1, __ATOMIC_RELEASE); return PILOT_STATUS_IO;
    }
    rc = check_locked(n, writing);
    return rc ? release(n, *self, rc) : PILOT_STATUS_OK;
}

PilotStatus pilot_fsys_native_bind(struct pilot_fsys_api *api, unsigned drive,
                                  uint64_t epoch, pilot_fsys_epoch_fn current, void *userdata)
{
    if (!api || !api->native || !api->native->layout_ok || drive < 'A' || drive > 'Z' ||
        !epoch || !current || current(userdata, drive) != epoch) return PILOT_STATUS_INVALID_ARGUMENT;
    struct pilot_fsys_native *n = api->native;
    if (__atomic_load_n(&n->poisoned, __ATOMIC_ACQUIRE)) return PILOT_STATUS_IO;
    if (__atomic_load_n(&n->bound, __ATOMIC_ACQUIRE)) {
        if (n->drive != drive || n->epoch != epoch || n->current != current || n->userdata != userdata) {
            pilot_fsys_native_poison(api); return PILOT_STATUS_CONFLICT;
        }
        uintptr_t self; PilotStatus rc = acquire(n, 0, &self);
        return rc ? rc : release(n, self, PILOT_STATUS_OK);
    }
    /* Snapshot under the original locks; do not publish a tentative binding.
     * A failed first acquire must remain a retryable, genuinely unbound state. */
    unsigned held; PilotStatus rc = all_devices_lock(n->base, &held);
    if (rc) return all_devices_unlock(n->base, held, rc);
    struct pilot_fsys_native pending = {0};
    uintptr_t context = u64(n->base + FS_G + (drive - 'A') * 8);
    int device = -1, mutex = -1;
    if (!range(n, context, 0x66b8)) rc = PILOT_STATUS_CONFLICT;
    else {
        const char *name = (const char *)(context + 0x17d8);
        int kind = memchr(name, 0, 0x410) ? sd_device(n->base, name) : 0;
        if (!kind) rc = PILOT_STATUS_UNSUPPORTED;
        else {
            device = ((int (*)(const char *))(n->base + 0x2e504))(name);
            mutex = ((int (*)(const char *))(n->base + 0x2e848))(name);
            if (device < 0 || device >= 38 || mutex < 0 || mutex >= 16 ||
                (kind >= 2 && (device != kind - 2 || mutex != kind - 2))) rc = PILOT_STATUS_UNSUPPORTED;
        }
    }
    rc = all_devices_unlock(n->base, held, rc); if (rc) return rc;
    pending.base = n->base; pending.context = context; pending.layout_ok = 1; pending.bound = 1;
    pending.drive = drive; pending.device = (unsigned)device; pending.mutex = (unsigned)mutex;
    pending.epoch = epoch; pending.current = current; pending.userdata = userdata;
    uintptr_t self; rc = acquire(&pending, 0, &self);
    if (!rc) rc = release(&pending, self, PILOT_STATUS_OK);
    if (__atomic_load_n(&pending.poisoned, __ATOMIC_ACQUIRE)) pilot_fsys_native_poison(api);
    if (rc) return rc;
    n->context = context; n->drive = drive; n->device = (unsigned)device; n->mutex = (unsigned)mutex;
    n->epoch = epoch; n->current = current; n->userdata = userdata;
    __atomic_store_n(&n->bound, 1, __ATOMIC_RELEASE);
    /* An event between the last locked check and publication must reject this
     * candidate too, even if its callback observed bound==0 at the time. */
    return valid(n);
}

static int path_ok(const struct pilot_fsys_native *n, const char *path, size_t *parent)
{
    if (!n || !path || path[0] != (char)n->drive || path[1] != ':') return 0;
    if (strncmp(path + 2, PILOT_CARD_ROOT, sizeof(PILOT_CARD_ROOT) - 1) ||
        (path[sizeof(PILOT_CARD_ROOT) + 1] && path[sizeof(PILOT_CARD_ROOT) + 1] != '/')) return 0;
    size_t last = 2, begin = 3, i;
    for (i = 3; i < 256 && path[i]; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c == '/') {
            if (i == begin || path[i - 1] == '.') return 0;
            last = i; begin = i + 1;
        } else if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                     (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) return 0;
        else if (c == '.' && i == begin) return 0;
    }
    if (i == 256 || i == begin || path[i - 1] == '.') return 0;
    if (parent) *parent = last;
    return 1;
}

PilotStatus pilot_fsys_native_probe(const struct pilot_fsys_api *api, const char *path, int writing)
{
    if (!api || !path_ok(api->native, path, NULL) || (writing != 0 && writing != 1)) return PILOT_STATUS_INVALID_ARGUMENT;
    uintptr_t self; PilotStatus rc = acquire(api->native, writing, &self);
    return rc ? rc : release(api->native, self, PILOT_STATUS_OK);
}

static PilotStatus raw_stat(struct pilot_fsys_native *n, const char *path, uint8_t stat[32],
                            struct pilot_fsys_presence *info)
{
    uint64_t path_info[132] = {0}; memset(stat, 0, 32);
    int result = ((int (*)(uintptr_t, const char *, void *))(n->base + 0x3c1a4))(n->context, path, path_info);
    uintptr_t tail = u64((uintptr_t)path_info + 8);
    if (!result || !inside(tail, 1, (uintptr_t)path_info + 0x10, (uintptr_t)path_info + sizeof(path_info)) ||
        (!*(const uint8_t *)tail && !(path[0] && path[1] == ':' && path[2] == '/' && !path[3])) ||
        (((const uint8_t *)path_info)[2] & 4)) return PILOT_STATUS_INVALID_ARGUMENT;
    ((void (*)(uintptr_t))(n->base + 0x46e9c))(u64(n->context + 0x298));
    if (((int (*)(int))(n->base + 0x55488))(0)) return PILOT_STATUS_IO;
    info->pf_internal = 0;
    result = ((int (*)(uintptr_t, const char *, void *))(n->base + 0x40f00))(n->context, (const char *)path_info + 0x10, stat);
    info->native_status = result;
    if (result) info->pf_internal = ((int (*)(void))(n->base + 0x55484))();
    return result ? PILOT_STATUS_IO : PILOT_STATUS_OK;
}

PilotStatus pilot_fsys_native_presence(const struct pilot_fsys_api *api, const char *path,
                                      struct pilot_fsys_presence *info)
{
    if (!info) return PILOT_STATUS_INVALID_ARGUMENT;
    memset(info, 0, sizeof(*info)); info->stage = "arguments"; size_t parent;
    if (!api || !path_ok(api->native, path, &parent)) return PILOT_STATUS_INVALID_ARGUMENT;
    struct pilot_fsys_native *n = api->native; uintptr_t self;
    info->stage = "acquire"; PilotStatus rc = acquire(n, 0, &self); if (rc) return rc;
    char directory[256]; size_t length = parent == 2 ? 3 : parent;
    memcpy(directory, path, length); directory[length] = 0;
    uint8_t stat[32]; info->stage = "parent"; rc = raw_stat(n, directory, stat, info);
    if (!rc && (stat[0x1e] & 0x18) != 0x10) rc = PILOT_STATUS_CONFLICT;
    if (!rc) {
        info->stage = "leaf"; rc = raw_stat(n, path, stat, info);
        if (!rc) {
            info->size = u64((uintptr_t)stat);
            info->kind = (stat[0x1e] & 8) ? PILOT_FSYS_OTHER :
                (stat[0x1e] & 0x10) ? PILOT_FSYS_DIRECTORY : PILOT_FSYS_FILE;
        } else if ((uint32_t)info->native_status == 0x80000051u && info->pf_internal == 3) {
            info->stage = "proven_absent"; rc = PILOT_STATUS_NOT_FOUND;
        }
    }
    PilotStatus end = release(n, self, rc);
    if (end) { info->size = 0; info->kind = PILOT_FSYS_NONE; }
    return end;
}

PilotStatus pilot_fsys_native_complete(const struct pilot_fsys_api *api, const char *path)
{
    PilotStatus rc = pilot_fsys_native_probe(api, path, 1); if (rc) return rc;
    struct pilot_fsys_native *n = api->native;
    if (!api->flush_volume || api->flush_volume(n->drive)) {
        pilot_fsys_native_poison(api); return PILOT_STATUS_IO;
    }
    /* Each native wait may release its own locks. Stop between stages if a
     * lifecycle observer invalidated this binding; never drain a later stage
     * merely because the previous stage returned success on a changed drive. */
    rc = pilot_fsys_native_probe(api, path, 1); if (rc) goto failed;
    if (((int (*)(unsigned))(n->base + 0x48110))(n->drive)) {
        pilot_fsys_native_poison(api); return PILOT_STATUS_IO;
    }
    rc = pilot_fsys_native_probe(api, path, 1); if (rc) goto failed;
    int detail = 0;
    int result = ((int (*)(unsigned, uintptr_t, uintptr_t, unsigned, uint64_t, int *))
                  (n->base + 0x52e70))(n->drive, 0, 0, 1, 0, &detail);
    if (result != 1 || detail) { pilot_fsys_native_poison(api); return PILOT_STATUS_IO; }
    rc = pilot_fsys_native_probe(api, path, 1);
failed:
    if (rc) pilot_fsys_native_poison(api);
    return rc;
}

int pilot_fsys_module_id_valid(const char *id)
{
    if (!id || !*id || *id == '.') return 0;
    size_t i = 0;
    for (; i <= PILOT_MODULE_ID_MAX && id[i]; ++i) {
        unsigned c = (unsigned char)id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) return 0;
        if (c == '.' && id[i + 1] == '.') return 0;
    }
    return i <= PILOT_MODULE_ID_MAX && id[i - 1] != '.';
}

PilotStatus pilot_fsys_ensure_directory(const struct pilot_fsys_api *api, const char *path)
{
    if (!api || !api->mkdir_path) return PILOT_STATUS_UNSUPPORTED;
    struct pilot_fsys_presence info;
    PilotStatus rc = pilot_fsys_native_presence(api, path, &info);
    if (!rc) return info.kind == PILOT_FSYS_DIRECTORY ? PILOT_STATUS_OK : PILOT_STATUS_CONFLICT;
    if (rc != PILOT_STATUS_NOT_FOUND) return rc;
    rc = pilot_fsys_native_probe(api, path, 1); if (rc) return rc;
    if (api->mkdir_path(path)) { pilot_fsys_native_poison(api); return PILOT_STATUS_IO; }
    rc = pilot_fsys_native_complete(api, path);
    if (!rc) rc = pilot_fsys_native_presence(api, path, &info);
    if (!rc && info.kind != PILOT_FSYS_DIRECTORY) rc = PILOT_STATUS_CONFLICT;
    if (rc) pilot_fsys_native_poison(api);
    return rc;
}
