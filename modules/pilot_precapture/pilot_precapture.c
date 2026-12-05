/* Pilot adaptation of cjryrx/a7c2-precapture, commit 7c16e4911963209ff84f57e94744c059d19d2891.
 * Original author: cjryrx, https://github.com/cjryrx/a7c2-precapture
 * Non-commercial research only; retain the upstream LICENSE and disclaimer.
 * Changes: independent AP bridge and CP state relocation, Pilot API guards,
 * ordered RAM installation, readback, and bounded failure handling.
 */
#define _GNU_SOURCE
#include "pilot.h"
#ifndef PC_HOST_TEST
/* Stable ELF64 / glibc dl_iterate_phdr prefix, avoiding a host libc sysroot.
 * Only the documented initial fields are used and callback size is checked. */
typedef struct PcPhdr {
    uint32_t type, flags;
    uint64_t offset, vaddr, paddr, filesz, memsz, align;
} PcPhdr;
typedef struct PcDlInfo {
    uintptr_t address;
    const char *name;
    const PcPhdr *phdr;
    uint16_t count;
} PcDlInfo;
extern int dl_iterate_phdr(int (*callback)(PcDlInfo *, size_t, void *), void *data);
_Static_assert(sizeof(PcPhdr) == 56 && offsetof(PcDlInfo, count) == 24, "ELF64 ABI");
#endif

PILOT_DECLARE_MODULE_MODEL();

typedef struct PcPatch {
    const char *name;
    unsigned cp, phase;
    uintptr_t address;
    size_t length;
    const unsigned char *before, *after;
} PcPatch;

#include "precapture_plan.private.h"

#define PC_COUNT (sizeof(pc_plan) / sizeof(pc_plan[0]))
#define PC_STATE 0x1b86000u
#define PC_STATE_LENGTH 0xfe8u
#define PC_BSS_SIZE 0x97d000u
#define PC_AP_END 0x51a7714u

static const PilotApi *pc_api;
static uintptr_t pc_base;
static unsigned pc_started, pc_installed;
static size_t pc_committed;
static unsigned char pc_scratch[4096];
static unsigned char pc_zero_state[PC_STATE_LENGTH];

static int pc_equal(const void *left, const void *right, size_t length)
{
    const unsigned char *a = left, *b = right;
    size_t i;
    for (i = 0; i < length; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

static unsigned pc_u32(const unsigned char *p)
{
    return (unsigned)p[0] | ((unsigned)p[1] << 8) |
           ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
}

static int pc_same_string(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static void pc_log(const char *message)
{
    if (pc_api->log && pc_api->log->print) (void)pc_api->log->print(message);
    if (pc_api->mlog && pc_api->mlog->print) (void)pc_api->mlog->print(pc_api->mlog, message);
}

static void pc_report(const char *text)
{
    pc_log(text);
    if (pc_api->file && pc_api->file->write)
        (void)pc_api->file->write(pc_api->file, "state.txt", text);
}

#ifdef PC_HOST_TEST
__attribute__((visibility("default")))
void precapture_host_set_base(uintptr_t address) { pc_base = address; }
__attribute__((visibility("default")))
void precapture_host_reset(void)
{
    pc_api = 0; pc_started = pc_installed = 0; pc_committed = 0;
}
static uintptr_t pc_find_base(void) { return pc_base; }
#else
static int pc_appfw_name(const char *name)
{
    const char *last = name;
    if (!name) return 0;
    while (*name) { if (*name == '/') last = name + 1; ++name; }
    return pc_same_string(last, "appFw.so");
}

static int pc_phdr(PcDlInfo *info, size_t size, void *opaque)
{
    size_t i;
    uintptr_t *result = opaque;
    if (size < offsetof(PcDlInfo, count) + sizeof(info->count) || !pc_appfw_name(info->name)) return 0;
    for (i = 0; i < info->count; ++i) {
        const PcPhdr *p = &info->phdr[i];
        if (p->type == 1 && p->vaddr == 0 && p->offset == 0 &&
            p->filesz >= PC_AP_END && p->memsz >= PC_AP_END &&
            (p->flags & 5) == 5) {
            *result = info->address;
            return 1;
        }
    }
    return 0;
}

static uintptr_t pc_find_base(void)
{
    uintptr_t result = 0;
    (void)dl_iterate_phdr(pc_phdr, &result);
    return result;
}
#endif

static PilotStatus pc_read(const PcPatch *p, size_t offset, void *out, size_t length)
{
    if (p->cp) return pc_api->cp_mem->read(p->address + offset, out, length);
    return pc_api->memory_read(pc_base + p->address + offset, out, length);
}

static PilotStatus pc_compare(const PcPatch *p, const unsigned char *expected)
{
    PilotStatus status = pc_read(p, 0, pc_scratch, p->length);
    if (status != PILOT_STATUS_OK) return status;
    return pc_equal(pc_scratch, expected, p->length) ? PILOT_STATUS_OK : PILOT_STATUS_CONFLICT;
}

static PilotStatus pc_patch_piece(const PcPatch *p, size_t offset,
                                  const unsigned char *expected,
                                  const unsigned char *replacement, size_t length)
{
    PilotStatus status;
    if (p->cp)
        status = pc_api->cp_mem->patch(p->address + offset, expected, replacement, length);
    else
        status = pc_api->memory_patch(pc_base + p->address + offset, expected, replacement, length);
    if (status != PILOT_STATUS_OK) return status;
    status = pc_read(p, offset, pc_scratch, length);
    if (status != PILOT_STATUS_OK) return status;
    return pc_equal(pc_scratch, replacement, length) ? PILOT_STATUS_OK : PILOT_STATUS_IO;
}

static PilotStatus pc_patch(const PcPatch *p, int restore)
{
    size_t offset;
    const unsigned char *before = restore ? p->after : p->before;
    const unsigned char *after = restore ? p->before : p->after;
    for (offset = 0; offset < p->length;) {
        size_t length = p->length - offset;
        PilotStatus status;
        if (length > (p->cp ? 2048u : 64u)) length = p->cp ? 2048u : 64u;
        status = pc_patch_piece(p, offset, before + offset, after + offset, length);
        if (status != PILOT_STATUS_OK) return status;
        offset += length;
    }
    return PILOT_STATUS_OK;
}

/* Idle is a sampled prerequisite, not a cross-core execution barrier. */
static PilotStatus pc_idle(int installed)
{
    unsigned char control[64], gates[2], context[64];
    PilotStatus status = pc_api->cp_mem->read(0x1a45c70u, control, sizeof(control));
    if (status != PILOT_STATUS_OK) return status;
    status = pc_api->cp_mem->read(0x1a53494u, gates, sizeof(gates));
    if (status != PILOT_STATUS_OK) return status;
    if (pc_u32(control + 12) || pc_u32(control + 28) || control[60] ||
        (gates[0] & 0x10u) || (gates[1] & 1u)) return PILOT_STATUS_CONFLICT;
    if (installed) {
        status = pc_api->cp_mem->read(PC_STATE, context, sizeof(context));
        if (status != PILOT_STATUS_OK) return status;
        if (pc_u32(context + 8) || pc_u32(context + 0x30)) return PILOT_STATUS_CONFLICT;
    }
    return PILOT_STATUS_OK;
}

static PilotStatus pc_dependencies(void)
{
    unsigned char header[16], bss[4], initialized[4], receiver[4];
    static const unsigned char branch_bytes[4] = {0xb0, 0xf3, 0xcb, 0xb1};
    PilotStatus status = pc_api->memory_read(pc_base + 0x60, header, sizeof(header));
    if (status != PILOT_STATUS_OK) return status;
    if (pc_u32(header) != PC_AP_END || pc_u32(header + 4) != 0 ||
        pc_u32(header + 8) != PC_AP_END || pc_u32(header + 12) != 0)
        return PILOT_STATUS_UNSUPPORTED;
    status = pc_api->cp_mem->read(0x12814cu, bss, sizeof(bss));
    if (status != PILOT_STATUS_OK) return status;
    if (pc_u32(bss) != PC_BSS_SIZE) return PILOT_STATUS_UNSUPPORTED;
    status = pc_api->cp_mem->read(0x128140u, initialized, sizeof(initialized));
    if (status != PILOT_STATUS_OK) return status;
    if (pc_u32(initialized) != 0x142aa0u) return PILOT_STATUS_UNSUPPORTED;
    status = pc_api->cp_mem->read(0x4b3b0au, receiver, sizeof(receiver));
    if (status != PILOT_STATUS_OK) return status;
    return pc_equal(receiver, branch_bytes, 4) ? PILOT_STATUS_OK : PILOT_STATUS_UNSUPPORTED;
}

static PilotStatus pc_preflight(void)
{
    size_t i;
    PilotStatus status = pc_dependencies();
    if (status != PILOT_STATUS_OK) return status;
    status = pc_idle(0);
    if (status != PILOT_STATUS_OK) return status;
    for (i = 0; i < PC_COUNT; ++i) {
        const PcPatch *p = &pc_plan[i];
        /* New BSS bytes are uninitialized by stock CRT. They are exclusively
         * reserved by the boot-header dependency and explicitly zeroed below. */
        if (p->address >= PC_STATE && p->address < PC_STATE + PC_STATE_LENGTH) continue;
        status = pc_compare(p, p->before);
        if (status != PILOT_STATUS_OK) { pc_log(p->name); return status; }
    }
    return PILOT_STATUS_OK;
}

static PilotStatus pc_initialize_state(void)
{
    PilotStatus status;
    /* This uses write only on the explicitly reserved new page; all feature
     * code and live hooks still use compare-before-patch. */
    status = pc_api->cp_mem->write(PC_STATE, pc_zero_state, PC_STATE_LENGTH);
    if (status != PILOT_STATUS_OK) return status;
    status = pc_api->cp_mem->read(PC_STATE, pc_scratch, PC_STATE_LENGTH);
    if (status != PILOT_STATUS_OK) return status;
    return pc_equal(pc_scratch, pc_zero_state, PC_STATE_LENGTH) ? PILOT_STATUS_OK : PILOT_STATUS_IO;
}

/* Rollback is deliberately limited to the interval before any AP entry was
 * published. Once a callback can be in flight, retain its code and state for
 * the rest of this boot; this SDK has no quiesce/unload contract. */
static int pc_rollback_before_ap(void)
{
    size_t i = pc_committed;
    if (pc_idle(1) != PILOT_STATUS_OK) return 0;
    while (i) {
        const PcPatch *p = &pc_plan[--i];
        if (pc_patch(p, 1) != PILOT_STATUS_OK) return 0;
    }
    return 1;
}

static int pc_mode(void)
{
    char raw[160], compact[160];
    size_t i, n = 0;
    int quoted = 0;
    PilotStatus status = pc_api->file->read(pc_api->file, PILOT_MODULE_CONFIG_NAME, raw, sizeof(raw));
    if (status == PILOT_STATUS_NOT_FOUND) return 0;
    if (status != PILOT_STATUS_OK) return -1;
    raw[sizeof(raw) - 1] = 0;
    for (i = 0; raw[i] && i < sizeof(raw); ++i) {
        unsigned char ch = (unsigned char)raw[i];
        if (ch == '\\') return -1;
        if (ch == '"') quoted = !quoted;
        if (!quoted && (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r')) continue;
        if (n + 1 >= sizeof(compact)) return -1;
        compact[n++] = (char)ch;
    }
    compact[n] = 0;
    if (pc_same_string(compact, "{\"mode\":\"audit\"}")) return 0;
    if (pc_same_string(compact, "{\"mode\":\"apply\"}")) return 1;
    if (pc_same_string(compact, "{\"mode\":\"off\"}")) return 2;
    return -1;
}

__attribute__((visibility("default")))
PilotStatus pilot_module_init(const PilotApi *api)
{
    PilotStatus status;
    size_t i;
    int mode, ap_published = 0;
    const unsigned required = PILOT_FEATURE_APPFW_MEMORY | PILOT_FEATURE_CP_MEMORY | PILOT_FEATURE_MODULE_FILES;
    if (!api || api->abi_version != PILOT_ABI_VERSION ||
        api->struct_size < offsetof(PilotApi, cp_mem) + sizeof(api->cp_mem) ||
        (api->feature_flags & required) != required ||
        !api->memory_read || !api->memory_patch || !api->file ||
        api->file->struct_size < offsetof(PilotFileApi, write) + sizeof(api->file->write) ||
        !api->file->read || !api->file->write || !api->cp_mem ||
        api->cp_mem->struct_size < offsetof(PilotCpMemApi, patch) + sizeof(api->cp_mem->patch) ||
        !api->cp_mem->read || !api->cp_mem->write || !api->cp_mem->patch)
        return PILOT_STATUS_UNSUPPORTED;
    if (pc_installed) return PILOT_STATUS_OK;
    if (pc_started) return PILOT_STATUS_CONFLICT;
    pc_api = api;
    mode = pc_mode();
    if (mode < 0) { pc_report("PRECAPTURE CONFIG_REJECTED\n"); return PILOT_STATUS_INVALID_ARGUMENT; }
    if (mode == 2) { pc_report("PRECAPTURE OFF\n"); return PILOT_STATUS_OK; }
    pc_base = pc_find_base();
    if (!pc_base) { pc_report("PRECAPTURE AP_RESERVATION_MISSING\n"); return PILOT_STATUS_UNSUPPORTED; }
    status = pc_preflight();
    if (status != PILOT_STATUS_OK) { pc_report("PRECAPTURE PREFLIGHT_REJECTED\n"); return status; }
    if (mode == 0) {
        pc_report("PRECAPTURE AUDIT_PASS NO_FEATURE_WRITES\n");
        return PILOT_STATUS_OK;
    }
    pc_started = 1;
    status = pc_initialize_state();
    if (status != PILOT_STATUS_OK) { pc_report("PRECAPTURE STATE_INIT_FAILED RESTART_REQUIRED\n"); return status; }
    for (i = 0; i < PC_COUNT; ++i) {
        const PcPatch *p = &pc_plan[i];
        if ((p->phase == 1 || p->phase == 3) &&
            (i == 0 || pc_plan[i - 1].phase != p->phase)) {
            status = pc_idle(1);
            if (status != PILOT_STATUS_OK) break;
        }
        if (p->phase >= 3) ap_published = 1;
        status = pc_patch(p, 0);
        if (status != PILOT_STATUS_OK) {
            pc_log(p->name);
            /* The failing span might be partially written. Mark it committed
             * only if complete readback matches; otherwise do not pretend the
             * previous spans can be safely erased. */
            if (pc_compare(p, p->after) == PILOT_STATUS_OK) pc_committed = i + 1;
            else if (pc_compare(p, p->before) != PILOT_STATUS_OK) ap_published = 1;
            break;
        }
        pc_committed = i + 1;
    }
    if (status != PILOT_STATUS_OK) {
        if (!ap_published && pc_rollback_before_ap())
            pc_report("PRECAPTURE INSTALL_FAILED ROLLED_BACK RESTART_REQUIRED\n");
        else
            pc_report("PRECAPTURE INSTALL_FAILED CODE_RETAINED RESTART_REQUIRED\n");
        return status;
    }
    pc_installed = 1;
    pc_report("PRECAPTURE INSTALLED RAM_ONLY WINDOW_MAX_800MS HARDWARE_UNVERIFIED\n");
    return PILOT_STATUS_OK;
}
