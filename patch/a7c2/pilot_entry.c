#define _GNU_SOURCE
#include "pilot_internal.h"
#include "pilot_startup_diagnostic.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static atomic_flag pilot_started = ATOMIC_FLAG_INIT;
static pthread_mutex_t runtime_lock = PTHREAD_MUTEX_INITIALIZER;
static int runtime_active, runtime_attempted, runtime_invalidated;
__attribute__((visibility("hidden")))
PilotStatus pilot_validate_manifest_volume(const struct pilot_fsys_api *api, char drive);
struct pilot_runtime g_pilot = {
    .optional_features_enabled = 0, .time_feature_enabled = 0,
    .log_lock = PTHREAD_MUTEX_INITIALIZER,
};

__attribute__((visibility("default"), used))
const unsigned int PILOT_MARKER_FN = 0x50494c31u;

static void pilot_runtime_log(const char *message)
{
    (void)mkdir("/tmp_wbshd/pilot", 0700);
    int fd = open("/tmp_wbshd/pilot/pilot-runtime.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    const char *cursor = message;size_t remaining = strlen(message);
    while (remaining) {
        ssize_t written = write(fd, cursor, remaining);
        if (written <= 0) break;
        cursor += written;remaining -= (size_t)written;
    }
    (void)close(fd);
}
static void pilot_set_feature_state(int enabled)
{
    __atomic_store_n(&g_pilot.optional_features_enabled, enabled, __ATOMIC_RELEASE);
    __atomic_store_n(&g_pilot.time_feature_enabled, enabled, __ATOMIC_RELEASE);
}
static void pilot_media_lost(void *unused)
{
    (void)unused;
    /* Called before native teardown/reject/notification. No locks, file I/O,
     * allocation, dlclose or mutation of a module's executing code here. */
    __atomic_store_n(&runtime_invalidated, 1, __ATOMIC_RELEASE);
    pilot_set_feature_state(0);
}

void pilot_runtime_mount_worker(struct pilot_mount_args mount_args,
    pilot_mkdir_fn mkdir_path, pilot_write_file_fn write_file, char drive_letter)
{
    (void)mkdir_path;(void)write_file;
    if (pthread_mutex_lock(&runtime_lock)) return;
    if (runtime_attempted || __atomic_load_n(&runtime_active, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&runtime_invalidated, __ATOMIC_ACQUIRE)) {
        pthread_mutex_unlock(&runtime_lock);return;
    }
    /* Readiness is retried before binding. Once this worker can create/write
     * card files, an uncertain result is never replayed by a mount callback. */
    runtime_attempted = 1;
    g_pilot.drive_letter = drive_letter;g_pilot.mount_flags = mount_args.mount_flags;
    g_pilot.mkdir_path = g_pilot.fsys.mkdir_path;
    g_pilot.write_file = NULL; /* Original mount helper lacks durable receipts. */
    char directory[32], marker[40], detail[256];
    int a = snprintf(directory, sizeof(directory), "%c:" PILOT_CARD_ROOT, drive_letter);
    int b = snprintf(marker, sizeof(marker), "%c:" PILOT_DISABLE_REL, drive_letter);
    int c = snprintf(g_pilot.log_path, sizeof(g_pilot.log_path), "%c:" PILOT_LOG_REL, drive_letter);
    PilotStatus rc = a > 0 && (size_t)a < sizeof(directory) && b > 0 && (size_t)b < sizeof(marker) &&
        c > 0 && (size_t)c < sizeof(g_pilot.log_path) ? PILOT_STATUS_OK : PILOT_STATUS_RANGE;
    /* Read and parse the existing bounded manifest before the first card write.
     * The loader owns the single schema; no guessed empty volume is created. */
    if (!rc) rc = pilot_validate_manifest_volume(&g_pilot.fsys, drive_letter);
    if (!rc) rc = pilot_fsys_native_probe(&g_pilot.fsys, directory, 0);
    if (!rc) rc = pilot_fsys_ensure_directory(&g_pilot.fsys, directory);
    struct pilot_fsys_check_diagnostic diagnostic = {0};int disabled = -1;
    if (!rc) disabled = pilot_fsys_check_disable(directory, marker, &g_pilot.fsys, &diagnostic);
    if (rc || disabled != 0) {
        pilot_set_feature_state(0);
        snprintf(detail, sizeof(detail), "PILOT_GATE=closed drive=%c status=%d marker=%d stage=%s native=%08X inner=%d\n",
            drive_letter, rc, disabled, diagnostic.stage ? diagnostic.stage : "prepare",
            (unsigned)diagnostic.status, diagnostic.pf2_inner);
        pilot_runtime_log(detail);pthread_mutex_unlock(&runtime_lock);return;
    }
    if (__atomic_load_n(&runtime_invalidated, __ATOMIC_ACQUIRE)) {
        pthread_mutex_unlock(&runtime_lock);return;
    }
    pilot_set_feature_state(1);
    char line[192];
    int length = snprintf(line, sizeof(line), "\nPilot startup: stock SD drive=%c epoch=%llu optional_features=enabled\n",
        drive_letter, (unsigned long long)pilot_fsys_native_epoch(NULL, (unsigned)drive_letter));
    rc = length > 0 && (size_t)length < sizeof(line) ? pilot_log_append(line, (size_t)length, 0) : PILOT_STATUS_RANGE;
    if (!rc) rc = pilot_fsys_native_probe(&g_pilot.fsys, directory, 0);
    if (rc || __atomic_load_n(&runtime_invalidated, __ATOMIC_ACQUIRE)) {
        pilot_set_feature_state(0);pilot_runtime_log("PILOT_GATE=closed reason=startup_io_or_media_changed\n");
        pthread_mutex_unlock(&runtime_lock);return;
    }
    __atomic_store_n(&runtime_active, 1, __ATOMIC_RELEASE);
    pilot_runtime_log("PILOT_GATE=open reason=stock_binding_and_durable_startup\n");
    pilot_load_modules();
    pthread_mutex_unlock(&runtime_lock);
}

static void pilot_startup_summary(void)
{
    const struct pilot_startup_diagnostic *d = pilot_fsys_startup_diagnostic();
    static const char *const stages[PD_STAGE_COUNT] = {
        "none", "ok", "arguments", "sticky_failure", "ready_epoch", "library_identity",
        "slot_precondition", "lock", "install", "unlock", "epoch", "context_range",
        "name_unterminated", "multiple", "no_sd", "bind"
    };
    char line[4096];
    int count = snprintf(line, sizeof(line),
        "PILOT_STARTUP_DIAG attempts=240 observe_calls=%u observe_failures=%u observe_busy=%u observe_rc=%d observe_stage=%s observe_last_failure=%s "
        "discover_calls=%u discover_failures=%u discover_rc=%d discover_stage=%s discover_last_failure=%s no_sd=%u multiple=%u context_range=%u name_unterminated=%u "
        "scan_call=%u contexts=%u candidates=%u name_prefixes=",
        d->observe_calls, d->observe_failures, d->observe_busy, d->observe_rc,
        d->observe_stage < PD_STAGE_COUNT ? stages[d->observe_stage] : "invalid",
        d->observe_failure_stage < PD_STAGE_COUNT ? stages[d->observe_failure_stage] : "invalid",
        d->discover_calls, d->discover_failures, d->discover_rc,
        d->discover_stage < PD_STAGE_COUNT ? stages[d->discover_stage] : "invalid",
        d->discover_failure_stage < PD_STAGE_COUNT ? stages[d->discover_failure_stage] : "invalid",
        d->no_sd, d->multiple, d->context_range, d->name_unterminated,
        d->scan_call, d->context_count, d->candidates);
    if (count < 0 || (size_t)count >= sizeof(line) - 2) return;
    size_t used = (size_t)count;
    for (unsigned i = 0; i < d->context_count && i < 26; ++i) {
        const struct pilot_startup_context *c = &d->contexts[i];
        count = snprintf(line + used, sizeof(line) - used, "%s%c:%.31s",
            i ? "," : "", (char)c->drive, c->name_valid ? c->name_prefix : "<unread>");
        if (count < 0 || (size_t)count >= sizeof(line) - used - 2) break;
        used += (size_t)count;
    }
    count = snprintf(line + used, sizeof(line) - used, " detail_count=%u detail_omitted=%u details=",
        d->detail_count, d->detail_omitted);
    if (count > 0 && (size_t)count < sizeof(line) - used - 2) used += (size_t)count;
    for (unsigned i = 0; i < d->detail_count && i < 4; ++i) {
        const struct pilot_startup_detail *c = &d->details[i];
        count = snprintf(line + used, sizeof(line) - used,
            "%s%c:valid%u/fs%u/g6574=%08X/g65a0=%08X/io63e0=%08X/media=%016llX/flags_scope%u/flags=%08X",
            i ? "," : "", (char)c->drive, c->context_valid, c->fs_type, c->gate6574,
            c->gate65a0, c->io63e0, (unsigned long long)c->media_pointer, c->media_flags_scope, c->media_flags);
        if (count < 0 || (size_t)count >= sizeof(line) - used - 2) break;
        used += (size_t)count;
    }
    line[used++] = '\n';line[used] = 0;
    pilot_runtime_log(line);
}

static void *pilot_worker(void *unused)
{
    (void)unused;const struct timespec delay = {0, 250000000l};
    const char *missing = NULL;
    if (!pilot_fsys_resolve(&g_pilot.fsys, &missing)) {
        char line[192];snprintf(line, sizeof(line), "PILOT_GATE=closed reason=stock_fsys_identity missing=%s\n", missing ? missing : "unknown");
        pilot_runtime_log(line);return NULL;
    }
    for (unsigned attempt = 0; attempt < 240; ++attempt) {
        PilotStatus rc = pilot_fsys_native_observe(&g_pilot.fsys, pilot_media_lost, NULL);
        unsigned drive = 0;
        if (!rc) rc = pilot_fsys_native_discover(&g_pilot.fsys, &drive);
        if (!rc) {
            struct pilot_mount_args args = {0};
            pilot_runtime_mount_worker(args, NULL, NULL, (char)drive);return NULL;
        }
        if (rc != PILOT_STATUS_CONFLICT && rc != PILOT_STATUS_NOT_FOUND) {
            char line[128];snprintf(line, sizeof(line), "PILOT_GATE=closed reason=stock_fsys_binding status=%d\n", rc);
            pilot_runtime_log(line);return NULL;
        }
        /* Read-only readiness retry. Epoch changes ONLY in original lifecycle
         * callbacks; neither this delay nor directory/context equality creates
         * a new epoch or permits rebinding a poisoned runtime. */
        if (__atomic_load_n(&runtime_invalidated, __ATOMIC_ACQUIRE)) return NULL;
        (void)nanosleep(&delay, NULL);
    }
    pilot_runtime_log("PILOT_GATE=closed reason=mounted_sd_not_ready\n");
    pilot_startup_summary();
    return NULL;
}
static void pilot_start_once(void)
{
    if (atomic_flag_test_and_set_explicit(&pilot_started, memory_order_acq_rel)) return;
    pthread_t thread;
    if (!pthread_create(&thread, NULL, pilot_worker, NULL)) (void)pthread_detach(thread);
    else pilot_runtime_log("PILOT_GATE=closed reason=worker_create\n");
}
__attribute__((visibility("default"), used))
void PILOT_ON_MOUNT_FN(const struct pilot_mount_args *args,
    pilot_get_drive_letter_fn get_drive_letter, pilot_mkdir_fn mkdir_path, pilot_write_file_fn write_file)
{
    /* Retain the upstream export ABI; do not trust caller-supplied helpers or
     * assign an epoch merely because an old mount notification was replayed. */
    (void)args;(void)get_drive_letter;(void)mkdir_path;(void)write_file;pilot_start_once();
}
__attribute__((constructor))
static void pilot_constructor(void)
{
    pilot_runtime_log("Pilot " PILOT_MODEL_ID " DSO constructor entered\n");
    pilot_start_once();
}
