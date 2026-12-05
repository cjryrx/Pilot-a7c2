#define _GNU_SOURCE
#include "pilot_internal.h"
#include "../../tools/runtime/pilot_sha256.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define PILOT_MANIFEST_CAPACITY 4096u
#define PILOT_MODULE_NAME_CAPACITY 65u
#define PILOT_MODULE_MAX_BYTES (2u * 1024u * 1024u)
#define PILOT_MODULE_MAX_TOTAL_BYTES (8u * 1024u * 1024u)
#define PILOT_FNV64_OFFSET 14695981039346656037ull
#define PILOT_FNV64_PRIME 1099511628211ull
#define PILOT_TMPFS_MAGIC 0x01021994
#ifndef PILOT_MODULE_POLL_LIMIT
#define PILOT_MODULE_POLL_LIMIT 300u
#endif

/* Optional Fork extension, preserving Pilot ABI 2. Only these explicitly
 * read-only probes may repeat; the actual init entry is always called once.
 * Sleeping only paces the probes and is never evidence of camera readiness. */
static PilotStatus module_wait(void *symbol, const PilotApi *api, int readiness)
{
    if (!symbol) return PILOT_STATUS_OK;
    PilotModuleReady ready = 0; PilotModuleCompletion completion = 0;
    if (readiness) memcpy(&ready, &symbol, sizeof(ready));
    else memcpy(&completion, &symbol, sizeof(completion));
    const struct timespec delay = {0, 100000000l};
    for (unsigned i = 0; i < PILOT_MODULE_POLL_LIMIT; ++i) {
        if (!__atomic_load_n(&g_pilot.optional_features_enabled, __ATOMIC_ACQUIRE))
            return PILOT_STATUS_DISABLED;
        PilotStatus result = readiness ? ready(api) : completion();
        if (result != PILOT_STATUS_DISABLED) return result;
        if (i + 1u < PILOT_MODULE_POLL_LIMIT && nanosleep(&delay, 0) != 0)
            return PILOT_STATUS_SYSTEM;
    }
    return PILOT_STATUS_DISABLED;
}

struct module_stage {
    int fd;
    int staged;
    char path[64];
    unsigned char digest[32];
};

/* Retained together with dlopen handles, including failed module init. */
static int retained_module_fds[PILOT_MODULE_MAX_COUNT];

struct json_cursor {
    const char *cursor;
    const char *end;
};

static int filename_equal(const char *a, const char *b)
{
    while (*a && *b) {
        unsigned char x = (unsigned char)*a++, y = (unsigned char)*b++;
        if (x >= 'A' && x <= 'Z') x += 'a' - 'A';
        if (y >= 'A' && y <= 'Z') y += 'a' - 'A';
        if (x != y) return 0;
    }
    return *a == *b;
}

static void json_skip_space(struct json_cursor *json)
{
    while (json->cursor < json->end &&
           (*json->cursor == ' ' || *json->cursor == '\t' ||
            *json->cursor == '\r' || *json->cursor == '\n'))
        ++json->cursor;
}

static int json_expect(struct json_cursor *json, char expected)
{
    json_skip_space(json);
    if (json->cursor == json->end || *json->cursor != expected) return 0;
    ++json->cursor;
    return 1;
}

static int parse_modules_json(const char *data,
                              size_t length,
                              char names[PILOT_MODULE_MAX_COUNT]
                                         [PILOT_MODULE_NAME_CAPACITY],
                              size_t *count_out)
{
    struct json_cursor json = {data, data + length};
    size_t count = 0;
    if (!json_expect(&json, '{')) return 0;

    json_skip_space(&json);
    if (json.cursor == json.end || *json.cursor++ != '"') return 0;
    static const char key[] = "modules";
    for (size_t i = 0; i < sizeof(key) - 1; ++i) {
        if (json.cursor == json.end || *json.cursor++ != key[i]) return 0;
    }
    if (!json_expect(&json, '"') || !json_expect(&json, ':') ||
        !json_expect(&json, '['))
        return 0;

    json_skip_space(&json);
    while (json.cursor < json.end && *json.cursor != ']') {
        if (count >= PILOT_MODULE_MAX_COUNT || !json_expect(&json, '"'))
            return 0;
        size_t name_length = 0;
        while (json.cursor < json.end && *json.cursor != '"') {
            unsigned char ch = (unsigned char)*json.cursor++;
            if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                  (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
                  ch == '.'))
                return 0;
            if (name_length + 1 >= PILOT_MODULE_NAME_CAPACITY) return 0;
            names[count][name_length++] = (char)ch;
        }
        if (json.cursor == json.end || *json.cursor++ != '"' ||
            name_length < 4 ||
            strcmp(names[count] + name_length - 3, ".so") != 0 ||
            names[count][0] == '.' || strstr(names[count], ".."))
            return 0;
        names[count][name_length] = '\0';
        for (size_t old = 0; old < count; ++old)
            if (filename_equal(names[old], names[count])) return 0;
        ++count;

        json_skip_space(&json);
        if (json.cursor < json.end && *json.cursor == ',') {
            ++json.cursor;
            json_skip_space(&json);
            if (json.cursor == json.end || *json.cursor == ']') return 0;
            continue;
        }
        break;
    }

    if (!json_expect(&json, ']') || !json_expect(&json, '}')) return 0;
    json_skip_space(&json);
    if (json.cursor != json.end) return 0;
    *count_out = count;
    return 1;
}

/* Startup's read-only package-volume admission uses the loader's exact parser.
 * Empty module arrays remain valid; absent or malformed manifests do not. */
__attribute__((visibility("hidden")))
PilotStatus pilot_validate_manifest_volume(const struct pilot_fsys_api *api, char drive)
{
    char path[64], manifest[PILOT_MANIFEST_CAPACITY];
    int length = snprintf(path, sizeof(path), "%c:/pilot/%s", drive, PILOT_MANIFEST_NAME);
    if (length <= 0 || (size_t)length >= sizeof(path)) return PILOT_STATUS_RANGE;
    size_t bytes = 0, count = 0; int not_found = 0;
    PilotStatus rc = pilot_fsys_read_all(api, path, manifest, sizeof(manifest) - 1, &bytes, &not_found);
    if (rc) return rc;
    char names[PILOT_MODULE_MAX_COUNT][PILOT_MODULE_NAME_CAPACITY] = {{0}};
    return parse_modules_json(manifest, bytes, names, &count) ? PILOT_STATUS_OK : PILOT_STATUS_INVALID_ARGUMENT;
}

static int module_data_name(const char *filename,
                            char name[PILOT_MODULE_NAME_CAPACITY])
{
    size_t length = filename ? strlen(filename) : 0;
    if (length <= 3 || strcmp(filename + length - 3, ".so") != 0 ||
        length - 3 >= PILOT_MODULE_NAME_CAPACITY)
        return 0;
    memcpy(name, filename, length - 3);
    name[length - 3] = '\0';
    return 1;
}

static int valid_filename(const char *name)
{
    if (!name || !*name || name[0] == '.' || strstr(name, "..")) return 0;
    size_t length = strlen(name);
    if (length < 4 || length >= PILOT_MODULE_NAME_CAPACITY ||
        strcmp(name + length - 3, ".so") != 0)
        return 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned char ch = (unsigned char)name[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
              ch == '.'))
            return 0;
    }
    return 1;
}

static void module_log(const char *message)
{
    const PilotApi *api = PILOT_GET_API_FN();
    if (api && api->log && api->log->print)
        (void)api->log->print(message);
}

static const char *const pilot_known_model_ids[] = PILOT_MODEL_IDS;

/* A module must export exactly this body's tag.  Check for foreign tags too
 * so the log names the body the module was actually built for.  This runs
 * before pilot_module_init(), so a wrong-body module never touches the appFw
 * or CP memory APIs. */
static int module_model_matches(void *handle, char *found_out,
                                size_t found_capacity)
{
    if (dlsym(handle, PILOT_MODULE_MODEL_SYMBOL)) return 1;
    if (found_out && found_capacity) found_out[0] = '\0';
    for (size_t i = 0; pilot_known_model_ids[i]; ++i) {
        const char *model_id = pilot_known_model_ids[i];
        if (strcmp(model_id, PILOT_MODEL_ID) == 0) continue;
        char candidate[64];
        int length = snprintf(candidate, sizeof(candidate), "%s%s",
                              PILOT_MODULE_MODEL_PREFIX, model_id);
        if (length <= 0 || (size_t)length >= sizeof(candidate)) continue;
        if (dlsym(handle, candidate)) {
            if (found_out)
                snprintf(found_out, found_capacity, "%s", model_id);
            return 0;
        }
    }
    if (found_out) snprintf(found_out, found_capacity, "%s", "none");
    return 0;
}

/* dlopen()ed libraries stay resident; keep the handle so nothing is unloaded
 * on a failed traversal, but never write past the fixed handle table. */
static void retain_module_handle(void *handle, struct module_stage *stage)
{
    if (g_pilot.module_count < PILOT_MODULE_MAX_COUNT) {
        retained_module_fds[g_pilot.module_count] = stage->fd;
        stage->fd = -1;
        g_pilot.module_handles[g_pilot.module_count++] = handle;
    }
}

/* Per-module lines must carry the manifest name: the main log has no other
 * way to tell which module succeeded or failed. Prefixing here keeps every
 * call site consistent and stays below the 768-byte api_log_write() limit. */
static void module_log_named(const char *name, const char *format, ...)
{
    char body[640];
    va_list args;
    va_start(args, format);
    int length = vsnprintf(body, sizeof(body), format, args);
    va_end(args);
    if (length <= 0 || (size_t)length >= sizeof(body)) return;

    char message[768];
    int total = snprintf(message, sizeof(message), "name=%s %s",
                         name ? name : "unknown", body);
    if (total > 0 && (size_t)total < sizeof(message))
        module_log(message);
}

static void log_system_error(const char *operation, const char *path, int error)
{
    char message[256];
    int length = snprintf(message, sizeof(message),
                          "Pilot %s failed path=%s errno=%d",
                          operation, path, error);
    if (length > 0 && (size_t)length < sizeof(message))
        module_log(message);
}

static uint64_t package_hash_update(uint64_t hash,
                                    const void *data,
                                    size_t length)
{
    const unsigned char *bytes = data;
    for (size_t i = 0; i < length; ++i) {
        hash ^= bytes[i];
        hash *= PILOT_FNV64_PRIME;
    }
    return hash;
}

static PilotStatus stage_module(const char *name,
                                struct module_stage *stage,
                                size_t *staged_total_bytes,
                                uint64_t *package_hash)
{
    if (!valid_filename(name) || !stage || !staged_total_bytes ||
        !package_hash ||
        *staged_total_bytes > PILOT_MODULE_MAX_TOTAL_BYTES)
        return PILOT_STATUS_INVALID_ARGUMENT;

    *package_hash = package_hash_update(*package_hash, name, strlen(name) + 1);

    char source[160];
    int source_size = snprintf(source, sizeof(source), "%c:/pilot/%s",
                               g_pilot.drive_letter, name);
    if (source_size <= 0 || (size_t)source_size >= sizeof(source))
        return PILOT_STATUS_RANGE;

    /* The scoped Fsys reader owns the file lock, exact size/EOF checks and
     * media epoch. Never bypass it with unsynchronized raw Fsys calls. */
    unsigned char *source_bytes = malloc(PILOT_MODULE_MAX_BYTES);
    if (!source_bytes) return PILOT_STATUS_SYSTEM;
    size_t total = 0; int absent = 0;
    PilotStatus result = pilot_fsys_read_all(&g_pilot.fsys, source, source_bytes,
                                             PILOT_MODULE_MAX_BYTES, &total, &absent);
    if (result != PILOT_STATUS_OK || !total ||
        total > PILOT_MODULE_MAX_TOTAL_BYTES - *staged_total_bytes) {
        free(source_bytes);
        return result != PILOT_STATUS_OK ? result : PILOT_STATUS_RANGE;
    }
    *package_hash = package_hash_update(*package_hash, source_bytes, total);
    int output = (int)syscall(SYS_memfd_create, name, 3u);
    if (output < 0) {
        free(source_bytes); log_system_error("memfd_create", name, errno);
        return PILOT_STATUS_IO;
    }
    struct statfs fs;
    if (fstatfs(output, &fs) != 0 || fs.f_type != PILOT_TMPFS_MAGIC) {
        free(source_bytes); (void)close(output); return PILOT_STATUS_UNSUPPORTED;
    }
    size_t written = 0;
    while (written < total) {
        ssize_t n = write(output, source_bytes + written, total - written);
        if (n <= 0 || (size_t)n > total - written) { result = PILOT_STATUS_IO; break; }
        written += (size_t)n;
    }
    free(source_bytes);
    const int seals = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
    if (result == PILOT_STATUS_OK &&
        (fcntl(output, F_ADD_SEALS, seals) != 0 ||
         fcntl(output, F_GET_SEALS) != seals))
        result = PILOT_STATUS_IO;

    unsigned char *data = 0;
    if (result == PILOT_STATUS_OK) {
        data = malloc(total ? total : 1u);
        if (!data) result = PILOT_STATUS_IO;
    }
    size_t readback = 0;
    while (result == PILOT_STATUS_OK && readback < total) {
        ssize_t n = pread(output, data + readback, total - readback, (off_t)readback);
        if (n <= 0 || (size_t)n > total - readback) result = PILOT_STATUS_IO;
        else readback += (size_t)n;
    }
    if (result == PILOT_STATUS_OK) {
        if (!pilot_module_elf_check(data, total)) result = PILOT_STATUS_UNSUPPORTED;
        else pilot_sha256_bytes(data, total, stage->digest);
    }
    free(data);
    int path_size = snprintf(stage->path, sizeof(stage->path), "/proc/self/fd/%d", output);
    if (path_size <= 0 || (size_t)path_size >= sizeof(stage->path)) result = PILOT_STATUS_RANGE;
    if (result != PILOT_STATUS_OK) (void)close(output);
    else { stage->fd = output; *staged_total_bytes += total; }
    return result;
}

void pilot_load_modules(void)
{
    if (!__atomic_load_n(&g_pilot.optional_features_enabled, __ATOMIC_ACQUIRE))
        return;

    char manifest_path[64];
    int path_size = snprintf(manifest_path, sizeof(manifest_path),
                             "%c:/pilot/%s", g_pilot.drive_letter,
                             PILOT_MANIFEST_NAME);
    if (path_size <= 0 || (size_t)path_size >= sizeof(manifest_path)) {
        __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
        return;
    }

    char manifest[PILOT_MANIFEST_CAPACITY];
    size_t manifest_length = 0;
    int not_found = 0;
    PilotStatus read_status = pilot_fsys_read_all(&g_pilot.fsys,
                                                  manifest_path,
                                                  manifest,
                                                  sizeof(manifest) - 1,
                                                  &manifest_length,
                                                  &not_found);
    if (read_status != PILOT_STATUS_OK) {
        if (not_found) {
            module_log("Pilot " PILOT_MANIFEST_NAME " not found; no modules loaded");
            return;
        }
        __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
        return;
    }
    manifest[manifest_length] = '\0';

    char names[PILOT_MODULE_MAX_COUNT][PILOT_MODULE_NAME_CAPACITY] = {{0}};
    size_t count = 0;
    if (!parse_modules_json(manifest, manifest_length, names, &count)) {
        module_log("Pilot " PILOT_MANIFEST_NAME " rejected; optional features disabled");
        __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
        return;
    }
    {
        char message[128];
        int length = snprintf(message, sizeof(message),
                              "Pilot " PILOT_MANIFEST_NAME " loaded count=%zu", count);
        if (length > 0 && (size_t)length < sizeof(message))
            module_log(message);
    }

    uint64_t package_hash = package_hash_update(PILOT_FNV64_OFFSET,
                                               manifest, manifest_length);
    if (count == 0) return;

    size_t staged_total_bytes = 0;
    struct module_stage stages[PILOT_MODULE_MAX_COUNT] = {{0}};
    for (size_t i = 0; i < PILOT_MODULE_MAX_COUNT; ++i) stages[i].fd = -1;
    size_t staged_count = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!__atomic_load_n(&g_pilot.optional_features_enabled, __ATOMIC_ACQUIRE))
            goto cleanup;

        PilotStatus stage_status = stage_module(names[i], &stages[i],
                                                &staged_total_bytes,
                                                &package_hash);
        if (stage_status == PILOT_STATUS_UNSUPPORTED) {
            module_log_named(names[i], "Pilot module ELF/model preflight rejected before dlopen");
            continue;
        }
        if (stage_status != PILOT_STATUS_OK) {
            module_log_named(names[i], "Pilot module staging failed status=%d; remaining modules skipped",
                             (int)stage_status);
            __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
            goto cleanup;
        }
        stages[i].staged = 1;
        ++staged_count;
    }
    if (!staged_count) goto cleanup;

    enum pilot_fuse_state previous_state = PILOT_FUSE_STATE_INVALID;
    uint64_t previous_package = 0;
    PilotStatus fuse_status = pilot_fuse_read_state(&previous_state,
                                                    &previous_package);
    if (fuse_status != PILOT_STATUS_OK ||
        previous_state == PILOT_FUSE_STATE_INVALID) {
        (void)pilot_fuse_append_state(PILOT_FUSE_STATE_TRIPPED, package_hash);
        module_log("Pilot module fuse state unreadable; optional modules disabled");
        __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
        goto cleanup;
    }
    if (previous_state == PILOT_FUSE_STATE_ARMED ||
        previous_state == PILOT_FUSE_STATE_TRIPPED) {
        if (previous_state == PILOT_FUSE_STATE_ARMED)
            (void)pilot_fuse_append_state(PILOT_FUSE_STATE_TRIPPED,
                                          package_hash);
        module_log("Pilot prior startup incomplete; all module packages remain quarantined until recovery");
        __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
        goto cleanup;
    }

    if (pilot_fuse_append_state(PILOT_FUSE_STATE_ARMED,
                                package_hash) != PILOT_STATUS_OK) {
        module_log("Pilot module fuse arm record failed; modules not loaded");
        __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
        goto cleanup;
    }

    int traversal_complete = 1;
    for (size_t i = 0; i < count; ++i) {
        if (!stages[i].staged) continue;
        if (!__atomic_load_n(&g_pilot.optional_features_enabled, __ATOMIC_ACQUIRE)) {
            traversal_complete = 0;
            break;
        }

        module_log_named(names[i], "Pilot module loading index=%zu/%zu path=%s",
                         i + 1, count, stages[i].path);

        const int seals = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
        if (stages[i].fd < 0 || fcntl(stages[i].fd, F_GET_SEALS) != seals) {
            module_log_named(names[i], "Pilot module immutable staging identity lost before dlopen");
            __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
            traversal_complete = 0;
            break;
        }
        void *handle = dlopen(stages[i].path, RTLD_NOW | RTLD_LOCAL);
        if (!handle) {
            const char *error = dlerror();
            module_log_named(names[i], "Pilot module dlopen failed error=%s",
                             error ? error : "unknown");
            __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
            traversal_complete = 0;
            break;
        }

        char found_model[24];
        if (!module_model_matches(handle, found_model, sizeof(found_model))) {
            module_log_named(names[i],
                             "Pilot module model mismatch expected=%s found=%s tag=%s; remaining modules skipped",
                             PILOT_MODEL_ID, found_model,
                             PILOT_MODULE_MODEL_SYMBOL);
            __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
            retain_module_handle(handle, &stages[i]);
            traversal_complete = 0;
            break;
        }

        void *symbol = dlsym(handle, PILOT_MODULE_INIT_SYMBOL);
        PilotModuleInit init = 0;
        if (symbol && sizeof(init) == sizeof(symbol))
            memcpy(&init, &symbol, sizeof(init));
        if (!init) {
            module_log_named(names[i], "Pilot module init symbol missing; remaining modules skipped");
            __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
            retain_module_handle(handle, &stages[i]);
            traversal_complete = 0;
            break;
        }

        char data_name[PILOT_MODULE_NAME_CAPACITY];
        const PilotApi *module_api = 0;
        PilotStatus api_status = module_data_name(names[i], data_name)
            ? pilot_api_for_module(data_name, &module_api)
            : PILOT_STATUS_INVALID_ARGUMENT;
        if (api_status != PILOT_STATUS_OK || !module_api) {
            module_log_named(names[i], "Pilot module API binding failed status=%d",
                             (int)api_status);
            __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
            retain_module_handle(handle, &stages[i]);
            traversal_complete = 0;
            break;
        }

        /* Create <drive>:/pilot/modules/<stem>/ eagerly, so a module that
         * never calls get_module_dir/file/mlog still gets its data folder.
         * A failure is report-only: it must not skip the module, change the
         * fuse state, disable optional features, or restart the traversal. */
        {
            char module_data_dir[128];
            PilotStatus dir_status = pilot_get_module_dir_impl(
                data_name, module_data_dir, sizeof(module_data_dir));
            if (dir_status != PILOT_STATUS_OK) {
                module_log_named(names[i], "Pilot module data dir unavailable status=%d",
                                 (int)dir_status);
            }
        }

        PilotStatus ready_status = module_wait(dlsym(handle, PILOT_MODULE_READY_SYMBOL), module_api, 1);
        if (ready_status != PILOT_STATUS_OK) {
            module_log_named(names[i], "Pilot module native readiness failed status=%d; init not called",
                             (int)ready_status);
            __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
            retain_module_handle(handle, &stages[i]);
            traversal_complete = 0;
            break;
        }
        PilotStatus init_status = init(module_api);
        if (init_status != PILOT_STATUS_OK) {
            module_log_named(names[i], "Pilot module initialization failed status=%d; remaining modules skipped",
                             (int)init_status);
            __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
            retain_module_handle(handle, &stages[i]);
            traversal_complete = 0;
            break;
        }

        if (g_pilot.module_count < PILOT_MODULE_MAX_COUNT)
            retain_module_handle(handle, &stages[i]);
        else {
            module_log_named(names[i], "Pilot module limit reached; remaining modules skipped");
            __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
            traversal_complete = 0;
            break;
        }

        PilotStatus completion_status = module_wait(dlsym(handle, PILOT_MODULE_COMPLETION_SYMBOL), module_api, 0);
        if (completion_status != PILOT_STATUS_OK) {
            module_log_named(names[i], "Pilot module completion failed status=%d; resident resources retained",
                             (int)completion_status);
            __atomic_store_n(&g_pilot.optional_features_enabled, 0, __ATOMIC_RELEASE);
            traversal_complete = 0;
            break;
        }

        module_log_named(names[i], "Pilot module initialized index=%zu/%zu status=0",
                         i + 1, count);
    }

    if (traversal_complete &&
        pilot_fuse_append_state(PILOT_FUSE_STATE_COMPLETE,
                                package_hash) != PILOT_STATUS_OK)
        module_log("Pilot module fuse completion record failed");
cleanup:
    for (size_t i = 0; i < count; ++i)
        if (stages[i].fd >= 0) (void)close(stages[i].fd);
}
