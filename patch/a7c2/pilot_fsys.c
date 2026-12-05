#define _GNU_SOURCE
#include "pilot_internal.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PILOT_FSYS_OPEN_READ 1
#define PILOT_FSYS_OPEN_WRITE 2
#define PILOT_FSYS_OPEN_CREATE 0xE
#define PILOT_FSYS_SEEK_END 2
#define PILOT_FSYS_IO_CHUNK 65536u
#define PILOT_FSYS_JOURNAL_MAX (1024u * 1024u)

int pilot_fsys_resolve(struct pilot_fsys_api *api, const char **missing)
{
    if (missing) *missing = "<api>";
    if (!api) return 0;
    memset(api, 0, sizeof(*api));
    return pilot_fsys_native_resolve(api, missing);
}

int pilot_fsys_is_not_found(const struct pilot_fsys_api *api, int status)
{
    (void)api; (void)status;
    /* Deprecated: an unscoped integer/PF error is never proof of absence.
     * Use native_presence(path), which owns the parent/leaf lock transaction. */
    return 0;
}

int pilot_fsys_check_disable(const char *directory, const char *marker,
                             const struct pilot_fsys_api *api,
                             struct pilot_fsys_check_diagnostic *diagnostic)
{
    if (diagnostic) {
        diagnostic->stage = "invalid_arguments"; diagnostic->status = -1;
        diagnostic->pf2_errno = -1; diagnostic->pf2_inner = -1;
    }
    if (!directory || !marker || !api) return -1;
    size_t length = strlen(directory);
    if (strncmp(directory, marker, length) || marker[length] != '/' ||
        !marker[length + 1] || strchr(marker + length + 1, '/')) return -1;
    struct pilot_fsys_presence found;
    PilotStatus rc = pilot_fsys_native_presence(api, marker, &found);
    if (diagnostic) {
        diagnostic->stage = found.stage; diagnostic->status = found.native_status ? found.native_status : rc;
        diagnostic->pf2_inner = found.pf_internal;
    }
    if (rc == PILOT_STATUS_NOT_FOUND) return 0;
    return rc == PILOT_STATUS_OK ? 1 : -1; /* Any existing entry disables. */
}

static int readable(const struct pilot_fsys_api *api)
{
    return api && api->open_file && api->read_file && api->seek_file &&
           api->lock_file && api->close_file && api->native;
}
static int writable(const struct pilot_fsys_api *api)
{ return readable(api) && api->write_file && api->flush_file && api->flush_volume; }

static PilotStatus close_once(const struct pilot_fsys_api *api, void *handle, PilotStatus result)
{
    if (api->close_file(handle) != 0) {
        pilot_fsys_native_poison(api); return PILOT_STATUS_IO;
    }
    return result;
}

static PilotStatus read_open(const struct pilot_fsys_api *api, const char *path,
                             void **out, uint64_t *length)
{
    *out = NULL; *length = 0;
    PilotStatus rc = pilot_fsys_native_probe(api, path, 0); if (rc) return rc;
    void *handle = NULL;
    int status = api->open_file(path, &handle, PILOT_FSYS_OPEN_READ);
    if (status != 0 || !handle) {
        if (handle) pilot_fsys_native_poison(api);
        /* A path verified present disappearing during Open is an error. */
        return PILOT_STATUS_IO;
    }
    int64_t end = -1, position = -1;
    if (api->lock_file(handle, 1) != 0 ||
        api->seek_file(handle, 0, PILOT_FSYS_SEEK_END, &end) != 0 || end < 0 ||
        api->seek_file(handle, 0, 0, &position) != 0 || position != 0)
        return close_once(api, handle, PILOT_STATUS_IO);
    *out = handle; *length = (uint64_t)end; return PILOT_STATUS_OK;
}

static PilotStatus read_exact(const struct pilot_fsys_api *api, const char *path,
                              void *handle, void *data, size_t length)
{
    size_t done = 0;
    while (done < length) {
        PilotStatus rc = pilot_fsys_native_probe(api, path, 0); if (rc) return rc;
        size_t wanted = length - done;
        if (wanted > PILOT_FSYS_IO_CHUNK) wanted = PILOT_FSYS_IO_CHUNK;
        int count = api->read_file(handle, (unsigned char *)data + done, wanted);
        if (count <= 0 || (size_t)count > wanted) return PILOT_STATUS_IO;
        done += (size_t)count;
    }
    return PILOT_STATUS_OK;
}

PilotStatus pilot_fsys_read_all(const struct pilot_fsys_api *api, const char *path,
                                void *buffer, size_t capacity, size_t *length_out,
                                int *not_found_out)
{
    if (length_out) *length_out = 0;
    if (not_found_out) *not_found_out = 0;
    if (!readable(api) || !path || !buffer || !capacity || !length_out)
        return PILOT_STATUS_INVALID_ARGUMENT;
    struct pilot_fsys_presence found;
    PilotStatus rc = pilot_fsys_native_presence(api, path, &found);
    if (rc == PILOT_STATUS_NOT_FOUND) {
        if (not_found_out) *not_found_out = 1;
        return rc;
    }
    if (rc) return rc;
    if (found.kind != PILOT_FSYS_FILE) return PILOT_STATUS_CONFLICT;
    if (found.size > capacity) return PILOT_STATUS_RANGE;
    void *handle; uint64_t length;
    rc = read_open(api, path, &handle, &length); if (rc) return rc;
    if (length != found.size) rc = PILOT_STATUS_CONFLICT;
    if (!rc) rc = read_exact(api, path, handle, buffer, (size_t)length);
    unsigned char extra;
    if (!rc) rc = pilot_fsys_native_probe(api, path, 0);
    if (!rc && api->read_file(handle, &extra, 1) != 0) rc = PILOT_STATUS_IO;
    rc = close_once(api, handle, rc);
    if (!rc) rc = pilot_fsys_native_probe(api, path, 0);
    if (!rc) *length_out = (size_t)length;
    return rc;
}

/* Reopened verification of the exact written interval and final length.
 * The caller owns this namespace; no rollback or replay is attempted. */
static PilotStatus verify_written(const struct pilot_fsys_api *api, const char *path,
                                   uint64_t start, const void *data, size_t length)
{
    struct pilot_fsys_presence found;
    PilotStatus rc = pilot_fsys_native_presence(api, path, &found); if (rc) return rc;
    if (start > UINT64_MAX - length || found.kind != PILOT_FSYS_FILE ||
        found.size != start + length) return PILOT_STATUS_CONFLICT;
    void *handle; uint64_t actual;
    rc = read_open(api, path, &handle, &actual); if (rc) return rc;
    int64_t position = -1;
    if (actual != found.size || start > INT64_MAX ||
        api->seek_file(handle, (int64_t)start, 0, &position) != 0 ||
        position < 0 || (uint64_t)position != start) rc = PILOT_STATUS_IO;
    unsigned char buffer[4096]; size_t done = 0;
    while (!rc && done < length) {
        size_t count = length - done;
        if (count > sizeof(buffer)) count = sizeof(buffer);
        rc = read_exact(api, path, handle, buffer, count);
        if (!rc && memcmp(buffer, (const unsigned char *)data + done, count)) rc = PILOT_STATUS_CONFLICT;
        done += count;
    }
    unsigned char extra;
    if (!rc) rc = pilot_fsys_native_probe(api, path, 0);
    if (!rc && api->read_file(handle, &extra, 1) != 0) rc = PILOT_STATUS_IO;
    rc = close_once(api, handle, rc);
    return rc ? rc : pilot_fsys_native_probe(api, path, 1);
}

static PilotStatus write_transaction(const struct pilot_fsys_api *api, const char *path,
                                     const void *data, size_t length, int append)
{
    if (!writable(api) || !path || (!data && length)) return PILOT_STATUS_INVALID_ARGUMENT;
    struct pilot_fsys_presence found;
    PilotStatus rc = pilot_fsys_native_presence(api, path, &found);
    int absent = rc == PILOT_STATUS_NOT_FOUND;
    if (rc && !absent) return rc;
    if (!absent && found.kind != PILOT_FSYS_FILE) return PILOT_STATUS_CONFLICT;
    if (append && (length > PILOT_FSYS_JOURNAL_MAX || found.size > PILOT_FSYS_JOURNAL_MAX - length)) return PILOT_STATUS_RANGE;
    rc = pilot_fsys_native_probe(api, path, 1); if (rc) return rc;
    void *handle = NULL;
    int flags = append && !absent ? PILOT_FSYS_OPEN_WRITE : PILOT_FSYS_OPEN_CREATE;
    int status = api->open_file(path, &handle, flags);
    /* A failed create/write Open may have mutated the directory; never infer
     * absence, create again, use the mount helper, or replay after this point. */
    if (status != 0 || !handle) {
        pilot_fsys_native_poison(api); return PILOT_STATUS_IO;
    }
    uint64_t start = append && !absent ? found.size : 0;
    int64_t position = -1;
    if (api->lock_file(handle, 2) != 0 ||
        api->seek_file(handle, 0, append ? PILOT_FSYS_SEEK_END : 0, &position) != 0 ||
        position < 0 || (uint64_t)position != start) rc = PILOT_STATUS_IO;
    size_t done = 0;
    while (!rc && done < length) {
        rc = pilot_fsys_native_probe(api, path, 1); if (rc) break;
        size_t count = length - done;
        if (count > PILOT_FSYS_IO_CHUNK) count = PILOT_FSYS_IO_CHUNK;
        int written = api->write_file(handle, (const unsigned char *)data + done, count);
        if (written <= 0 || (size_t)written > count) rc = PILOT_STATUS_IO;
        else done += (size_t)written;
    }
    if (!rc) rc = pilot_fsys_native_probe(api, path, 1);
    if (!rc && api->flush_file(handle) != 0) rc = PILOT_STATUS_IO;
    rc = close_once(api, handle, rc);
    if (!rc) rc = pilot_fsys_native_complete(api, path);
    if (!rc) rc = verify_written(api, path, start, data, length);
    if (rc) pilot_fsys_native_poison(api);
    return rc;
}

PilotStatus pilot_fsys_write_new_file(const char *path, const void *data, size_t length)
{
    if (length > PILOT_MODULE_FILE_TRANSFER_MAX) return PILOT_STATUS_RANGE;
    /* Fsys 0xE creates/truncates; this is not an exclusive-create primitive. */
    return write_transaction(&g_pilot.fsys, path, data, length, 0);
}

PilotStatus pilot_fsys_append_file(const char *path, const void *data, size_t length)
{
    if (length > PILOT_MODULE_FILE_TRANSFER_MAX) return PILOT_STATUS_RANGE;
    return write_transaction(&g_pilot.fsys, path, data, length, 1);
}

static PilotStatus append_path_locked(const char *path, const char *line, size_t length)
{
    if (!line || !length || length > 1024) return PILOT_STATUS_INVALID_ARGUMENT;
    return write_transaction(&g_pilot.fsys, path, line, length, 1);
}

static void set_fuse_state(enum pilot_fuse_state state,
                           uint64_t package,
                           enum pilot_fuse_state *state_out,
                           uint64_t *package_out)
{
    *state_out = state;
    *package_out = package;
}

/* Parse "PILOT_FUSE state=<name> package=<16 hex>" without sscanf/strtoull.
 * Modern host toolchains (glibc 2.38+ headers) redirect both to __isoc23_*
 * entry points, which the camera's glibc 2.25 does not export.  Keeping the
 * parser local makes the DSO linkable against the camera libc and keeps the
 * accepted format identical to what pilot_fuse_append_state() writes. */
static int pilot_parse_fuse_line(const char *line, size_t length,
                                 char *state, size_t state_capacity,
                                 char *package_text, size_t package_capacity,
                                 unsigned long long *package_value)
{
    static const char prefix[] = "PILOT_FUSE state=";
    static const char middle[] = " package=";
    const size_t prefix_length = sizeof(prefix) - 1u;
    const size_t middle_length = sizeof(middle) - 1u;
    size_t state_length;
    unsigned long long value = 0u;
    size_t i;

    if (length < prefix_length + 1u + middle_length + 16u)
        return 0;
    if (memcmp(line, prefix, prefix_length) != 0)
        return 0;
    line += prefix_length;
    length -= prefix_length;

    state_length = 0u;
    while (state_length < length && line[state_length] != ' ')
        ++state_length;
    if (state_length == 0u || state_length > 15u ||
        state_length >= state_capacity)
        return 0;
    memcpy(state, line, state_length);
    state[state_length] = '\0';
    line += state_length;
    length -= state_length;

    if (length != middle_length + 16u ||
        memcmp(line, middle, middle_length) != 0)
        return 0;
    line += middle_length;

    for (i = 0u; i < 16u; ++i) {
        char c = line[i];
        unsigned digit;
        if (c >= '0' && c <= '9')
            digit = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f')
            digit = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            digit = (unsigned)(c - 'A' + 10);
        else
            return 0;
        value = (value << 4) | digit;
    }
    if (package_capacity < 17u)
        return 0;
    memcpy(package_text, line, 16u);
    package_text[16] = '\0';
    *package_value = value;
    return 1;
}

PilotStatus pilot_fuse_read_state(enum pilot_fuse_state *state_out, uint64_t *package_out)
{
    if (state_out) *state_out = PILOT_FUSE_STATE_INVALID;
    if (package_out) *package_out = 0;
    if (!state_out || !package_out || !g_pilot.drive_letter || !readable(&g_pilot.fsys))
        return PILOT_STATUS_INVALID_ARGUMENT;
    char path[48];
    int size = snprintf(path, sizeof(path), "%c:" PILOT_FUSE_REL, g_pilot.drive_letter);
    if (size <= 0 || (size_t)size >= sizeof(path)) return PILOT_STATUS_RANGE;
    const struct pilot_fsys_api *api = &g_pilot.fsys;
    struct pilot_fsys_presence found;
    PilotStatus rc = pilot_fsys_native_presence(api, path, &found);
    if (rc == PILOT_STATUS_NOT_FOUND) {
        set_fuse_state(PILOT_FUSE_STATE_NONE, 0, state_out, package_out); return PILOT_STATUS_OK;
    }
    if (rc) return rc;
    if (found.kind != PILOT_FSYS_FILE) return PILOT_STATUS_CONFLICT;
    if (found.size > PILOT_FSYS_JOURNAL_MAX) return PILOT_STATUS_RANGE;
    void *handle; uint64_t length;
    rc = read_open(api, path, &handle, &length); if (rc) return rc;
    if (length != found.size) rc = PILOT_STATUS_CONFLICT;
    char tail[257]; uint64_t start = length > 256 ? length - 256 : 0;
    size_t used = (size_t)(length - start); int64_t position = -1;
    if (!rc && (api->seek_file(handle, (int64_t)start, 0, &position) != 0 ||
                position < 0 || (uint64_t)position != start)) rc = PILOT_STATUS_IO;
    if (!rc) rc = read_exact(api, path, handle, tail, used);
    unsigned char extra;
    if (!rc) rc = pilot_fsys_native_probe(api, path, 0);
    if (!rc && api->read_file(handle, &extra, 1) != 0) rc = PILOT_STATUS_IO;
    rc = close_once(api, handle, rc);
    if (!rc) rc = pilot_fsys_native_probe(api, path, 0);
    if (rc) return rc;
    /* An existing empty/truncated file can be a failed write. Only a proven
     * missing leaf returns NONE; empty/partial/unknown records stay INVALID. */
    if (!used || tail[used - 1] != '\n') return PILOT_STATUS_OK;
    tail[used] = 0;
    size_t line_end = used - 1, line_start = line_end;
    while (line_start && tail[line_start - 1] != '\n') --line_start;
    size_t line_length = line_end - line_start;
    if (!line_length || line_length >= 128) return PILOT_STATUS_OK;
    char state_name[16] = {0}, package_text[17] = {0};
    unsigned long long package = 0;
    if (!pilot_parse_fuse_line(tail + line_start, line_length, state_name, sizeof(state_name),
                               package_text, sizeof(package_text), &package)) return PILOT_STATUS_OK;
    enum pilot_fuse_state state = !strcmp(state_name, "ARMED") ? PILOT_FUSE_STATE_ARMED :
        !strcmp(state_name, "COMPLETE") ? PILOT_FUSE_STATE_COMPLETE :
        !strcmp(state_name, "TRIPPED") ? PILOT_FUSE_STATE_TRIPPED : PILOT_FUSE_STATE_INVALID;
    set_fuse_state(state, state == PILOT_FUSE_STATE_INVALID ? 0 : (uint64_t)package, state_out, package_out);
    return PILOT_STATUS_OK;
}

PilotStatus pilot_fuse_append_state(enum pilot_fuse_state state, uint64_t package)
{
    const char *name = state == PILOT_FUSE_STATE_ARMED ? "ARMED" :
        state == PILOT_FUSE_STATE_COMPLETE ? "COMPLETE" : state == PILOT_FUSE_STATE_TRIPPED ? "TRIPPED" : NULL;
    if (!name || !g_pilot.drive_letter) return PILOT_STATUS_INVALID_ARGUMENT;
    char path[48], record[96];
    int plen = snprintf(path, sizeof(path), "%c:" PILOT_FUSE_REL, g_pilot.drive_letter);
    int length = snprintf(record, sizeof(record), "\nPILOT_FUSE state=%s package=%016llX\n",
                          name, (unsigned long long)package);
    if (plen <= 0 || (size_t)plen >= sizeof(path) || length <= 0 || (size_t)length >= sizeof(record))
        return PILOT_STATUS_RANGE;
    if (pthread_mutex_lock(&g_pilot.log_lock)) return PILOT_STATUS_SYSTEM;
    PilotStatus rc = append_path_locked(path, record, (size_t)length);
    if (pthread_mutex_unlock(&g_pilot.log_lock)) {
        pilot_fsys_native_poison(&g_pilot.fsys); return PILOT_STATUS_SYSTEM;
    }
    /* Do not perform an unacknowledged shadow SD write after verified ARMED. */
    return rc;
}

PilotStatus pilot_log_append(const char *line, size_t length, int optional_api_call)
{
    if (!line || !length || length > 1024) return PILOT_STATUS_INVALID_ARGUMENT;
    if (optional_api_call && !__atomic_load_n(&g_pilot.optional_features_enabled, __ATOMIC_ACQUIRE))
        return PILOT_STATUS_DISABLED;
    if (!g_pilot.log_path[0]) return PILOT_STATUS_IO;
    if (pthread_mutex_lock(&g_pilot.log_lock)) return PILOT_STATUS_SYSTEM;
    PilotStatus rc = append_path_locked(g_pilot.log_path, line, length);
    if (pthread_mutex_unlock(&g_pilot.log_lock)) {
        pilot_fsys_native_poison(&g_pilot.fsys); return PILOT_STATUS_SYSTEM;
    }
    return rc;
}
