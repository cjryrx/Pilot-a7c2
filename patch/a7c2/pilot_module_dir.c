#include "pilot_internal.h"
#include <stdio.h>
#include <string.h>

/* Retain Pilot's manifest stem -> /pilot/modules/<stem>/ data-directory ABI. */
PilotStatus pilot_get_module_dir_impl(const char *module_name, char *buffer, size_t capacity)
{
    if (!__atomic_load_n(&g_pilot.optional_features_enabled, __ATOMIC_ACQUIRE))
        return PILOT_STATUS_DISABLED;
    if (!pilot_fsys_module_id_valid(module_name) || !buffer || !capacity || !g_pilot.drive_letter)
        return PILOT_STATUS_INVALID_ARGUMENT;
    char path[160];
    int length = snprintf(path, sizeof(path), "%c:" PILOT_MODULES_ROOT "/%s", g_pilot.drive_letter, module_name);
    if (length <= 0 || (size_t)length >= sizeof(path) || (size_t)length + 2 > capacity)
        return PILOT_STATUS_RANGE;
    char root[40], modules[48];
    snprintf(root, sizeof(root), "%c:" PILOT_CARD_ROOT, g_pilot.drive_letter);
    snprintf(modules, sizeof(modules), "%c:" PILOT_MODULES_ROOT, g_pilot.drive_letter);
    if (pthread_mutex_lock(&g_pilot.log_lock)) return PILOT_STATUS_SYSTEM;
    PilotStatus result = pilot_fsys_ensure_directory(&g_pilot.fsys, root);
    if (!result) result = pilot_fsys_ensure_directory(&g_pilot.fsys, modules);
    if (!result) result = pilot_fsys_ensure_directory(&g_pilot.fsys, path);
    if (pthread_mutex_unlock(&g_pilot.log_lock)) {
        pilot_fsys_native_poison(&g_pilot.fsys);return PILOT_STATUS_SYSTEM;
    }
    if (result) return result;
    memcpy(buffer, path, (size_t)length);buffer[length] = '/';buffer[length + 1] = 0;
    return PILOT_STATUS_OK;
}
