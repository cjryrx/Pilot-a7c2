#ifndef PILOT_FSYS_NATIVE_H
#define PILOT_FSYS_NATIVE_H
#include "pilot.h"

#define PILOT_CARD_ROOT "/pilot"
#define PILOT_MODULES_ROOT PILOT_CARD_ROOT "/modules"
#define PILOT_STATE_ROOT PILOT_CARD_ROOT
#define PILOT_DISABLE_REL PILOT_CARD_ROOT "/disable"
#define PILOT_FUSE_REL PILOT_STATE_ROOT "/fuse.log"
#define PILOT_LOG_REL PILOT_STATE_ROOT "/log.txt"
#define PILOT_MODULE_ID_MAX 64u

struct pilot_fsys_api;
struct pilot_fsys_native;

/* Epoch changes must be driven by the verified mount/unmount/removal
 * lifecycle before the native context can be reused. Pointer/drive equality
 * and periodic directory probes do not implement this contract. */
typedef uint64_t (*pilot_fsys_epoch_fn)(void *userdata, unsigned drive);
typedef void (*pilot_fsys_media_lost_fn)(void *userdata);

enum pilot_fsys_kind {
    PILOT_FSYS_NONE = 0, PILOT_FSYS_FILE = 1,
    PILOT_FSYS_DIRECTORY = 2, PILOT_FSYS_OTHER = 3
};
struct pilot_fsys_presence {
    uint64_t size;
    unsigned kind;
    int native_status;
    int pf_internal;
    const char *stage;
};

/* Resolve the already-loaded, exact stock A7C II 2.01 implementation. Does not
 * mount a drive. api is not ready for I/O until bind succeeds. */
int pilot_fsys_native_resolve(struct pilot_fsys_api *api, const char **missing);
/* Install exact-stock, RAM GOT observers. Callback runs on native threads:
 * atomic invalidation only, no I/O/allocation/wait. The observer stays resident.
 * It does not synthesize generations from directory/context polling. */
PilotStatus pilot_fsys_native_observe(const struct pilot_fsys_api *api,
    pilot_fsys_media_lost_fn lost, void *userdata);
uint64_t pilot_fsys_native_epoch(void *unused, unsigned drive);
/* One snapshot of stock mounted SD contexts. NOT_FOUND means no mounted SD
 * context in that snapshot, not "no physical card". Multiple candidates fail. */
PilotStatus pilot_fsys_native_discover(struct pilot_fsys_api *api, unsigned *drive);
PilotStatus pilot_fsys_native_bind(struct pilot_fsys_api *api, unsigned drive,
                                  uint64_t epoch, pilot_fsys_epoch_fn current,
                                  void *userdata);
PilotStatus pilot_fsys_native_probe(const struct pilot_fsys_api *api,
                                   const char *path, int writing);
/* NOT_FOUND is emitted only for a fresh locked leaf absence with a successful
 * directory parent. Missing parent, wrong kind and all native errors fail. */
PilotStatus pilot_fsys_native_presence(const struct pilot_fsys_api *api,
                                      const char *path,
                                      struct pilot_fsys_presence *presence);
/* File flush and close must succeed before this volume/queue completion.
 * Exact reopened readback must follow it. No power-loss guarantee is claimed. */
PilotStatus pilot_fsys_native_complete(const struct pilot_fsys_api *api,
                                      const char *path);
void pilot_fsys_native_poison(const struct pilot_fsys_api *api);

int pilot_fsys_module_id_valid(const char *id);
/* Known absent -> one mkdir -> queue completion -> fresh directory type.
 * Existing non-directory and every nonzero mkdir status fail without retry. */
PilotStatus pilot_fsys_ensure_directory(const struct pilot_fsys_api *api,
                                       const char *path);

#endif
