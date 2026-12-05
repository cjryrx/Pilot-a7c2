#ifndef PILOT_STARTUP_DIAGNOSTIC_H
#define PILOT_STARTUP_DIAGNOSTIC_H
#include <stdint.h>

/* Candidate-only startup-worker diagnostics. Native lifecycle callbacks never
 * touch this state. No runtime decision may depend on these fields. */
enum pilot_startup_stage {
    PD_NONE, PD_OK, PD_ARGUMENT, PD_STICKY_FAILURE, PD_READY_EPOCH,
    PD_LIBRARY_IDENTITY, PD_SLOT_PRECONDITION, PD_LOCK, PD_INSTALL, PD_UNLOCK,
    PD_EPOCH, PD_CONTEXT_RANGE, PD_NAME_UNTERMINATED, PD_MULTIPLE, PD_NO_SD,
    PD_BIND, PD_STAGE_COUNT
};
struct pilot_startup_context {
    unsigned drive, name_valid;
    char name_prefix[32];
};
struct pilot_startup_detail {
    unsigned drive, context_valid, fs_type, gate6574, gate65a0, io63e0;
    unsigned media_flags_scope, media_flags;
    uint64_t media_pointer;
};
struct pilot_startup_diagnostic {
    unsigned observe_calls, observe_failures, observe_busy, observe_stage, observe_failure_stage;
    int observe_rc;
    unsigned discover_calls, discover_failures, discover_stage, discover_failure_stage;
    int discover_rc;
    unsigned no_sd, multiple, context_range, name_unterminated;
    unsigned scan_call, context_count, candidates, detail_count, detail_omitted;
    struct pilot_startup_context contexts[26];
    struct pilot_startup_detail details[4];
};
const struct pilot_startup_diagnostic *pilot_fsys_startup_diagnostic(void);
#endif
