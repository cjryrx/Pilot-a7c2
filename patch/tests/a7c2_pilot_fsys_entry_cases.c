/* Host control-flow tests. All native FS/lifecycle operations are explicit
 * doubles; their actual ARM implementation has a separate instruction test. */
#define _GNU_SOURCE
#include "pilot_internal.h"
#include <stdatomic.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
static int test_mkdir(const char *,mode_t);
static int test_open(const char *,int,...);
static ssize_t test_write(int,const void *,size_t);
static int test_close(int);
static int test_thread(pthread_t *,const pthread_attr_t *,void *(*)(void *),void *);
static int test_detach(pthread_t);
static int test_sleep(const struct timespec *,struct timespec *);
#define mkdir test_mkdir
#define open test_open
#define write test_write
#define close test_close
#define pthread_create test_thread
#define pthread_detach test_detach
#define nanosleep test_sleep
#include "pilot_entry.c"
#undef mkdir
#undef open
#undef write
#undef close
#undef pthread_create
#undef pthread_detach
#undef nanosleep

static struct {
    int resolve, observe_error, not_ready, directory_error, marker, append_error, manifest_error;
    int lost_in_directory, lost_in_append, directories, markers, appends, loads;
    int resolves, observes, discovers, delays, threads, detached, events;
    pilot_fsys_media_lost_fn lost;
    char log[16384];size_t used;
} t;
static int test_mkdir(const char *p,mode_t mode)
{ assert(!strcmp(p,"/tmp_wbshd/pilot") && mode==0700);return 0; }
static int test_open(const char *p,int flags,...)
{ assert(!strcmp(p,"/tmp_wbshd/pilot/pilot-runtime.log") && flags==(O_WRONLY|O_CREAT|O_APPEND));return 90; }
static ssize_t test_write(int fd,const void *p,size_t n)
{ assert(fd==90 && n<sizeof(t.log)-t.used);memcpy(t.log+t.used,p,n);t.used+=n;return (ssize_t)n; }
static int test_close(int fd) { assert(fd==90);return 0; }
static int test_thread(pthread_t *p,const pthread_attr_t *a,void *(*fn)(void *),void *u)
{ assert(!a && fn==pilot_worker && !u);++t.threads;*p=(pthread_t)10;return 0; }
static int test_detach(pthread_t p) { assert(p==(pthread_t)10);++t.detached;return 0; }
static int test_sleep(const struct timespec *p,struct timespec *out)
{ assert(!out && p->tv_sec==0 && p->tv_nsec==250000000);++t.delays;return 0; }
static int original_mkdir(const char *p) { (void)p;assert(0);return 0; }
static void event(void) { assert(t.lost);++t.events;t.lost(NULL); }
int pilot_fsys_resolve(struct pilot_fsys_api *a,const char **missing)
{ ++t.resolves;*missing=t.resolve?NULL:"fixture_mismatch";a->mkdir_path=original_mkdir;return t.resolve; }
PilotStatus pilot_fsys_native_observe(const struct pilot_fsys_api *a,pilot_fsys_media_lost_fn lost,void *u)
{ assert(a==&g_pilot.fsys && lost && !u);++t.observes;t.lost=lost;return t.observe_error; }
PilotStatus pilot_fsys_native_discover(struct pilot_fsys_api *a,unsigned *drive)
{ assert(a==&g_pilot.fsys);++t.discovers;if(t.discovers<=t.not_ready)return PILOT_STATUS_NOT_FOUND;*drive='D';return 0; }
uint64_t pilot_fsys_native_epoch(void *u,unsigned drive)
{ assert(!u && drive=='D');return 7u+(unsigned)t.events; }
PilotStatus pilot_fsys_native_probe(const struct pilot_fsys_api *a,const char *p,int writing)
{ assert(a==&g_pilot.fsys && !strcmp(p,"D:/pilot") && !writing);return t.events?PILOT_STATUS_CONFLICT:0; }
PilotStatus pilot_fsys_ensure_directory(const struct pilot_fsys_api *a,const char *p)
{ assert(a==&g_pilot.fsys && !strcmp(p,"D:/pilot"));++t.directories;if(t.lost_in_directory)event();return t.directory_error; }
int pilot_fsys_check_disable(const char *d,const char *p,const struct pilot_fsys_api *a,struct pilot_fsys_check_diagnostic *out)
{ assert(a==&g_pilot.fsys && !strcmp(d,"D:/pilot") && !strcmp(p,"D:/pilot/disable"));++t.markers;out->stage="fixture";return t.events?-1:t.marker; }
PilotStatus pilot_log_append(const char *p,size_t n,int optional)
{ assert(!optional && n==strlen(p) && strstr(p,"drive=D epoch=7") && !strcmp(g_pilot.log_path,"D:/pilot/log.txt"));++t.appends;if(t.lost_in_append)event();return t.append_error; }
void pilot_load_modules(void)
{ assert(g_pilot.optional_features_enabled && g_pilot.time_feature_enabled && !t.events);++t.loads; }
static void reset(void)
{
    memset(&t,0,sizeof(t));t.resolve=1;t.lost=pilot_media_lost;
    atomic_flag_clear_explicit(&pilot_started,memory_order_release);
    runtime_active=runtime_attempted=runtime_invalidated=0;
    pilot_set_feature_state(0);g_pilot.drive_letter=0;g_pilot.log_path[0]=0;
    memset(&g_pilot.fsys,0,sizeof(g_pilot.fsys));
}
static void passed(const char *s) { printf("PASS %s\n",s); }
static void startup(void) { assert(!pilot_worker(NULL)); }
static const struct pilot_startup_diagnostic test_diag = {0};
const struct pilot_startup_diagnostic *pilot_fsys_startup_diagnostic(void) {return &test_diag;}
PilotStatus pilot_validate_manifest_volume(const struct pilot_fsys_api *a, char d) {
    (void)a; assert(d=='D'); assert(!t.directories && !t.appends);
    return t.manifest_error;
}
int main(void)
{
    reset();startup();assert(t.loads==1 && t.appends==1 && t.directories==1 && t.markers==1);
    assert(runtime_active && g_pilot.mkdir_path==original_mkdir && !g_pilot.write_file);
    pilot_runtime_mount_worker((struct pilot_mount_args){0},NULL,NULL,'D');assert(t.loads==1 && t.directories==1);
    passed("entry_original_pilot_paths_one_startup");
    for(int i=0;i<4;++i) {
        reset();if(i==0)t.directory_error=PILOT_STATUS_IO;if(i==1)t.marker=1;if(i==2)t.marker=-1;if(i==3)t.append_error=PILOT_STATUS_IO;
        startup();assert(!t.loads && !runtime_active && !g_pilot.optional_features_enabled && !g_pilot.time_feature_enabled);
        int attempts=t.directories;pilot_runtime_mount_worker((struct pilot_mount_args){0},NULL,NULL,'D');assert(t.directories==attempts);
        passed((const char *[]) {"entry_directory_failure_no_replay","entry_disable_present","entry_disable_uncertain","entry_startup_write_failure"}[i]);
    }
    for(int i=0;i<2;++i) {
        reset();if(i)t.lost_in_append=1;else t.lost_in_directory=1;startup();
        assert(t.events==1 && runtime_invalidated && !t.loads && !g_pilot.optional_features_enabled && !g_pilot.time_feature_enabled);
        passed(i?"entry_media_loss_during_startup_write":"entry_media_loss_during_directory");
    }
    reset();t.resolve=0;startup();assert(!t.observes && !t.discovers && !t.directories);passed("entry_identity_mismatch_no_io");
    reset();t.manifest_error=PILOT_STATUS_IO;startup();
    assert(!t.directories && !t.appends && !t.loads);
    passed("entry_manifest_failure_before_card_writes");
    reset();t.observe_error=PILOT_STATUS_UNSUPPORTED;startup();assert(t.observes==1 && !t.discovers && !t.delays && !t.directories);passed("entry_observer_unsupported_no_io");
    reset();t.not_ready=2;startup();assert(t.loads==1 && t.delays==2 && !t.events);passed("entry_readiness_retry_does_not_create_epoch");
    reset();t.not_ready=999;startup();assert(t.discovers==240 && t.delays==240 && !t.directories && !t.loads);passed("entry_not_mounted_is_not_no_card_success");
    reset();pilot_constructor();PILOT_ON_MOUNT_FN(NULL,NULL,NULL,NULL);PILOT_ON_MOUNT_FN(NULL,NULL,NULL,NULL);
    assert(t.threads==1 && t.detached==1 && !t.directories);passed("entry_legacy_mount_callback_cannot_replay");
    reset();startup();int old_appends=t.appends,old_dirs=t.directories;event();
    assert(!g_pilot.optional_features_enabled && !g_pilot.time_feature_enabled && runtime_invalidated && runtime_active);
    assert(t.appends==old_appends && t.directories==old_dirs && t.loads==1);passed("entry_event_only_invalidates_no_io_or_unload");
    return 0;
}
