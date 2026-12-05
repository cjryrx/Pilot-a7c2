/* Host-only fault injection into the public I/O/journal layer. The separate
 * instruction test executes the original native lock/stat/queue machinery. */
#include "pilot_fsys.c"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdlib.h>

struct pilot_runtime g_pilot = {.log_lock = PTHREAD_MUTEX_INITIALIZER};
static struct {
    unsigned char data[140000]; size_t size, position;
    int exists, kind, poisoned, presence_error, open_error, open_disappears;
    int lock_error, seek_error, flush_error, close_error, complete_error;
    int short_write, zero_write, oversized_write, short_read, short_eof;
    int mismatch, epoch_changed, change_epoch_on_write;
    int opened, closed, writes, completed, reads, helper_calls;
    char trace[8192]; size_t trace_size;
} f;
static void trace(char c) { assert(f.trace_size + 1 < sizeof(f.trace));f.trace[f.trace_size++] = c; }

int pilot_fsys_native_resolve(struct pilot_fsys_api *a, const char **missing)
{ (void)a; (void)missing; return 0; }
void pilot_fsys_native_poison(const struct pilot_fsys_api *a)
{ (void)a; f.poisoned = 1; trace('!'); }
PilotStatus pilot_fsys_native_probe(const struct pilot_fsys_api *a, const char *p, int writing)
{
    (void)a; (void)p; (void)writing; trace('p');
    return f.poisoned ? PILOT_STATUS_IO : f.epoch_changed ? PILOT_STATUS_CONFLICT : 0;
}
PilotStatus pilot_fsys_native_presence(const struct pilot_fsys_api *a, const char *p, struct pilot_fsys_presence *out)
{
    (void)a; (void)p; trace('s'); memset(out, 0, sizeof(*out)); out->stage = "fixture";
    if (f.poisoned) return PILOT_STATUS_IO;
    if (f.presence_error) return f.presence_error;
    if (!f.exists) return PILOT_STATUS_NOT_FOUND;
    out->kind = (unsigned)f.kind; out->size = f.size; return 0;
}
PilotStatus pilot_fsys_native_complete(const struct pilot_fsys_api *a, const char *p)
{
    (void)a; (void)p;trace('q');++f.completed;
    if (f.complete_error) return f.complete_error;
    if (f.mismatch && f.size) f.data[f.size-1] ^= 1;
    return f.epoch_changed ? PILOT_STATUS_CONFLICT : 0;
}
static int op_open(const char *path, void **handle, int flags)
{
    (void)path; trace('o');++f.opened;*handle = NULL;
    if (flags == 0xe) {f.exists = 1;f.size = 0;f.kind = PILOT_FSYS_FILE;}
    if (f.open_error) return f.open_error;
    if (f.open_disappears || !f.exists) return (int)0x80000051u;
    f.position = 0;*handle = &f;return 0;
}
static int op_lock(void *handle, unsigned flags)
{ assert(handle == &f && (flags == 1 || flags == 2));trace('l');return f.lock_error; }
static int op_seek(void *handle, int64_t off, int whence, int64_t *out)
{
    assert(handle == &f && off >= 0);trace('k');if(f.seek_error) return f.seek_error;
    f.position = (whence == 2 ? f.size : 0) + (size_t)off;*out = (int64_t)f.position;return 0;
}
static int op_read(void *handle, void *buffer, size_t capacity)
{
    assert(handle == &f && capacity <= 65536);trace('r');++f.reads;
    if (f.short_eof) return 0;
    size_t count = f.size > f.position ? f.size - f.position : 0;
    if (count > capacity) count = capacity;
    if (f.short_read && count > 2) count = 2;
    memcpy(buffer, f.data + f.position, count);f.position += count;return (int)count;
}
static int op_write(void *handle, const void *buffer, size_t count)
{
    assert(handle == &f && count <= 65536);trace('w');++f.writes;
    if (f.zero_write) return 0;
    if (f.oversized_write) return (int)count + 1;
    if (f.short_write && count > 3) count = 3;
    assert(f.position + count <= sizeof(f.data));
    memcpy(f.data + f.position, buffer, count);f.position += count;
    if (f.position > f.size) f.size = f.position;
    if (f.change_epoch_on_write) f.epoch_changed = 1;
    return (int)count;
}
static int op_flush(void *handle) { assert(handle == &f);trace('f');return f.flush_error; }
static int op_close(void *handle) { assert(handle == &f);trace('c');++f.closed;return f.close_error; }
static int op_volume(unsigned drive) { assert(drive == 'D');return 0; }
static int forbidden_helper(const char *p, const void *b, size_t n)
{ (void)p;(void)b;(void)n;++f.helper_calls;return 0; }
static void reset(int exists, const char *text)
{
    memset(&f,0,sizeof(f));f.exists = exists;f.kind = PILOT_FSYS_FILE;
    if(text) {f.size = strlen(text);memcpy(f.data,text,f.size);}
    memset(&g_pilot.fsys,0,sizeof(g_pilot.fsys));
    g_pilot.fsys.open_file=op_open;g_pilot.fsys.read_file=op_read;g_pilot.fsys.write_file=op_write;
    g_pilot.fsys.seek_file=op_seek;g_pilot.fsys.flush_file=op_flush;g_pilot.fsys.close_file=op_close;
    g_pilot.fsys.lock_file=op_lock;g_pilot.fsys.flush_volume=op_volume;
    g_pilot.fsys.native=(struct pilot_fsys_native *)(uintptr_t)1;
    g_pilot.drive_letter='D';g_pilot.optional_features_enabled=1;
    strcpy(g_pilot.log_path,"D:/pilot/log.txt");g_pilot.write_file=forbidden_helper;
}
static void passed(const char *name) { printf("PASS %s\n",name); }

int main(void)
{
    static const char *const names[] = {"read_exact","read_proven_absent","read_parent_error",
        "read_open_disappears_not_absence","read_close_positive_error","read_short_chunks",
        "write_create_verified","write_short_chunks_verified","write_zero_progress",
        "write_oversized_result","write_open_positive_error","write_lock_positive_error",
        "write_seek_positive_error","write_flush_positive_error","write_close_positive_error",
        "queue_failure_blocks_readback","readback_mismatch","epoch_change_stops_flush",
        "write_empty_verified"};
    for(unsigned scenario=0;scenario<sizeof(names)/sizeof(*names);++scenario) {
        reset(scenario<6,"initial");int expected=0;char buffer[64];size_t used=99;int absent=99;
        switch(scenario) {
        case 1:f.exists=0;expected=PILOT_STATUS_NOT_FOUND;break;
        case 2:f.presence_error=PILOT_STATUS_IO;expected=PILOT_STATUS_IO;break;
        case 3:f.open_disappears=1;expected=PILOT_STATUS_IO;break;
        case 4:f.close_error=5;expected=PILOT_STATUS_IO;break;
        case 5:f.short_read=1;break;
        case 7:f.short_write=1;break;
        case 8:f.zero_write=1;expected=PILOT_STATUS_IO;break;
        case 9:f.oversized_write=1;expected=PILOT_STATUS_IO;break;
        case 10:f.open_error=5;expected=PILOT_STATUS_IO;break;
        case 11:f.lock_error=5;expected=PILOT_STATUS_IO;break;
        case 12:f.seek_error=5;expected=PILOT_STATUS_IO;break;
        case 13:f.flush_error=5;expected=PILOT_STATUS_IO;break;
        case 14:f.close_error=5;expected=PILOT_STATUS_IO;break;
        case 15:f.complete_error=PILOT_STATUS_IO;expected=PILOT_STATUS_IO;break;
        case 16:f.mismatch=1;expected=PILOT_STATUS_CONFLICT;break;
        case 17:f.change_epoch_on_write=1;expected=PILOT_STATUS_CONFLICT;break;
        default:break;
        }
        int result = scenario<6 ? pilot_fsys_read_all(&g_pilot.fsys,"D:/pilot/data.txt",buffer,sizeof(buffer),&used,&absent) :
            pilot_fsys_write_new_file("D:/pilot/data.txt",scenario==18?NULL:"replacement",scenario==18?0:11);
        if(result!=expected) {fprintf(stderr,"case %s actual %d expected %d trace %s\n",names[scenario],result,expected,f.trace);return 1;}
        assert(!f.helper_calls);
        if(scenario<6) {
            assert(absent==(scenario==1));assert(result?used==0:used==7);
            if(!result) assert(!memcmp(buffer,"initial",7));
        } else if(!result) {
            assert(f.completed==1 && f.closed==2 && f.opened==2 && !f.poisoned);
            const char *flush=strchr(f.trace,'f'),*close=strchr(f.trace,'c'),*queue=strchr(f.trace,'q');
            assert(flush && close && queue && flush<close && close<queue);
        } else {
            assert(f.poisoned);int opens=f.opened,writes=f.writes,closes=f.closed;
            assert(pilot_fsys_write_new_file("D:/pilot/data.txt","retry",5)!=0);
            assert(f.opened==opens && f.writes==writes && f.closed==closes);
            if(scenario==17) assert(!strchr(f.trace,'f'));
        }
        passed(names[scenario]);
    }
    enum pilot_fuse_state state;uint64_t package;
    reset(0,NULL);assert(!pilot_fuse_read_state(&state,&package) && state==PILOT_FUSE_STATE_NONE);passed("fuse_only_proven_absence_is_none");
    reset(1,NULL);assert(!pilot_fuse_read_state(&state,&package) && state==PILOT_FUSE_STATE_INVALID);passed("empty_fuse_is_invalid");
    reset(1,"PILOT_FUSE state=ARMED package=0000000000000007");
    assert(!pilot_fuse_read_state(&state,&package) && state==PILOT_FUSE_STATE_INVALID);passed("partial_fuse_is_invalid");
    reset(1,"PILOT_FUSE state=ARMED package=0000000000000007\n");
    assert(!pilot_fuse_read_state(&state,&package) && state==PILOT_FUSE_STATE_ARMED && package==7);passed("fuse_exact_record");
    reset(1,"PILOT_FUSE state=ARMED package=0000000000000007\n");f.short_eof=1;
    assert(pilot_fuse_read_state(&state,&package)==PILOT_STATUS_IO);passed("fuse_early_eof_error");
    reset(0,NULL);assert(!pilot_fuse_append_state(PILOT_FUSE_STATE_ARMED,7));
    assert(f.completed==1 && f.opened==2 && f.closed==2);
    assert(!pilot_fuse_read_state(&state,&package) && state==PILOT_FUSE_STATE_ARMED && package==7);passed("fuse_durable_without_shadow_write");
    assert(!pilot_fuse_append_state(PILOT_FUSE_STATE_COMPLETE,7));
    assert(!pilot_fuse_read_state(&state,&package) && state==PILOT_FUSE_STATE_COMPLETE && package==7);passed("fuse_appends_without_truncation");
    struct pilot_fsys_check_diagnostic diagnostic;
    reset(0,NULL);assert(pilot_fsys_check_disable("D:/pilot","D:/pilot/disable",&g_pilot.fsys,&diagnostic)==0);passed("disable_proven_absent");
    reset(1,NULL);f.kind=PILOT_FSYS_DIRECTORY;
    assert(pilot_fsys_check_disable("D:/pilot","D:/pilot/disable",&g_pilot.fsys,&diagnostic)==1);passed("disable_any_existing_kind");
    reset(0,NULL);f.presence_error=PILOT_STATUS_IO;
    assert(pilot_fsys_check_disable("D:/pilot","D:/pilot/disable",&g_pilot.fsys,&diagnostic)==-1);passed("disable_parent_error_closed");
    assert(!pilot_fsys_is_not_found(&g_pilot.fsys,(int)0x80000051u));passed("raw_51_never_absence");
    reset(0,NULL);unsigned char large[70000];memset(large,0xa7,sizeof(large));
    assert(!pilot_fsys_write_new_file("D:/pilot/data.txt",large,sizeof(large)) && f.writes==2 && !memcmp(f.data,large,sizeof(large)));
    passed("bounded_u32_write_across_chunk_boundary");
    return 0;
}
