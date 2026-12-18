#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "event.h"

const volatile __u32 agent_tgid;
const volatile __u32 engine_tgid;
const volatile __u64 target_cgroup;

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct agent_event);
} pending SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct agent_stats);
} counters SEC(".maps");

static __always_inline struct agent_stats *stats(void)
{
    __u32 key = 0;
    return bpf_map_lookup_elem(&counters, &key);
}

static __always_inline bool selected(void)
{
    if ((__u32)(bpf_get_current_pid_tgid() >> 32) == agent_tgid)
        return false;
    if (engine_tgid && (__u32)(bpf_get_current_pid_tgid() >> 32) == engine_tgid)
        return false;
    return !target_cgroup || bpf_get_current_cgroup_id() == target_cgroup;
}

static __always_inline void identity(struct agent_event *event)
{
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    struct task_struct *parent = BPF_CORE_READ(task, real_parent, group_leader);
    __u64 pid = bpf_get_current_pid_tgid();
    __u64 user = bpf_get_current_uid_gid();

    event->abi_version = AGENT_ABI_VERSION;
    event->size = sizeof(*event);
    event->timestamp_ns = bpf_ktime_get_ns();
    event->tgid = pid >> 32;
    event->tid = (__u32)pid;
    event->uid = (__u32)user;
    event->gid = user >> 32;
    event->cgroup_id = bpf_get_current_cgroup_id();
    event->process_start_ns = BPF_CORE_READ(leader, start_time);
    if (parent) {
        event->parent_tgid = BPF_CORE_READ(parent, tgid);
        event->parent_start_ns = BPF_CORE_READ(parent, start_time);
        event->flags |= AGENT_PARENT_VALID;
    }
    bpf_get_current_comm(event->comm, sizeof(event->comm));
}

static __always_inline void emit(struct agent_event *source)
{
    struct agent_stats *s = stats();
    struct agent_event *event;
    __u64 id;

    if (!s)
        return;
    id = __sync_fetch_and_add(&s->attempted, 1) + 1;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        __sync_fetch_and_add(&s->ringbuf_dropped, 1);
        return;
    }
    __builtin_memcpy(event, source, sizeof(*event));
    event->id = id;
    bpf_ringbuf_submit(event, 0);
    __sync_fetch_and_add(&s->submitted, 1);
}

static __always_inline int enter(struct trace_event_raw_sys_enter *ctx,
                                __u32 type, const char *path)
{
    struct agent_event event = {};
    struct agent_stats *s;
    __u64 key = bpf_get_current_pid_tgid();
    long length;

    if (!selected())
        return 0;
    s = stats();
    if (bpf_map_lookup_elem(&pending, &key) && s)
        __sync_fetch_and_add(&s->abandoned, 1);
    identity(&event);
    event.entry_timestamp_ns = event.timestamp_ns;
    event.type = type;
    event.syscall_nr = ctx->id;
    if (type == AGENT_OPEN) {
        event.flags |= AGENT_ARGS_VALID;
        event.dirfd = (__s32)ctx->args[0];
        event.open_flags = ctx->args[2];
    }
    length = bpf_probe_read_user_str(event.path, sizeof(event.path), path);
    if (length < 0) {
        event.flags |= AGENT_PATH_READ_FAILED;
    } else {
        event.flags |= AGENT_PATH_VALID;
        if (length == sizeof(event.path))
            event.flags |= AGENT_PATH_TRUNCATED;
    }
    if (bpf_map_update_elem(&pending, &key, &event, BPF_ANY) && s)
        __sync_fetch_and_add(&s->pending_failed, 1);
    return 0;
}

static __always_inline int finish(__s64 result, __u32 type)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct agent_event *event = bpf_map_lookup_elem(&pending, &key);
    struct agent_stats *s = stats();

    if (!selected())
        return 0;
    if (!event || event->type != type) {
        if (s)
            __sync_fetch_and_add(&s->unmatched_exit, 1);
        return 0;
    }
    event->timestamp_ns = bpf_ktime_get_ns();
    event->result = result;
    event->flags |= AGENT_RESULT_VALID;
    emit(event);
    bpf_map_delete_elem(&pending, &key);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int enter_open(struct trace_event_raw_sys_enter *ctx)
{
    return enter(ctx, AGENT_OPEN, (const char *)ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_exit_openat")
int exit_open(struct trace_event_raw_sys_exit *ctx)
{
    return finish(ctx->ret, AGENT_OPEN);
}

SEC("tracepoint/syscalls/sys_enter_execve")
int enter_exec(struct trace_event_raw_sys_enter *ctx)
{
    return enter(ctx, AGENT_EXEC, (const char *)ctx->args[0]);
}

SEC("tracepoint/syscalls/sys_exit_execve")
int exit_exec(struct trace_event_raw_sys_exit *ctx)
{
    /* Successful exec is emitted at sched_process_exec, including TID changes. */
    return ctx->ret < 0 ? finish(ctx->ret, AGENT_EXEC) : 0;
}

SEC("tracepoint/sched/sched_process_exec")
int exec_success(struct trace_event_raw_sched_process_exec *ctx)
{
    __u64 key = (bpf_get_current_pid_tgid() & 0xffffffff00000000ULL) |
                (__u32)ctx->old_pid;
    struct agent_event *event = bpf_map_lookup_elem(&pending, &key);
    struct agent_stats *s = stats();

    if (!selected())
        return 0;
    if (!event || event->type != AGENT_EXEC) {
        if (s)
            __sync_fetch_and_add(&s->unmatched_exit, 1);
        return 0;
    }
    if (!(event->flags & AGENT_PATH_VALID)) {
        const char *filename = (const char *)ctx +
                               (ctx->__data_loc_filename & 0xffff);
        long length = bpf_probe_read_kernel_str(event->path,
                                               sizeof(event->path), filename);

        if (length > 0) {
            event->flags |= AGENT_PATH_VALID | AGENT_PATH_FROM_EXEC_HOOK;
            if (length == sizeof(event->path))
                event->flags |= AGENT_PATH_TRUNCATED;
        }
    }
    /* Preserve entry identity/path, but report the post-exec process identity. */
    identity(event);
    event->result = 0;
    event->flags |= AGENT_RESULT_VALID;
    emit(event);
    bpf_map_delete_elem(&pending, &key);
    return 0;
}

SEC("raw_tracepoint/sched_process_fork")
int process_fork(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *child = (void *)ctx->args[1];
    struct agent_event event = {};

    if (!selected())
        return 0;
    identity(&event);
    event.type = AGENT_FORK;
    event.child_tid = BPF_CORE_READ(child, pid);
    event.child_tgid = BPF_CORE_READ(child, tgid);
    event.child_start_ns = BPF_CORE_READ(child, group_leader, start_time);
    emit(&event);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int process_exit(void *ctx)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct agent_stats *s = stats();
    struct agent_event event = {};

    if (bpf_map_lookup_elem(&pending, &key)) {
        if (s)
            __sync_fetch_and_add(&s->abandoned, 1);
        bpf_map_delete_elem(&pending, &key);
    }
    if (!selected())
        return 0;
    identity(&event);
    event.type = AGENT_EXIT;
    emit(&event);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
