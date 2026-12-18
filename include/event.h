#ifndef EBPF_AGENT_EVENT_H
#define EBPF_AGENT_EVENT_H

#define AGENT_ABI_VERSION 1
#define AGENT_PATH_SIZE 192
#define AGENT_COMM_SIZE 16

enum agent_event_type {
    AGENT_EXEC = 1,
    AGENT_OPEN = 2,
    AGENT_FORK = 3,
    AGENT_EXIT = 4,
};

enum agent_event_flags {
    AGENT_PATH_VALID = 1U << 0,
    AGENT_PATH_TRUNCATED = 1U << 1,
    AGENT_PATH_READ_FAILED = 1U << 2,
    AGENT_RESULT_VALID = 1U << 3,
    AGENT_ARGS_VALID = 1U << 4,
    AGENT_PARENT_VALID = 1U << 5,
    AGENT_PATH_FROM_EXEC_HOOK = 1U << 6,
};

struct agent_event {
    __u32 abi_version;
    __u32 size;
    __u64 id;
    __u64 timestamp_ns;
    __u64 entry_timestamp_ns;
    __u64 process_start_ns;
    __u64 parent_start_ns;
    __u64 cgroup_id;
    __s64 result;
    __u64 open_flags;
    __u32 type;
    __u32 flags;
    __u32 syscall_nr;
    __u32 tgid;
    __u32 tid;
    __u32 parent_tgid;
    __u32 uid;
    __u32 gid;
    __s32 dirfd;
    __u32 child_tgid;
    __u32 child_tid;
    __u32 reserved;
    __u64 child_start_ns;
    char comm[AGENT_COMM_SIZE];
    char path[AGENT_PATH_SIZE];
};

struct agent_stats {
    __u64 attempted;
    __u64 submitted;
    __u64 ringbuf_dropped;
    __u64 pending_failed;
    __u64 unmatched_exit;
    __u64 abandoned;
};

#endif
