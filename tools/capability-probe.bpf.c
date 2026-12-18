#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct file;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} hits SEC(".maps");

static __always_inline void count_hit(__u32 key)
{
    __u64 *value = bpf_map_lookup_elem(&hits, &key);

    if (value)
        __sync_fetch_and_add(value, 1);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int trace_open(void *ctx)
{
    count_hit(0);
    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(probe_file_open, struct file *file, int ret)
{
    count_hit(1);
    return ret;
}

char LICENSE[] SEC("license") = "GPL";
