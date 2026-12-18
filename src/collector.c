#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <linux/types.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "event.h"
#include "sensor.skel.h"

static volatile sig_atomic_t stopping;
static uint64_t received;
static uint64_t invalid;

static void stop(int signal_number)
{
    (void)signal_number;
    stopping = 1;
}

static uint64_t monotonic_ns(void)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now)) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

static void json_string(const char *text, size_t capacity)
{
    putchar('"');
    for (size_t i = 0; i < capacity && text[i]; i++) {
        unsigned char c = (unsigned char)text[i];

        if (c == '"' || c == '\\')
            printf("\\%c", c);
        else if (c < 0x20 || c >= 0x7f)
            printf("\\u%04x", c);
        else
            putchar(c);
    }
    putchar('"');
}

static int on_event(void *context, void *data, size_t size)
{
    const struct agent_event *event = data;
    (void)context;

    if (size != sizeof(*event) || event->size != sizeof(*event) ||
        event->abi_version != AGENT_ABI_VERSION ||
        event->type < AGENT_EXEC || event->type > AGENT_EXIT) {
        invalid++;
        fprintf(stderr, "Invalid sensor event ABI or type\n");
        return -EPROTO;
    }
    received++;
    printf("{\"abi_version\":%u,\"size\":%u,\"id\":%llu,"
           "\"timestamp_ns\":%llu,\"entry_timestamp_ns\":%llu,"
           "\"process_start_ns\":%llu,\"parent_start_ns\":%llu,"
           "\"cgroup_id\":%llu,\"type\":%u,\"flags\":%u,"
           "\"syscall_nr\":%u,\"tgid\":%u,\"tid\":%u,"
           "\"parent_tgid\":%u,\"uid\":%u,\"gid\":%u,"
           "\"result\":%lld,\"dirfd\":%d,\"open_flags\":%llu,"
           "\"child_tgid\":%u,\"child_tid\":%u,\"child_start_ns\":%llu,"
           "\"comm\":",
           event->abi_version, event->size, event->id,
           event->timestamp_ns, event->entry_timestamp_ns,
           event->process_start_ns, event->parent_start_ns,
           event->cgroup_id, event->type, event->flags, event->syscall_nr,
           event->tgid, event->tid, event->parent_tgid, event->uid, event->gid,
           event->result, event->dirfd, event->open_flags,
           event->child_tgid, event->child_tid, event->child_start_ns);
    json_string(event->comm, sizeof(event->comm));
    printf(",\"path\":");
    json_string(event->path, sizeof(event->path));
    puts("}");
    if (ferror(stdout)) {
        fprintf(stderr, "Event output failed: %s\n", strerror(errno));
        return -EIO;
    }
    return 0;
}

static int health(struct sensor_bpf *sensor, const char *state)
{
    struct agent_stats stats = {};
    __u32 key = 0;
    __u64 current;
    __u64 next;
    unsigned int pending_count = 0;
    int fd = bpf_map__fd(sensor->maps.pending);
    int status = bpf_map_get_next_key(fd, NULL, &next);

    /* A live count is approximate; after detach it is stable. Bound iteration. */
    while (!status && pending_count < 16384) {
        pending_count++;
        current = next;
        status = bpf_map_get_next_key(fd, &current, &next);
    }
    if (status && errno != ENOENT) {
        perror("Read pending map");
        return -1;
    }
    if (bpf_map_lookup_elem(bpf_map__fd(sensor->maps.counters), &key, &stats)) {
        perror("Read sensor health");
        return -1;
    }
    fprintf(stderr,
            "{\"health\":\"%s\",\"attempted\":%llu,\"submitted\":%llu,"
            "\"ringbuf_dropped\":%llu,\"pending_failed\":%llu,"
            "\"unmatched_exit\":%llu,\"abandoned\":%llu,"
            "\"pending\":%u,\"received\":%" PRIu64 ",\"invalid\":%" PRIu64 "}\n",
            state, stats.attempted, stats.submitted, stats.ringbuf_dropped,
            stats.pending_failed, stats.unmatched_exit, stats.abandoned,
            pending_count, received, invalid);
    if (ferror(stderr))
        return -1;
    return 0;
}

static bool number(const char *text, uint64_t maximum, uint64_t *value)
{
    char *end;
    unsigned long long parsed;

    if (*text < '0' || *text > '9')
        return false;
    errno = 0;
    parsed = strtoull(text, &end, 10);
    if (errno || *end || parsed > maximum)
        return false;
    *value = parsed;
    return true;
}

int main(int argc, char **argv)
{
    struct sensor_bpf *sensor = NULL;
    struct ring_buffer *buffer = NULL;
    struct sigaction action = { .sa_handler = stop };
    uint64_t duration = 0, ring_bytes = 1 << 20, delay_ms = 0, cgroup = 0, engine_pid = 0;
    uint64_t parent_pid = 0;
    uint64_t start, last_health;
    int result = EXIT_FAILURE;
    bool attached = false;

    for (int i = 1; i < argc; i += 2) {
        uint64_t *destination;
        uint64_t maximum;

        if (!strcmp(argv[i], "--duration")) {
            destination = &duration;
            maximum = 86400;
        } else if (!strcmp(argv[i], "--ring-bytes")) {
            destination = &ring_bytes;
            maximum = 64 << 20;
        } else if (!strcmp(argv[i], "--poll-delay-ms")) {
            destination = &delay_ms;
            maximum = 60000;
        } else if (!strcmp(argv[i], "--cgroup-id")) {
            destination = &cgroup;
            maximum = UINT64_MAX;
        } else if (!strcmp(argv[i], "--exclude-tgid")) {
            destination = &engine_pid;
            maximum = INT_MAX;
        } else if (!strcmp(argv[i], "--parent-pid")) {
            destination = &parent_pid;
            maximum = INT_MAX;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return EXIT_FAILURE;
        }
        if (i + 1 == argc || !number(argv[i + 1], maximum, destination)) {
            fprintf(stderr, "Invalid value for %s\n", argv[i]);
            return EXIT_FAILURE;
        }
    }
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size < 1 || ring_bytes < (uint64_t)page_size ||
        (ring_bytes & (ring_bytes - 1))) {
        fprintf(stderr, "--ring-bytes must be a power of two, at least one page\n");
        return EXIT_FAILURE;
    }
    if (sigemptyset(&action.sa_mask) || sigaction(SIGINT, &action, NULL) ||
        sigaction(SIGTERM, &action, NULL) || signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        perror("Install signal handlers");
        return EXIT_FAILURE;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (parent_pid) {
        if (prctl(PR_SET_PDEATHSIG, SIGTERM)) {
            perror("Set supervisor death signal");
            return EXIT_FAILURE;
        }
        if ((uint64_t)getppid() != parent_pid) {
            fprintf(stderr, "Collector supervisor identity changed before startup\n");
            return EXIT_FAILURE;
        }
    }
    sensor = sensor_bpf__open();
    if (!sensor) {
        fprintf(stderr, "Open sensor: %s\n", strerror(errno));
        goto cleanup;
    }
    sensor->rodata->agent_tgid = (__u32)getpid();
    sensor->rodata->engine_tgid = (__u32)engine_pid;
    sensor->rodata->target_cgroup = cgroup;
    if (bpf_map__set_max_entries(sensor->maps.events, (__u32)ring_bytes) ||
        sensor_bpf__load(sensor)) {
        fprintf(stderr, "Load sensor failed; see libbpf diagnostics above\n");
        goto cleanup;
    }
    buffer = ring_buffer__new(bpf_map__fd(sensor->maps.events), on_event, NULL, NULL);
    if (!buffer) {
        fprintf(stderr, "Create ring reader: %s\n", strerror(errno));
        goto cleanup;
    }
    if (sensor_bpf__attach(sensor)) {
        fprintf(stderr, "Attach sensor failed; required hooks are unavailable\n");
        goto cleanup;
    }
    attached = true;
    if (health(sensor, "ready"))
        goto cleanup;
    start = last_health = monotonic_ns();
    while (!stopping && (!duration || monotonic_ns() - start < duration * 1000000000ULL)) {
        int polled;

        if (delay_ms) {
            struct timespec delay = {
                .tv_sec = (time_t)(delay_ms / 1000),
                .tv_nsec = (long)(delay_ms % 1000) * 1000000L,
            };
            if (nanosleep(&delay, NULL) && errno != EINTR) {
                perror("Poll delay");
                goto cleanup;
            }
        }
        polled = ring_buffer__poll(buffer, 100);
        if (polled < 0 && polled != -EINTR) {
            fprintf(stderr, "Read events: %s\n", strerror(-polled));
            goto cleanup;
        }
        uint64_t now = monotonic_ns();
        if (now - last_health >= 1000000000ULL) {
            if (health(sensor, "running"))
                goto cleanup;
            last_health = now;
        }
    }
    sensor_bpf__detach(sensor);
    attached = false;
    int consumed = ring_buffer__consume(buffer);
    if (consumed < 0 || fflush(stdout)) {
        fprintf(stderr, "Final event drain failed\n");
        goto cleanup;
    }
    if (health(sensor, "stopped"))
        goto cleanup;
    result = EXIT_SUCCESS;

cleanup:
    if (attached)
        sensor_bpf__detach(sensor);
    ring_buffer__free(buffer);
    sensor_bpf__destroy(sensor);
    return result;
}
