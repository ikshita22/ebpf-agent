#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

int main(int argc, char **argv)
{
    struct bpf_object *object = NULL;
    struct bpf_link *links[2] = { NULL, NULL };
    const char *programs[] = { "trace_open", "probe_file_open" };
    const char *labels[] = { "openat tracing", "file_open BPF LSM" };
    int result = 1;
    int map_fd;
    long error;

    if (argc != 2) {
        fprintf(stderr, "Usage: %s capability-probe.bpf.o\n", argv[0]);
        return 1;
    }

    object = bpf_object__open_file(argv[1], NULL);
    error = libbpf_get_error(object);
    if (error) {
        fprintf(stderr, "Open BPF object: %s\n", strerror((int)-error));
        return 1;
    }
    if (bpf_object__load(object)) {
        fprintf(stderr, "Load BPF object failed; see libbpf diagnostics above\n");
        goto cleanup;
    }

    for (unsigned int i = 0; i < 2; i++) {
        struct bpf_program *program =
            bpf_object__find_program_by_name(object, programs[i]);

        if (!program) {
            fprintf(stderr, "Missing BPF program: %s\n", programs[i]);
            goto cleanup;
        }
        links[i] = bpf_program__attach(program);
        error = libbpf_get_error(links[i]);
        if (error) {
            links[i] = NULL;
            fprintf(stderr, "Attach %s: %s\n", labels[i], strerror((int)-error));
            goto cleanup;
        }
    }

    map_fd = bpf_object__find_map_fd_by_name(object, "hits");
    if (map_fd < 0) {
        fprintf(stderr, "Find counter map: %s\n", strerror(-map_fd));
        goto cleanup;
    }

    int fd = open("/etc/os-release", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "Open harmless test file: %s\n", strerror(errno));
        goto cleanup;
    }
    if (close(fd)) {
        fprintf(stderr, "Close test file: %s\n", strerror(errno));
        goto cleanup;
    }

    for (__u32 key = 0; key < 2; key++) {
        __u64 count = 0;

        if (bpf_map_lookup_elem(map_fd, &key, &count)) {
            fprintf(stderr, "Read %s counter: %s\n", labels[key], strerror(errno));
            goto cleanup;
        }
        printf("%s hits: %llu\n", labels[key], (unsigned long long)count);
        if (!count) {
            fprintf(stderr, "No observed event for %s\n", labels[key]);
            goto cleanup;
        }
    }
    result = 0;

cleanup:
    for (unsigned int i = 0; i < 2; i++)
        bpf_link__destroy(links[i]);
    bpf_object__close(object);
    return result;
}
