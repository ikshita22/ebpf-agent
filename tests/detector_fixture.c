#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    struct timespec delay = { .tv_nsec = 10000000 };
    char *arguments[] = { "missing", NULL };
    char *environment[] = { NULL };

    if (argc != 2 || (strcmp(argv[1], "normal") && strcmp(argv[1], "anomaly") &&
                     strcmp(argv[1], "context"))) {
        fprintf(stderr, "Expected normal, anomaly or context fixture mode\n");
        return 1;
    }
    while (access("/work/go", F_OK))
        nanosleep(&delay, NULL);
    for (int i = 0; i < 1536; i++) {
        int execute = !strcmp(argv[1], "anomaly") ? i % 4 != 0 : i % 16 == 0;
        if (execute) {
            const char *path = !strcmp(argv[1], "context") ? "/tmp/nonexistent-program"
                                                          : "/work/nonexistent-program";
            if (syscall(SYS_execve, path, arguments, environment) != -1 ||
                errno != ENOENT) {
                perror("Controlled missing-program exec");
                return 1;
            }
        } else {
            int context = !strcmp(argv[1], "context");
            int fd = (int)syscall(SYS_openat, AT_FDCWD,
                                  context ? "/work/context-file" : "/etc/os-release",
                                  context ? O_CREAT | O_RDWR : O_RDONLY, 0600);
            if (fd < 0 || close(fd)) {
                perror("Controlled file open");
                return 1;
            }
        }
    }
    int done = open("/work/done", O_CREAT | O_WRONLY, 0600);
    if (done < 0 || close(done))
        return 1;
    for (;;)
        nanosleep(&delay, NULL);
}
