#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void *worker(void *argument)
{
    intptr_t thread = (intptr_t)argument;
    char path[128];

    for (int i = 0; i < 80; i++) {
        snprintf(path, sizeof(path), "/work/thread-%ld-%d", (long)thread, i);
        int fd = (int)syscall(SYS_openat, AT_FDCWD, path, O_CREAT | O_WRONLY, 0600);
        if (fd < 0 || close(fd)) {
            perror("fixture open/close");
            _exit(1);
        }
    }
    return NULL;
}

static void *exec_worker(void *argument)
{
    (void)argument;
    execl("/bin/true", "true", NULL);
    perror("fixture thread exec");
    _exit(1);
}

static void child_exec(int threaded)
{
    pid_t pid = fork();
    int status;
    if (pid < 0) {
        perror("fixture fork");
        exit(1);
    }
    if (!pid) {
        if (threaded) {
            pthread_t thread;
            if (pthread_create(&thread, NULL, exec_worker, NULL))
                _exit(1);
            for (;;)
                pause();
        }
        exec_worker(NULL);
    }
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status)) {
        fprintf(stderr, "fixture child failed\n");
        exit(1);
    }
}

int main(int argc, char **argv)
{
    pthread_t threads[8];
    struct timespec delay = { .tv_nsec = 10000000 };
    char long_path[248];

    while (access("/work/go", F_OK))
        nanosleep(&delay, NULL);
    if (argc == 2 && !strcmp(argv[1], "block")) {
        int fd = open("/work/fifo", O_RDONLY);
        if (fd >= 0)
            close(fd);
        return 1;
    }
    for (intptr_t i = 0; i < 8; i++) {
        if (pthread_create(&threads[i], NULL, worker, (void *)i))
            return 1;
    }
    for (int i = 0; i < 8; i++) {
        if (pthread_join(threads[i], NULL))
            return 1;
    }
    if (syscall(SYS_openat, AT_FDCWD, "/work/missing", O_RDONLY, 0) != -1 ||
        errno != ENOENT)
        return 1;
    if (syscall(SYS_openat, AT_FDCWD, (void *)1, O_RDONLY, 0) != -1 ||
        errno != EFAULT)
        return 1;
    memset(long_path, 'a', sizeof(long_path));
    memcpy(long_path, "/work/", 6);
    long_path[sizeof(long_path) - 1] = '\0';
    syscall(SYS_openat, AT_FDCWD, long_path, O_RDONLY, 0);
    syscall(SYS_openat, AT_FDCWD, "/work/quote-\"\n", O_RDONLY, 0);
    char *args[] = { "missing", NULL };
    execv("/work/missing-exec", args);
    if (errno != ENOENT)
        return 1;
    child_exec(0);
    child_exec(1);
    return 0;
}
