#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
        perror("clock_gettime");
        exit(1);
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a;
    double y = *(const double *)b;
    return (x > y) - (x < y);
}

static int cmp_long(const void *a, const void *b) {
    long x = *(const long *)a;
    long y = *(const long *)b;
    return (x > y) - (x < y);
}

static double median_double(const double *v, size_t n) {
    return (n % 2 == 1) ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2.0;
}

static long median_long(const long *v, size_t n) {
    return (n % 2 == 1) ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;
}

int main(int argc, char **argv) {
    const char *stdout_path = "/dev/null";
    int arg_idx = 1;
    while (arg_idx < argc && strcmp(argv[arg_idx], "--stdout-file") == 0) {
        if (arg_idx + 1 >= argc) {
            fprintf(stderr, "usage: %s [--stdout-file <path>] <runs> <command> [args...]\n", argv[0]);
            return 2;
        }
        stdout_path = argv[arg_idx + 1];
        arg_idx += 2;
    }
    if (argc - arg_idx < 2) {
        fprintf(stderr, "usage: %s [--stdout-file <path>] <runs> <command> [args...]\n", argv[0]);
        return 2;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long runs_ull = strtoull(argv[arg_idx], &end, 10);
    if (errno != 0 || end == argv[arg_idx] || *end != '\0' || runs_ull == 0 || runs_ull > 1000000ULL) {
        fprintf(stderr, "microbench: invalid runs count: %s\n", argv[arg_idx]);
        return 2;
    }
    size_t runs = (size_t)runs_ull;
    double *durations = malloc(runs * sizeof(double));
    long *rss = malloc(runs * sizeof(long));
    int *codes = malloc(runs * sizeof(int));
    if (!durations || !rss || !codes) {
        fprintf(stderr, "microbench: out of memory\n");
        return 1;
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    if (strcmp(stdout_path, "/dev/null") == 0) {
        posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    } else {
        posix_spawn_file_actions_addopen(
            &actions, STDOUT_FILENO, stdout_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    }
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);

    char **child_argv = &argv[arg_idx + 1];
    for (size_t i = 0; i < runs; i++) {
        pid_t pid;
        int status = 0;
        struct rusage usage;
        memset(&usage, 0, sizeof(usage));
        uint64_t start = now_ns();
        int rc = posix_spawn(&pid, child_argv[0], &actions, NULL, child_argv, environ);
        if (rc != 0) {
            fprintf(stderr, "microbench: posix_spawn %s: %s\n", child_argv[0], strerror(rc));
            posix_spawn_file_actions_destroy(&actions);
            free(durations);
            free(rss);
            free(codes);
            return 1;
        }
        if (wait4(pid, &status, 0, &usage) < 0) {
            perror("wait4");
            posix_spawn_file_actions_destroy(&actions);
            free(durations);
            free(rss);
            free(codes);
            return 1;
        }
        uint64_t end = now_ns();
        durations[i] = (double)(end - start) / 1000000.0;
        rss[i] = usage.ru_maxrss;
        if (WIFEXITED(status)) {
            codes[i] = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            codes[i] = 128 + WTERMSIG(status);
        } else {
            codes[i] = 255;
        }
    }
    posix_spawn_file_actions_destroy(&actions);

    double *sorted_d = malloc(runs * sizeof(double));
    long *sorted_r = malloc(runs * sizeof(long));
    if (!sorted_d || !sorted_r) {
        fprintf(stderr, "microbench: out of memory\n");
        return 1;
    }
    memcpy(sorted_d, durations, runs * sizeof(double));
    memcpy(sorted_r, rss, runs * sizeof(long));
    qsort(sorted_d, runs, sizeof(double), cmp_double);
    qsort(sorted_r, runs, sizeof(long), cmp_long);
    size_t p95_idx = (95 * runs + 99) / 100;
    if (p95_idx == 0) {
        p95_idx = 1;
    }
    p95_idx--;

    printf("{\"runs\":%zu,\"median_ms\":%.6f,\"min_ms\":%.6f,\"p95_ms\":%.6f,"
           "\"max_ms\":%.6f,\"median_rss_kib\":%ld,\"exit_codes\":[",
           runs, median_double(sorted_d, runs), sorted_d[0], sorted_d[p95_idx],
           sorted_d[runs - 1], median_long(sorted_r, runs));
    for (size_t i = 0; i < runs; i++) {
        printf("%s%d", i == 0 ? "" : ",", codes[i]);
    }
    printf("]}\n");

    free(sorted_d);
    free(sorted_r);
    free(durations);
    free(rss);
    free(codes);
    return 0;
}
