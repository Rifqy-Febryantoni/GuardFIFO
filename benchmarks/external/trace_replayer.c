#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int fd;
    const uint32_t *pages;
    size_t n_reqs;
    int tid;
    int n_threads;
    uint64_t ops_done;
} worker_arg_t;

static void *worker_fn(void *arg) {
    worker_arg_t *w = (worker_arg_t *)arg;
    char buf[4096];
    uint64_t ops = 0;

    for (size_t i = (size_t)w->tid; i < w->n_reqs; i += (size_t)w->n_threads) {
        off_t off = (off_t)w->pages[i] * 4096LL;
        ssize_t r = pread(w->fd, buf, 4096, off);
        if (r != 4096) {
            fprintf(stderr, "pread failed at idx=%zu off=%lld r=%zd errno=%d\n",
                    i, (long long)off, r, errno);
            exit(2);
        }
        ops++;
    }
    w->ops_done = ops;
    return NULL;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <backing_file> <trace_u32_bin> <n_threads> [limit_reqs]\n", argv[0]);
        return 1;
    }
    const char *backing_path = argv[1];
    const char *trace_path = argv[2];
    int n_threads = atoi(argv[3]);
    size_t limit_reqs = (argc >= 5) ? strtoull(argv[4], NULL, 10) : 0;

    int tfd = open(trace_path, O_RDONLY);
    if (tfd < 0) {
        perror("open trace_path");
        return 1;
    }
    struct stat st;
    if (fstat(tfd, &st) != 0) {
        perror("fstat trace_path");
        return 1;
    }
    size_t n_reqs = (size_t)st.st_size / sizeof(uint32_t);
    if (limit_reqs > 0 && limit_reqs < n_reqs) {
        n_reqs = limit_reqs;
    }
    uint32_t *pages = malloc(n_reqs * sizeof(uint32_t));
    if (!pages) {
        fprintf(stderr, "malloc failed\n");
        return 1;
    }
    size_t got = 0;
    while (got < n_reqs * sizeof(uint32_t)) {
        ssize_t r = read(tfd, (char *)pages + got, n_reqs * sizeof(uint32_t) - got);
        if (r <= 0) {
            perror("read trace");
            return 1;
        }
        got += (size_t)r;
    }
    close(tfd);

    // Buffered I/O (NO O_DIRECT) so every access traverses Linux Page Cache
    int dfd = open(backing_path, O_RDONLY);
    if (dfd < 0) {
        perror("open backing_file");
        return 1;
    }

    pthread_t *th = calloc((size_t)n_threads, sizeof(pthread_t));
    worker_arg_t *args = calloc((size_t)n_threads, sizeof(worker_arg_t));

    double t0 = now_sec();
    for (int t = 0; t < n_threads; t++) {
        args[t].fd = dfd;
        args[t].pages = pages;
        args[t].n_reqs = n_reqs;
        args[t].tid = t;
        args[t].n_threads = n_threads;
        pthread_create(&th[t], NULL, worker_fn, &args[t]);
    }
    uint64_t total_ops = 0;
    for (int t = 0; t < n_threads; t++) {
        pthread_join(th[t], NULL);
        total_ops += args[t].ops_done;
    }
    double t1 = now_sec();
    double elapsed = t1 - t0;

    printf("TRACE_REPLAY_OK reqs=%llu elapsed_sec=%.4f throughput_ops_s=%.2f\n",
           (unsigned long long)total_ops, elapsed, (double)total_ops / elapsed);

    close(dfd);
    free(th);
    free(args);
    free(pages);
    return 0;
}
