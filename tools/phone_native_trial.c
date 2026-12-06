#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static double elapsed(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) {
        perror("clock_gettime");
        exit(2);
    }
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--selftest") == 0) {
        double a = elapsed();
        struct timespec t = {0, 20000000L};
        if (nanosleep(&t, NULL) != 0 || elapsed() < a) return 2;
        puts("NATIVE_SELFTEST_PASS");
        return 0;
    }
    char *end = NULL;
    long seconds = argc == 2 ? strtol(argv[1], &end, 10) : 60;
    if (argc > 2 || (argc == 2 && (end == argv[1] || *end)) || seconds < 5 || seconds > 120) {
        fputs("Usage: phone_native_trial [5..120 seconds|--selftest]\n", stderr);
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    double start = elapsed(), last = start, max_gap = 0.0;
    unsigned samples = 0;
    printf("NATIVE_READY pid=%ld target_s=%ld\n", (long)getpid(), seconds);
    while (elapsed() - start < seconds) {
        struct timespec t = {5, 0}, rem;
        while (nanosleep(&t, &rem) != 0) {
            if (errno != EINTR) { perror("nanosleep"); return 2; }
            t = rem;
        }
        double now = elapsed(), gap = now - last;
        if (gap > max_gap) max_gap = gap;
        printf("SAMPLE=%u elapsed_s=%.3f gap_s=%.3f\n", ++samples, now-start, gap);
        last = now;
    }
    printf("NATIVE_DONE samples=%u elapsed_s=%.3f max_gap_s=%.3f\n", samples, last-start, max_gap);
    return max_gap > 10.0 ? 3 : 0;
}
