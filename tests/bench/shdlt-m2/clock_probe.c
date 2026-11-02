/* Window-external L2 clock floor probe for Q6-E.2. */
#include <inttypes.h>
#include <stdio.h>
#include <time.h>

enum { PAIRS = 4096 };

static uint64_t ns(struct timespec time)
{
    return (uint64_t)time.tv_sec * UINT64_C(1000000000) + time.tv_nsec;
}

int main(void)
{
    struct timespec resolution, start, end;

    if (clock_getres(CLOCK_MONOTONIC_RAW, &resolution)) {
        return 1;
    }
    printf("Q6P_CLOCK {\"clock\":\"CLOCK_MONOTONIC_RAW\",\"resolution_ns\":%" PRIu64
           ",\"empty_window_ns\":[", ns(resolution));
    for (int i = 0; i < PAIRS; ++i) {
        if (clock_gettime(CLOCK_MONOTONIC_RAW, &start)) {
            return 1;
        }
        __asm__ __volatile__("fence rw,rw" ::: "memory");
        if (clock_gettime(CLOCK_MONOTONIC_RAW, &end) || ns(end) < ns(start)) {
            return 1;
        }
        printf("%s%" PRIu64, i ? "," : "", ns(end) - ns(start));
    }
    puts("]}");
    return 0;
}
