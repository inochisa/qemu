/* Short, controller-paced dirty-log refresh fixture; not a benchmark. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#ifdef Q6A_TWO_VCPU
#include <pthread.h>
#include <sched.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

enum { PAGE = 4096, CANDIDATES = 16384, DIAGNOSTIC_PAGES = 4096 };
static const uint64_t ram_first_pfn = UINT64_C(0x80000000) / PAGE;
static const uint64_t ram_last_pfn = UINT64_C(0x100000000) / PAGE;

static void die(const char *reason)
{
    fprintf(stderr, "Q6A_ERROR reason=%s errno=%d\n", reason, errno);
    exit(1);
}

static uint64_t clock_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts)) {
        die("clock_gettime");
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + ts.tv_nsec;
}

static uint64_t page_pfn(FILE *pagemap, const void *address)
{
    uint64_t entry;
    off_t offset = ((uintptr_t)address / PAGE) * sizeof(entry);

    if (fseeko(pagemap, offset, SEEK_SET) ||
        fread(&entry, sizeof(entry), 1, pagemap) != 1 ||
        !(entry & (UINT64_C(1) << 63)) ||
        (entry & (UINT64_C(1) << 62))) {
        die("pagemap lookup");
    }
    entry &= (UINT64_C(1) << 55) - 1;
    if (entry < ram_first_pfn || entry >= ram_last_pfn) {
        die("page outside L2 RAM or PFN hidden");
    }
    return entry;
}

#ifdef Q6A_TWO_VCPU
typedef struct {
    volatile uint64_t *address;
    uint64_t value;
} OtherWrite;

static void pin_cpu(int cpu)
{
    cpu_set_t set;

    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) || sched_getcpu() != cpu) {
        die("vCPU affinity");
    }
}

static void *write_other(void *opaque)
{
    OtherWrite *write = opaque;

    pin_cpu(1);
    *write->address = write->value;
    __asm__ __volatile__("fence rw,rw" ::: "memory");
    return NULL;
}
#endif

int main(void)
{
    uint8_t *area = mmap(NULL, (size_t)CANDIDATES * PAGE,
                         PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                         -1, 0);
    FILE *pagemap;
    uint64_t low = UINT64_MAX, high = 0;
    unsigned low_index = 0, high_index = 0, sequence = 0;
    char line[80];

    if (area == MAP_FAILED || sysconf(_SC_PAGESIZE) != PAGE) {
        die("candidate mapping");
    }
    if (madvise(area, (size_t)CANDIDATES * PAGE, MADV_NOHUGEPAGE) &&
        errno != EINVAL && errno != ENOSYS) {
        die("disable THP for candidate mapping");
    }
    for (unsigned i = 0; i < CANDIDATES; i++) {
        *(volatile uint64_t *)(area + (size_t)i * PAGE) = 0;
    }
    pagemap = fopen("/proc/self/pagemap", "rb");
    if (!pagemap) {
        die("open pagemap");
    }
    for (unsigned i = 0; i < CANDIDATES; i++) {
        uint64_t pfn = page_pfn(pagemap, area + (size_t)i * PAGE);

        if (pfn < low) {
            low = pfn;
            low_index = i;
        }
        if (pfn > high) {
            high = pfn;
            high_index = i;
        }
    }
    if (high - low < DIAGNOSTIC_PAGES ||
        low + DIAGNOSTIC_PAGES > ram_last_pfn ||
        mlock(area + (size_t)low_index * PAGE, PAGE) ||
        mlock(area + (size_t)high_index * PAGE, PAGE)) {
        die("no pinned pages across diagnostic window");
    }
#ifdef Q6A_TWO_VCPU
    pin_cpu(0);
#endif
    printf("Q6A_READY inside_pfn=%" PRIu64 " outside_pfn=%" PRIu64
           " diagnostic_first_pfn=%" PRIu64 " diagnostic_pages=%u\n",
           low, high, low, DIAGNOSTIC_PAGES);
    fflush(stdout);

    while (fgets(line, sizeof(line), stdin)) {
        unsigned requested;
        char extra;

        if (sscanf(line, "WRITE %u %c", &requested, &extra) == 1 &&
            requested == sequence + 1 && requested <= 4) {
            uint64_t start = clock_ns();
            uint64_t inside = UINT64_C(0x7136000000000000) | requested;
            uint64_t outside = UINT64_C(0x5e9a000000000000) | requested;

#ifdef Q6A_TWO_VCPU
            pthread_t thread;
            OtherWrite write = { (volatile uint64_t *)(area +
                                   (size_t)high_index * PAGE), outside };

            if (pthread_create(&thread, NULL, write_other, &write)) {
                die("create second vCPU writer");
            }
#endif
            *(volatile uint64_t *)(area + (size_t)low_index * PAGE) = inside;
#ifdef Q6A_TWO_VCPU
            if (pthread_join(thread, NULL)) {
                die("join second vCPU writer");
            }
#else
            *(volatile uint64_t *)(area + (size_t)high_index * PAGE) = outside;
#endif
            __asm__ __volatile__("fence rw,rw" ::: "memory");
            uint64_t end = clock_ns();

            if (page_pfn(pagemap, area + (size_t)low_index * PAGE) != low ||
                page_pfn(pagemap, area + (size_t)high_index * PAGE) != high ||
                *(volatile uint64_t *)(area + (size_t)low_index * PAGE) != inside ||
                *(volatile uint64_t *)(area + (size_t)high_index * PAGE) != outside) {
                die("page moved or data changed");
            }
            sequence = requested;
            printf("Q6A_WRITE_DONE sequence=%u l2_start_ns=%" PRIu64
                   " l2_end_ns=%" PRIu64 "\n", sequence, start, end);
            fflush(stdout);
        } else if (!strcmp(line, "VERIFY\n") && sequence == 4) {
            printf("Q6A_VERIFY status=PASS inside=0x%016" PRIx64
                   " outside=0x%016" PRIx64 "\n",
                   *(volatile uint64_t *)(area + (size_t)low_index * PAGE),
                   *(volatile uint64_t *)(area + (size_t)high_index * PAGE));
            fflush(stdout);
        } else if ((!strcmp(line, "QUIT\n") && sequence == 4) ||
                   !strcmp(line, "ABORT\n")) {
            fclose(pagemap);
            munmap(area, (size_t)CANDIDATES * PAGE);
            puts("Q6A_EXIT");
            fflush(stdout);
            return 0;
        } else {
            die("invalid command or sequence");
        }
    }
    die("controller disconnected");
}
