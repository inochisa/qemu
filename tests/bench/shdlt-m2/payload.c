#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "mapping.h"
#include "workload.h"

enum { PAGE = 4096, TARGET_PAGES = 128, CANDIDATE_PAGES = 2048,
       MAX_SPAN_PAGES = 4096, MAX_OPERATIONS = 4096 };
static const uint64_t guard = UINT64_C(0x7136824d5e9af0c1);
static uint16_t page_ids[MAX_OPERATIONS];
static uint64_t candidate_pfns[CANDIDATE_PAGES];
static uint64_t target_pfns[TARGET_PAGES];
static uint8_t *memory;
static volatile uint8_t *target;
static unsigned target_start;
static uint32_t operations;
static int pagemap_fd;

static void die(const char *reason)
{
    fprintf(stderr, "Q6C_ERROR reason=%s errno=%d\n", reason, errno);
    exit(1);
}

static uint64_t number(const char *text)
{
    char *end;
    unsigned long long value;

    errno = 0;
    value = strtoull(text, &end, 0);
    if (errno || end == text || *end || *text == '-') {
        die("invalid numeric argument");
    }
    return value;
}

static void load_sequence(const char *path)
{
    uint8_t bytes[MAX_OPERATIONS * 2];
    FILE *file = fopen(path, "rb");

    if (!file) {
        die("open page sequence");
    }
    if (fread(bytes, 1, operations * 2, file) != operations * 2 ||
        fgetc(file) != EOF || ferror(file)) {
        die("page sequence length differs");
    }
    fclose(file);
    for (uint32_t i = 0; i < operations; i++) {
        page_ids[i] = bytes[2 * i] | ((uint16_t)bytes[2 * i + 1] << 8);
        if (page_ids[i] >= TARGET_PAGES) {
            die("page ID outside target region");
        }
    }
}

static uint64_t page_pfn(const void *address)
{
    uint64_t entry;
    off_t offset = ((uintptr_t)address / PAGE) * sizeof(entry);

    if (pread(pagemap_fd, &entry, sizeof(entry), offset) != sizeof(entry)) {
        die("pagemap read");
    }
    if (!(entry & (UINT64_C(1) << 63)) || (entry & (UINT64_C(1) << 62))) {
        die("page absent or swapped");
    }
    entry &= (UINT64_C(1) << 55) - 1;
    if (!entry) {
        die("pagemap PFN hidden or zero");
    }
    return entry;
}

static void select_target(void)
{
    for (unsigned i = 0; i < CANDIDATE_PAGES; i++) {
        candidate_pfns[i] = page_pfn(memory + i * PAGE);
    }
    if (q6_choose_window(candidate_pfns, CANDIDATE_PAGES, TARGET_PAGES,
                         MAX_SPAN_PAGES, &target_start)) {
        die("no 128-page target in a 4096-page PFN span");
    }
}

static void check_mapping(void)
{
    for (unsigned i = 0; i < TARGET_PAGES; i++) {
        if (page_pfn((const void *)(target + i * PAGE)) != target_pfns[i]) {
            die("target PFN changed");
        }
    }
}

static void reset_target(void)
{
    for (unsigned i = 0; i < TARGET_PAGES; i++) {
        *(volatile uint64_t *)(target + i * PAGE) = 0;
        *(volatile uint64_t *)(target + i * PAGE + 8) = guard;
    }
    *(volatile uint64_t *)(memory + (target_start - 1) * PAGE) = guard;
    *(volatile uint64_t *)(memory + (target_start + TARGET_PAGES) * PAGE) = guard;
}

static void show_mapping(void)
{
    uint64_t low = target_pfns[0], high = low;
    struct timespec resolution;

    if (clock_getres(CLOCK_MONOTONIC_RAW, &resolution)) {
        die("clock resolution");
    }
    printf("Q6D_CLOCK name=CLOCK_MONOTONIC_RAW resolution_ns=%" PRIu64 "\n",
           (uint64_t)resolution.tv_sec * UINT64_C(1000000000) +
           resolution.tv_nsec);

    for (unsigned i = 1; i < TARGET_PAGES; i++) {
        if (target_pfns[i] < low) low = target_pfns[i];
        if (target_pfns[i] > high) high = target_pfns[i];
    }
    printf("Q6C_READY gva=0x%" PRIxPTR " target_pages=%u operations=%u "
           "span_first_pfn=%" PRIu64 " span_pages=%" PRIu64 "\n",
           (uintptr_t)target, TARGET_PAGES, operations, low, high - low + 1);
    for (unsigned i = 0; i < TARGET_PAGES; i++) {
        printf("Q6C_MAP page=%u gva=0x%" PRIxPTR " pfn=%" PRIu64 "\n",
               i, (uintptr_t)(target + i * PAGE), target_pfns[i]);
    }
    puts("Q6C_READY_END");
    fflush(stdout);
}

static void show_result(uint64_t prefix, uint64_t bias)
{
    uint64_t expected[TARGET_PAGES] = {};

    for (uint32_t i = 0; i < operations; i++) {
        expected[page_ids[i]] = prefix | ((uint64_t)i + bias);
    }
    check_mapping();
    for (unsigned i = 0; i < TARGET_PAGES; i++) {
        uint64_t value = *(volatile uint64_t *)(target + i * PAGE);
        uint64_t observed_guard = *(volatile uint64_t *)(target + i * PAGE + 8);

        if (value != expected[i] || observed_guard != guard) {
            die("target data or guard differs");
        }
        printf("Q6C_DATA page=%u value=0x%016" PRIx64 "\n", i, value);
    }
    if (*(volatile uint64_t *)(memory + (target_start - 1) * PAGE) != guard ||
        *(volatile uint64_t *)(memory + (target_start + TARGET_PAGES) * PAGE) != guard) {
        die("outside-target guard differs");
    }
    puts("Q6C_VERIFY_END status=PASS");
    fflush(stdout);
}

int main(int argc, char **argv)
{
    char line[128];
    uint64_t prefix = 0, bias = 0;
    unsigned state = 0;

    if (argc != 3) {
        die("usage: payload page_ids.bin operations");
    }
    operations = number(argv[2]);
    if (operations < 1 || operations > MAX_OPERATIONS ||
        sysconf(_SC_PAGESIZE) != PAGE) {
        die("invalid operations or host page size");
    }
    load_sequence(argv[1]);
    memory = mmap(NULL, CANDIDATE_PAGES * PAGE, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) {
        die("mmap candidate pages");
    }
    (void)madvise(memory, CANDIDATE_PAGES * PAGE, MADV_HUGEPAGE);
    for (unsigned i = 0; i < CANDIDATE_PAGES; i++) {
        *(volatile uint64_t *)(memory + i * PAGE) = 0;
    }
    pagemap_fd = open("/proc/self/pagemap", O_RDONLY);
    if (pagemap_fd < 0) {
        die("open pagemap");
    }
    select_target();
    target = memory + target_start * PAGE;
    if (mlock((const void *)target, TARGET_PAGES * PAGE)) {
        die("mlock target");
    }
    for (unsigned i = 0; i < TARGET_PAGES; i++) {
        target_pfns[i] = page_pfn((const void *)(target + i * PAGE));
    }
    reset_target();
    check_mapping();
    show_mapping();

    while (fgets(line, sizeof(line), stdin)) {
        unsigned long long value;
        unsigned input_bias;
        uint32_t completed;
        struct timespec start, end;
        uint64_t start_ns, end_ns;
        char extra;

        if (sscanf(line, "GO %llx %u %c", &value, &input_bias, &extra) == 2 &&
            state == 0 && input_bias <= 1 &&
            ((value == 0) == (input_bias == 1))) {
            prefix = value;
            bias = input_bias;
            if (clock_gettime(CLOCK_MONOTONIC_RAW, &start)) {
                die("clock start");
            }
            completed = q6_store_loop(target, page_ids, operations, prefix, bias);
            __asm__ __volatile__("fence rw,rw" ::: "memory");
            if (clock_gettime(CLOCK_MONOTONIC_RAW, &end)) {
                die("clock end");
            }
            start_ns = (uint64_t)start.tv_sec * UINT64_C(1000000000) +
                       start.tv_nsec;
            end_ns = (uint64_t)end.tv_sec * UINT64_C(1000000000) + end.tv_nsec;
            if (end_ns < start_ns) {
                die("clock reversed");
            }
            check_mapping();
            printf("Q6D_DONE completed=%u clock=CLOCK_MONOTONIC_RAW "
                   "start_ns=%" PRIu64 " end_ns=%" PRIu64
                   " elapsed_ns=%" PRIu64 "\n",
                   completed, start_ns, end_ns, end_ns - start_ns);
            fflush(stdout);
            state = 1;
        } else if (!strcmp(line, "VERIFY\n") && state == 1) {
            show_result(prefix, bias);
            state = 2;
        } else if (!strcmp(line, "RESET\n") && state == 2) {
            reset_target();
            check_mapping();
            puts("Q6C_RESET_READY");
            fflush(stdout);
            state = 0;
        } else if (!strcmp(line, "QUIT\n") && state != 1) {
            close(pagemap_fd);
            munlock((const void *)target, TARGET_PAGES * PAGE);
            munmap(memory, CANDIDATE_PAGES * PAGE);
            puts("Q6C_EXIT");
            fflush(stdout);
            return 0;
        } else {
            die("invalid command or state");
        }
    }
    die("unexpected EOF");
}
