/* Directly exercise the production store loop without a VM or pagemap. */
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "workload.h"

enum { PAGES = 128, MAX_OPERATIONS = 4096 };
static const uint64_t guard = UINT64_C(0x7136824d5e9af0c1);

int main(int argc, char **argv)
{
    uint16_t pages[MAX_OPERATIONS];
    uint8_t raw[MAX_OPERATIONS * 2];
    uint64_t expected[PAGES] = {};
    uint8_t *memory;
    unsigned operations, dirty = 0;
    uint64_t prefix, bias;
    FILE *input;
    char *end;

    if (argc != 5) return 2;
    errno = 0;
    operations = strtoul(argv[2], &end, 0);
    if (errno || *end || !operations || operations > MAX_OPERATIONS) return 2;
    prefix = strtoull(argv[3], &end, 0);
    if (*end) return 2;
    bias = strtoull(argv[4], &end, 0);
    if (*end || bias > 1) return 2;
    input = fopen(argv[1], "rb");
    if (!input) return 2;
    if (fread(raw, 1, operations * 2, input) != operations * 2 ||
        fgetc(input) != EOF || ferror(input)) return 2;
    fclose(input);
    for (unsigned i = 0; i < operations; i++) {
        pages[i] = raw[2 * i] | ((uint16_t)raw[2 * i + 1] << 8);
        if (pages[i] >= PAGES) return 2;
        if (!expected[pages[i]]) dirty++;
        expected[pages[i]] = prefix | ((uint64_t)i + bias);
    }
    memory = calloc(PAGES, 4096);
    if (!memory) return 2;
    for (unsigned page = 0; page < PAGES; page++) {
        *(uint64_t *)(memory + page * 4096 + 8) = guard;
    }
    if (q6_store_loop(memory, pages, operations, prefix, bias) != operations)
        return 1;
    for (unsigned page = 0; page < PAGES; page++) {
        if (*(uint64_t *)(memory + page * 4096) != expected[page] ||
            *(uint64_t *)(memory + page * 4096 + 8) != guard)
            return 1;
    }
    printf("PASS operations=%u dirty_pages=%u\n", operations, dirty);
    free(memory);
    return 0;
}
