#ifndef SHDLT_M2_MAPPING_H
#define SHDLT_M2_MAPPING_H

#include <stdbool.h>
#include <stdint.h>

static int q6_choose_window(const uint64_t *pfns, unsigned candidates,
                            unsigned pages, uint64_t max_span,
                            unsigned *start)
{
    unsigned fallback = candidates;

    for (unsigned i = 1; i + pages < candidates; i++) {
        uint64_t low = pfns[i], high = low;
        bool contiguous = low != 0;

        for (unsigned j = 1; j < pages; j++) {
            uint64_t pfn = pfns[i + j];

            if (!pfn) contiguous = false;
            if (pfn < low) low = pfn;
            if (pfn > high) high = pfn;
            if (pfn != pfns[i] + j) contiguous = false;
        }
        if (!low) continue;
        if (contiguous) {
            *start = i;
            return 0;
        }
        if (fallback == candidates && high - low + 1 <= max_span) {
            fallback = i;
        }
    }
    if (fallback == candidates) return -1;
    *start = fallback;
    return 0;
}

#endif
