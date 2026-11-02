#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "mapping.h"

enum { CANDIDATES = 260, PAGES = 128 };

int main(void)
{
    uint64_t pfns[CANDIDATES];
    unsigned start = 0;

    for (unsigned i = 0; i < CANDIDATES; i++) pfns[i] = 1000 + i;
    assert(q6_choose_window(pfns, CANDIDATES, PAGES, 4096, &start) == 0);
    assert(start == 1); /* Preserve guard pages on both sides. */

    for (unsigned i = 0; i < CANDIDATES; i++) pfns[i] = 1000 + i * 2;
    assert(q6_choose_window(pfns, CANDIDATES, PAGES, 4096, &start) == 0);
    assert(start == 1); /* Sparse PFNs, bounded by one legal span. */

    for (unsigned i = 0; i < CANDIDATES; i++) pfns[i] = 1000 + i * 40;
    assert(q6_choose_window(pfns, CANDIDATES, PAGES, 4096, &start) != 0);

    for (unsigned i = 0; i < CANDIDATES; i++) pfns[i] = 1000 + i * 2;
    for (unsigned i = 130; i < CANDIDATES; i++) pfns[i] = 2000 + i - 130;
    assert(q6_choose_window(pfns, CANDIDATES, PAGES, 4096, &start) == 0);
    assert(start == 130); /* Prefer a later contiguous candidate. */

    puts("PASS mapping contiguous/sparse/out-of-range/guard");
    return 0;
}
