#ifndef SHDLT_M2_WORKLOAD_H
#define SHDLT_M2_WORKLOAD_H

#include <stdint.h>

/* The same loop is used for every sequence and external tracking backend. */
__attribute__((noinline)) static uint32_t q6_store_loop(
    volatile uint8_t *base, const uint16_t *page_ids, uint32_t operations,
    uint64_t prefix, uint64_t bias)
{
    uint32_t i;

    for (i = 0; i < operations; i++) {
        uint16_t page = page_ids[i];

        *(volatile uint64_t *)(base + (uint64_t)page * 4096) =
            prefix | ((uint64_t)i + bias);
    }
    return i;
}

#endif
