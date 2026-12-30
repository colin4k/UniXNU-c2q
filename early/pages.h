#pragma once
#include "fdt.h"
struct span { uint64_t lo, hi; };
struct pool {
    uint64_t cursor, end;
    unsigned count;
    struct span blocked[32];
};
int block(struct pool *, uint64_t, uint64_t);
int reserve_map(struct pool *, const uint8_t *, size_t);
int take(struct pool *, uint64_t pages, uint64_t alignment, uint64_t *address);

// Register all spans before taking pages. Allocation only moves forward.
#define MAX_BANKS 16
struct arena {
    struct pool pool;
    struct span banks[MAX_BANKS];
    unsigned count, index;
    int started;
};
int add_bank(struct arena *, uint64_t, uint64_t);
int alloc_pages(struct arena *, uint64_t, uint64_t, uint64_t *);
