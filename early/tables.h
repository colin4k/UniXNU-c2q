#pragma once
#include <stdint.h>

enum permission { TEXT_RX, CONST_RO, DATA_RW, DEVICE_RW };
struct tables {
    uint64_t *words;
    uint64_t base;
    unsigned used, capacity;
};

// Offline construction only. Discard the tables if any operation fails.
int tables_init(struct tables *, uint64_t *, uint64_t base, unsigned capacity);
int map_page(struct tables *, uint64_t va, uint64_t pa, enum permission);
