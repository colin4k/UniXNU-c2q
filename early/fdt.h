#pragma once
#include <stdint.h>
#include <stddef.h>
static inline uint32_t be(const uint8_t *p) {
    return ((uint32_t)p[0]<<24) | ((uint32_t)p[1]<<16) | ((uint32_t)p[2]<<8) | p[3];
}
typedef void (*bank_fn)(uint64_t, uint64_t);
int banks(const uint8_t *, size_t, bank_fn);
int virt_banks(const uint8_t *, size_t, bank_fn);
