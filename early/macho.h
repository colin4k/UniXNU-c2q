#pragma once
#include <stdint.h>
#include <stddef.h>
#define FIXTURE_BASE 0x100000000ULL
struct segment { uint64_t va, offset, bytes; unsigned prot; };
struct image { struct segment seg[2]; uint64_t entry; };

// Accept only the two-page MH_EXECUTE test profile. No relocations or dyld.
int parse_image(const uint8_t *, size_t, struct image *);
