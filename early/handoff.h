#pragma once
#include "macho.h"
#include "pages.h"
#include "tables.h"

// Layout of the public ARM64 xnu-10002.1.13 boot.h profile, not the device ABI.
struct args64 {
    uint16_t revision, version;
    uint64_t virt, phys, size, top;
    uint64_t video[6];
    uint32_t machine;
    uint64_t tree;
    uint32_t tree_bytes;
    char command[1024];
    uint64_t flags, actual;
};
_Static_assert(offsetof(struct args64,tree)==96 && offsetof(struct args64,command)==108 &&
               offsetof(struct args64,flags)==1136 && sizeof(struct args64)==1152, "boot layout");
int stage(struct arena *, struct tables *, uint64_t *);
int handoff(uint64_t);
