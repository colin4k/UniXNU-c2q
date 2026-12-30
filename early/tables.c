#include "tables.h"

// TTBR0_EL1, 39-bit input, 40-bit physical output, 4 KiB translation granule.
#define PAGE 4096ULL
#define UXN (1ULL<<54)
#define PXN (1ULL<<53)
#define AF (1ULL<<10)
#define INNER (3ULL<<8)
#define OUTER (2ULL<<8)
#define RO (1ULL<<7)
#define DEVICE (1ULL<<2)
#define DESC 3ULL

int tables_init(struct tables *t, uint64_t *words, uint64_t base, unsigned capacity) {
    if (!words || !capacity || base%PAGE || base >= (1ULL<<40) ||
        capacity*PAGE > (1ULL<<40)-base) return 0;
    for (uint64_t i=0;i<512ULL*capacity;i++) words[i]=0;
    t->base=base;
    t->words=words;
    t->capacity=capacity;
    t->used=1;
    return 1;
}

int map_page(struct tables *t, uint64_t va, uint64_t pa, enum permission perm) {
    if ((va|pa)%PAGE || va>=(1ULL<<39) || pa>=(1ULL<<40)) return 0;
    uint64_t flags=DESC|AF|UXN;
    switch (perm) {
        case TEXT_RX: flags|=INNER|RO; break;
        case CONST_RO: flags|=INNER|RO|PXN; break;
        case DATA_RW: flags|=INNER|PXN; break;
        case DEVICE_RW: flags|=OUTER|PXN|DEVICE; break;
        default: return 0;
    }
    uint64_t *table=t->words;
    for (int shift=30;shift>12;shift-=9) {
        uint64_t *slot=&table[(va>>shift)&511];
        if (!*slot) {
            if (t->used>=t->capacity) return 0;
            *slot=(t->base+PAGE*t->used++)|DESC;
        }
        uint64_t offset=(*slot & ~(PAGE-1))-t->base;
        if ((*slot & (PAGE-1))!=DESC || offset>=PAGE*t->used) return 0;
        table=t->words+offset/8;
    }
    uint64_t *leaf=&table[(va>>12)&511];
    if (*leaf) return 0;
    *leaf=pa|flags;
    return 1;
}
