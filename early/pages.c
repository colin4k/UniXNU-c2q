#include "pages.h"

// Single owner, monotonic, half-open ranges. No reads or writes to managed RAM.
int block(struct pool *p, uint64_t base, uint64_t size) {
    if (!size || size > UINT64_MAX-base || p->count >= 32) return 0;
    p->blocked[p->count++] = (struct span){base,base+size};
    return 1;
}

static uint64_t wide(const uint8_t *b) {
    return ((uint64_t)be(b)<<32) | be(b+4);
}

// Called after the FDT walk. Discard the pool on any parsing failure.
int reserve_map(struct pool *p, const uint8_t *b, size_t available) {
    if (available<40 || be(b)!=0xd00dfeed || be(b+4)>available) return 0;
    size_t i=be(b+16), end=be(b+8);
    if (i<40 || i%8 || end>be(b+4) || end>be(b+12)) return 0;
    for (; i+16<=end; i+=16) {
        uint64_t a=wide(b+i), n=wide(b+i+8);
        if (!a && !n) return 1;
        if (!block(p,a,n)) return 0;
    }
    return 0;
}

int take(struct pool *p, uint64_t pages, uint64_t align, uint64_t *out) {
    if (!pages || pages>UINT64_MAX/4096 || align<4096 || (align&(align-1))) return 0;
    uint64_t a=p->cursor, size=pages*4096;
    for (;;) {
        if (a>UINT64_MAX-(align-1)) return 0;
        a=(a+align-1)&~(align-1);
        if (a>=p->end || size>p->end-a) return 0;
        uint64_t next=a;
        for (unsigned i=0;i<p->count;i++) {
            struct span r=p->blocked[i];
            if (r.lo<a+size && r.hi>next) next=r.hi;
        }
        if (next==a) {
            *out=a;
            p->cursor=a+size;
            return 1;
        }
        a=next;
    }
}

int add_bank(struct arena *r, uint64_t base, uint64_t size) {
    if (r->started || !size || base>UINT64_MAX-size || r->count>=MAX_BANKS) return 0;
    unsigned i=0;
    while (i<r->count && r->banks[i].hi<=base) i++;
    if (i<r->count && r->banks[i].lo<base+size) return 0;
    for (unsigned j=r->count; j>i; j--) r->banks[j]=r->banks[j-1];
    r->banks[i]=(struct span){base,base+size};
    r->count++;
    return 1;
}

int alloc_pages(struct arena *r, uint64_t pages, uint64_t align, uint64_t *out) {
    uint64_t cursor=r->pool.cursor, end=r->pool.end;
    for (unsigned i=r->index; i<r->count; i++) {
        if (!r->started || i!=r->index) r->pool.cursor=r->banks[i].lo;
        r->pool.end=r->banks[i].hi;
        if (take(&r->pool,pages,align,out)) {
            r->index=i;
            r->started=1;
            return 1;
        }
    }
    r->pool.cursor=cursor;
    r->pool.end=end;
    return 0;
}
