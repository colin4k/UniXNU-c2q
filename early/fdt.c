// Minimal read-only walker for root memory nodes (2 address + 2 size cells).
#include "fdt.h"

static int same(const uint8_t *p, size_t n, const char *s) {
    size_t i = 0;
    while (i < n && s[i] && p[i] == (uint8_t)s[i]) ++i;
    return i == n && !s[i];
}

static uint64_t pair(const uint8_t *p) {
    return ((uint64_t)be(p)<<32) | be(p+4);
}

static int walk(const uint8_t *b, size_t available, bank_fn emit, int strict) {
    if (!b || available < 40 || be(b) != 0xd00dfeed || be(b+20) != 17) return -1;
    size_t n = be(b+4), i = be(b+8), strings = be(b+12);
    size_t end = i + be(b+36), limit = strings + be(b+32);
    if (n > available || n > (8u<<20) || i < 40 || i%4 || strings < 40 ||
        end > n || limit > n || !(end <= strings || limit <= i)) return -1;
    unsigned depth=0, ac=0, sc=0, root=0;
    int count=0, memory=0, active=1;
    size_t reg=0, len=0;
    while (i+4 <= end) {
        unsigned tag=be(b+i);
        i+=4;
        if (tag == 1) {
            size_t start=i;
            while (i < end && b[i]) ++i;
            if (i==end || ++depth>128) return -1;
            if (strict && depth==2 && same(b+start,i-start,"reserved-memory")) return -1;
            if (depth==1 && (root++ || start!=i)) return -1;
            if (depth==2) {
                memory=0; active=1; reg=0; len=0;
            }
            i=(i+4)&~(size_t)3;
        } else if (tag==3 && depth && i+8<=end) {
            size_t size=be(b+i), key=strings+be(b+i+4), stop=key;
            i+=8;
            if (key>=limit || size>end-i) return -1;
            while (stop<limit && b[stop]) ++stop;
            if (stop==limit) return -1;
            const uint8_t *p=b+key;
            size_t k=stop-key;
            if (strict && (same(p,k,"linux,initrd-start") || same(p,k,"linux,initrd-end") || same(p,k,"linux,usable-memory-range"))) return -1;
            if (depth==1 && size==4) {
                if (same(p,k,"#address-cells")) ac=be(b+i);
                if (same(p,k,"#size-cells")) sc=be(b+i);
            }
            if (depth==2) {
                if (same(p,k,"device_type")) memory=size==7 && !b[i+6] && same(b+i,6,"memory");
                if (same(p,k,"reg")) { reg=i; len=size; }
                if (same(p,k,"status")) active=size && !b[i+size-1] &&
                    (same(b+i,size-1,"okay") || same(b+i,size-1,"ok"));
            }
            i=(i+size+3)&~(size_t)3;
        } else if (tag==2 && depth) {
            if (depth==2 && active && memory) {
                if (ac!=2 || sc!=2 || !reg || !len || len%16) return -1;
                for (size_t j=reg; j<reg+len; j+=16) {
                    uint64_t a=pair(b+j), s=pair(b+j+8);
                    if (!s || s>UINT64_MAX-a) return -1;
                    if (emit) emit(a,s);
                    ++count;
                }
            }
            --depth;
        } else if (tag==9 && root && !depth && i==end) {
            return count;
        } else if (tag!=4) return -1;
    }
    return -1;
}

int banks(const uint8_t *b, size_t n, bank_fn emit) {
    return walk(b,n,emit,0);
}
int virt_banks(const uint8_t *b, size_t n, bank_fn emit) {
    return walk(b,n,emit,1);
}
