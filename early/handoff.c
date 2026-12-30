#include "handoff.h"
#ifndef QEMU_VIRT_ONLY
#error "Only for trusted embedded QEMU test code"
#endif

extern __attribute__((visibility("hidden"))) const uint8_t fixture_start[], fixture_end[];
#ifdef UPSTREAM_ADT
extern __attribute__((visibility("hidden"))) const uint8_t adt_start[], adt_end[];
#define WINDOW 28672
#else
#define WINDOW 12288
struct node {
    uint32_t props, children;
    char key[32];
    uint32_t length;
};
_Static_assert(sizeof(struct node)==44,"ADT header");

static void named(struct node *p, const char *s, unsigned length, unsigned children) {
    p->props=1;
    p->children=children;
    p->key[0]='n'; p->key[1]='a'; p->key[2]='m'; p->key[3]='e';
    p->length=length;
    char *value=(char *)(p+1);
    for (unsigned i=0;i<length;i++) value[i]=s[i];
}

#endif

int stage(struct arena *ram, struct tables *t, uint64_t *pc) {
    struct image im;
    uint64_t pa;
    if (!parse_image(fixture_start,(uintptr_t)fixture_end-(uintptr_t)fixture_start,&im)
        || !alloc_pages(ram,WINDOW/4096,4096,&pa)) return 0;
    uint8_t *mem=(void *)pa;
    for (unsigned i=0;i<WINDOW;i++) mem[i]=0;
    for (unsigned i=0;i<2;i++) {
        const struct segment *s=&im.seg[i];
        for (unsigned j=0;j<s->bytes;j++) mem[i*4096+j]=fixture_start[s->offset+j];
        if (!map_page(t,s->va,pa+i*4096,s->prot==5?TEXT_RX:DATA_RW)) return 0;
    }
    for (unsigned i=8192;i<WINDOW;i+=4096)
        if (!map_page(t,FIXTURE_BASE+i,pa+i,CONST_RO)) return 0;
    struct args64 *args=(void *)(mem+8192);
    args->revision=2;
    args->version=2;
    args->virt=FIXTURE_BASE;
    args->phys=pa;
    args->size=WINDOW;
    args->top=pa+args->size;
#ifdef UPSTREAM_ADT
    size_t bytes=(uintptr_t)adt_end-(uintptr_t)adt_start;
    if (!bytes || bytes>WINDOW-12288) return 0;
    args->tree=FIXTURE_BASE+12288;
    args->tree_bytes=bytes;
#ifdef TEST_XNU_MOVE
    extern void *xnu_move(void *, const void *, size_t);
    if (xnu_move(mem+12288,adt_start,bytes)!=mem+12288) return 0;
    for (size_t i=0;i<bytes;i++) if (mem[12288+i]!=adt_start[i]) return 0;
#else
    for (size_t i=0;i<bytes;i++) mem[12288+i]=adt_start[i];
#endif
#else
    args->tree=FIXTURE_BASE+8192+2048;
    args->tree_bytes=108;
#ifdef TEST_BADARGS
    args->tree_bytes--;
#endif
    named((void *)(mem+8192+2048),"device-tree",12,1);
    named((void *)(mem+8192+2048+56),"chosen",7,0);
#endif
    args->command[0]='-'; args->command[1]='v';
    for (unsigned i=0;i<ram->count;i++) args->actual+=ram->banks[i].hi-ram->banks[i].lo;
    *pc=im.entry;
    return 1;
}

// Test-only AAPCS64 call. The fixture returns on the existing EL1 stack.
int handoff(uint64_t pc) {
    typedef uint64_t (*entry_fn)(const struct args64 *);
    const struct args64 *args=(void *)(FIXTURE_BASE+8192);
    uint64_t status=((entry_fn)pc)(args);
    uint64_t marker=*(volatile uint64_t *)(FIXTURE_BASE+4096+8);
    if (status==0xbad && !marker) return -1;
#ifdef UPSTREAM_ADT
    return status==0xad7 && marker==0x8250 ? 2 : 0;
#else
    return status==0xc2 && marker==0x8250;
#endif
}
