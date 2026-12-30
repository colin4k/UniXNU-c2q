// PL011 address belongs exclusively to QEMU virt. Never use on a phone.
#ifndef QEMU_VIRT_ONLY
#error "No hardware UART backend"
#endif
#include "handoff.h"
extern __attribute__((visibility("hidden"))) char _start[], image_end[];
int mmu_probe(struct arena *, uintptr_t, uintptr_t, uint64_t *);
static struct arena ram;
static int invalid;
static void put(char c) {
    volatile uint32_t *uart=(volatile uint32_t *)0x09000000;
    while (uart[6] & 32) {}
    uart[0]=(unsigned char)c;
}
static void print(const char *s) { while (*s) put(*s++); }
static void hex(uint64_t v) {
    for (int i=60;i>=0;i-=4) put("0123456789abcdef"[(v>>i)&15]);
}
static void bank(uint64_t base, uint64_t size) {
#ifdef TEST_HIGH
    const uint64_t limit=0x1c0000000ULL;
#else
    const uint64_t limit=0x70000000;
#endif
    if (base<0x40000000 || base+size>limit || !add_bank(&ram,base,size)) invalid=1;
    print("BANK "); hex(base); put(' '); hex(size); put('\n');
}
void survey(const uint8_t *fdt) {
    print("VIRT ARM64 FDT\n");
    ram.count=ram.index=ram.pool.count=ram.started=invalid=0;
    ram.pool.cursor=ram.pool.end=0;
    if (virt_banks(fdt,8u<<20,0)<=0) { print("INVALID\n"); return; }
    banks(fdt,8u<<20,bank);
#ifdef TEST_SPLIT
    // Model a hole in the actual guest bank. Do not invent guest RAM.
    if (invalid || ram.count!=1 || ram.banks[0].lo!=0x40000000 ||
        ram.banks[0].hi!=0x60000000) return;
    ram.count=0;
    if (!add_bank(&ram,0x40400000,0x1fc00000) ||
        !add_bank(&ram,0x40000000,0x201000)) return;
#endif
#ifdef TEST_HIGH
    // Leave one low test page, then force the RO page and tables above 4 GiB.
    if (invalid || ram.count!=1 || ram.banks[0].hi!=0x1c0000000ULL ||
        !block(&ram.pool,0x40201000,0x180000000ULL-0x40201000)) return;
#endif
    uint64_t a,b;
    if (invalid || !ram.count || ram.banks[0].lo!=0x40000000 ||
        !block(&ram.pool,0x40000000,2u<<20) ||
        !block(&ram.pool,(uintptr_t)_start,(uintptr_t)image_end-(uintptr_t)_start) ||
        !block(&ram.pool,(uintptr_t)fdt,be(fdt+4)) ||
        !reserve_map(&ram.pool,fdt,8u<<20) ||
        !alloc_pages(&ram,1,4096,&a) || !alloc_pages(&ram,2,65536,&b)) {
        print("POOL INVALID\n"); return;
    }
    print("PAGES "); hex(a); put(' '); hex(b); put('\n');
    volatile uint64_t *pages[3]={(void *)a,(void *)b,(void *)(b+4096)};
    for (unsigned pass=0;pass<2;pass++) {
        uint64_t mask=pass ? UINT64_MAX : 0;
        for (unsigned j=0;j<3;j++)
            for (unsigned i=0;i<512;i++)
                pages[j][i]=(uintptr_t)&pages[j][i]^mask;
        __asm__ volatile("dsb sy" ::: "memory");
        for (unsigned j=0;j<3;j++)
            for (unsigned i=0;i<512;i++)
                if (pages[j][i]!=((uintptr_t)&pages[j][i]^mask)) {
                    print("READBACK FAILED\n"); return;
                }
    }
    for (unsigned j=0;j<3;j++)
        for (unsigned i=0;i<512;i++) pages[j][i]=0;
    print("READBACK OK\n");
    uint64_t pc;
    if (!mmu_probe(&ram,a,b,&pc)) { print("MMU INVALID\n"); return; }
#ifdef TEST_XNU_MOVE
    print("XNU MEMMOVE OK\n");
#endif
    const struct args64 *args=(void *)(FIXTURE_BASE+8192);
    print("MACHO pc="); hex(pc); print(" phys="); hex(args->phys); put('\n');
    int result=handoff(pc);
    if (result==2) print("UNIXNU ADT OK\n");
    else if (result!=1) {
        print(result==-1 ? "ARGS REJECTED\n" : "HANDOFF FAILED\n");
        return;
    }
    print("MACHO RETURN OK\nMMU OK\n");
#ifdef TEST_RO
    __asm__ volatile("str xzr, [%0]" :: "r"(0x80001000ULL) : "memory");
#elif defined(TEST_GAP)
    __asm__ volatile("ldr xzr, [%0]" :: "r"(0x80002000ULL) : "memory");
#elif defined(TEST_XN)
    __asm__ volatile("br %0" :: "r"(0x80000000ULL) : "memory");
#endif
    print("VIRT END\n");
}
void report_fault(uint64_t slot, uint64_t esr, uint64_t offset, uint64_t far) {
    print("FAULT slot="); hex(slot);
    print(" esr="); hex(esr);
    print(" offset="); hex(offset);
    print(" far_raw="); hex(far);
    print("\nFAULT END\n");
}
