#ifndef QEMU_VIRT_ONLY
#error "This translation regime is only for the direct QEMU virt test."
#endif
#include "tables.h"
#include "handoff.h"

extern __attribute__((visibility("hidden"))) char _start[], ro_start[], rw_start[], image_end[];
#define RW_VA 0x80000000ULL
#define RO_VA 0x80001000ULL
#define UART  0x09000000ULL
#define COOKIE 0x51c2aa5500ff1122ULL

static int identity(struct tables *t, uintptr_t start, uintptr_t end, enum permission perm) {
    if (end<=start || (start|end)%4096) return 0;
    for (uintptr_t a=start;a<end;a+=4096)
        if (!map_page(t,a,a,perm)) return 0;
    return 1;
}

static uint64_t translate(uintptr_t va) {
    uint64_t par;
    __asm__ volatile("at s1e1r, %1\n isb\n mrs %0, par_el1"
                     : "=r"(par) : "r"(va) : "memory");
    return par;
}

int mmu_probe(struct arena *ram, uintptr_t a, uintptr_t b, uint64_t *pc) {
    uint64_t control, root, features;
    __asm__ volatile("mrs %0, id_aa64mmfr0_el1" : "=r"(features));
    if ((features&15)<2) return 0; // At least 40 PA bits.
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(control));
    if (control & 0x1005) return 0; // Require MMU, D-cache and I-cache off.
    struct tables t;
    if (!alloc_pages(ram,10,4096,&root) ||
        !tables_init(&t,(void *)root,root,10) ||
        !identity(&t,(uintptr_t)_start,(uintptr_t)ro_start,TEXT_RX) ||
        !identity(&t,(uintptr_t)ro_start,(uintptr_t)rw_start,CONST_RO) ||
        !identity(&t,(uintptr_t)rw_start,(uintptr_t)image_end,DATA_RW) ||
        !map_page(&t,UART,UART,DEVICE_RW) ||
        !map_page(&t,a,a,DATA_RW) ||
        !map_page(&t,RW_VA,a,DATA_RW) ||
        !map_page(&t,RO_VA,b,CONST_RO) || !stage(ram,&t,pc)) return 0;

    *(volatile uint64_t *)b=COOKIE;
    // MAIR[0] normal non-cacheable, MAIR[1] Device-nGnRnE. TTBR1 walks disabled.
    const uint64_t tcr=25ULL | (3ULL<<12) | (16ULL<<16) | (1ULL<<23) | (2ULL<<30) | (2ULL<<32);
    __asm__ volatile(
        "dsb sy\n ic iallu\n dsb sy\n isb\n msr mair_el1,%0\n msr tcr_el1,%1\n msr ttbr0_el1,%2\n"
        "isb\n tlbi vmalle1\n dsb sy\n isb\n msr sctlr_el1,%3\n isb"
        :: "r"(0x44ULL), "r"(tcr), "r"(root), "r"(control|1ULL) : "memory");
    const uint64_t page_or_fault=0x000ffffffffff001ULL;
    if ((translate(RW_VA)&page_or_fault)!=a || (translate(RO_VA)&page_or_fault)!=b ||
        !(translate(RO_VA+4096)&1) || *(volatile uint64_t *)RO_VA!=COOKIE) return 0;
    *(volatile uint64_t *)RW_VA=~COOKIE;
    __asm__ volatile("dsb sy" ::: "memory");
    if (*(volatile uint64_t *)a!=~COOKIE) return 0;
    *(volatile uint64_t *)RW_VA=0;
    return 1;
}
