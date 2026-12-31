// Single-core virt, IRQs masked. Reserve a private scratch arena beyond the
// linked image, using the identity alias for page-table and frame access.
// The scenario selects bitmap or resident frames and direct or XNU leaf updates.
#define PROBE_PAGE 4096UL
#define PROBE_PA 0x40200000UL
#define PROBE_VA 0xfffffff100000000UL
#define PROBE_MASK 0x0000fffffffff000UL
#define PROBE_COUNT 32
#define PROBE_WINDOW 64
static struct zone_page_metadata frames;
static struct zone_stats frame_stats;
static volatile uint64_t *root_slot, *leaves;
static uintptr_t table_pa, leaf_pa;
static uint32_t mapped;
static bool resident_frames, native_pmap;
static unsigned installs, removals, guard_checks, probe_samples;
static unsigned char extent[PROBE_WINDOW];
static unsigned abort_count;
extern unsigned probe_read_fault(uintptr_t);
extern unsigned probe_write_fault(uintptr_t);

static uint64_t probe_at(uintptr_t va, bool write)
{
    if (write) __asm__ volatile("at s1e1w, %0" :: "r"(va) : "memory");
    else __asm__ volatile("at s1e1r, %0" :: "r"(va) : "memory");
    uint64_t par;
    __asm__ volatile("isb; mrs %0, par_el1" : "=r"(par) :: "memory");
    return par;
}

static void probe_translation(uintptr_t va, uintptr_t pa, bool write)
{
    uint64_t par = probe_at(va,write);
    check(!(par & 1) && (par & PROBE_MASK) == pa);
}

static unsigned probe_fault(uintptr_t va, bool write, unsigned expected)
{
    uint64_t par = probe_at(va,write);
    unsigned status = (par >> 1) & 63;
    check((par & 1) && status == expected);
    return status;
}

static void probe_sync(void)
{
    // This CPU owns the entire test address space, including both aliases.
    __asm__ volatile("dsb ishst; tlbi vmalle1is; dsb ish; isb" ::: "memory");
}

static uintptr_t take_frame(void)
{
    if (!frames.zm_bitmap) return 0;
    unsigned i;
    if (resident_frames) {
        // In this mode only XNU selects frames. The bitmap audits ownership.
        uintptr_t frame = resident_call(RES_TAKE,0);
        check(frame-PROBE_PA < PROBE_COUNT*PROBE_PAGE && !(frame % PROBE_PAGE));
        i = (frame-PROBE_PA)/PROBE_PAGE;
        check(zone_meta_is_free(&frames,i));
        frames.zm_bitmap &= ~(1u << i);
        resident_call(RES_AUDIT,frames.zm_bitmap);
    } else {
        i = zone_meta_find_and_clear_bit(NULL,&frame_stats,&frames,Z_NOWAIT);
    }
    check(i < PROBE_COUNT && !zone_meta_is_free(&frames,i));
    uintptr_t pa = PROBE_PA + i*PROBE_PAGE;
    __builtin_memset((void *)pa,0,PROBE_PAGE);
    return pa;
}

static bool frame_available_for_use(uintptr_t pa)
{
    if (pa-PROBE_PA >= PROBE_COUNT*PROBE_PAGE || pa % PROBE_PAGE ||
        pa == table_pa || pa == leaf_pa) return false;
    unsigned i = (pa-PROBE_PA)/PROBE_PAGE;
    return !zone_meta_is_free(&frames,i) && !(mapped & (1u << i));
}

static bool put_frame(uintptr_t pa)
{
    if (!frame_available_for_use(pa)) return false;
    if (!zone_meta_mark_free(&frames,(pa-PROBE_PA)/PROBE_PAGE)) return false;
    if (resident_frames) {
        resident_call(RES_PUT,pa);
        resident_call(RES_AUDIT,frames.zm_bitmap);
    }
    return true;
}

static void probe_init(void)
{
    uint64_t tcr = __builtin_arm_rsr64("tcr_el1");
    check((__builtin_arm_rsr64("sctlr_el1") & 1) && !ml_get_interrupts_enabled());
    check(((tcr >> 16) & 63) == 26 && ((tcr >> 30) & 3) == 2);
    check((__builtin_arm_rsr64("mair_el1") & 255) == 255);
    uintptr_t root = __builtin_arm_rsr64("ttbr1_el1") & PROBE_MASK;
    check(root == 0x40011000);
    root_slot = (volatile uint64_t *)root + ((PROBE_VA >> 30) & 255);
    check(!*root_slot);
    probe_fault(PROBE_VA,false,5); // missing L1
    for (unsigned i=0;i<PROBE_COUNT;i++) {
        uintptr_t pa = PROBE_PA + i*PROBE_PAGE;
        probe_translation(pa,pa,true);
    }
    frames.zm_inline_bitmap = 1;
    frames.zm_chunk_len = 1;
    frame_stats.zs_alloc_rr = PROBE_COUNT-1;
    zone_meta_bits_init_inline(&frames,PROBE_COUNT);
    table_pa = take_frame();
    leaf_pa = take_frame();
    check(table_pa && leaf_pa && table_pa != leaf_pa);
    leaves = (volatile uint64_t *)leaf_pa;
    ((volatile uint64_t *)table_pa)[0] = leaf_pa | 3;
    __asm__ volatile("dsb ishst" ::: "memory");
    *root_slot = table_pa | 3;
    probe_sync();
    probe_fault(PROBE_VA,false,7); // missing L3
    if (native_pmap) pm_call(PM_INIT,PROBE_VA,PROBE_PA);
}

static bool probe_map(unsigned page, uintptr_t pa, bool ro)
{
    if (page >= PROBE_WINDOW || leaves[page] || !frame_available_for_use(pa)) return false;
    uintptr_t va = PROBE_VA + page*PROBE_PAGE;
    mapped |= 1u << ((pa-PROBE_PA)/PROBE_PAGE);
    // Match the bootstrap memory type and shareability. No EL0 or execution.
    if (native_pmap) {
        pm_call(ro ? PM_RO : PM_RW,va,pa);
    } else {
        leaves[page] = pa | 0x603 | (3UL << 53) | (ro ? 0x80 : 0);
        probe_sync();
    }
    probe_translation(va,pa,false);
    if (!ro) probe_translation(va,pa,true);
    ++installs;
    return true;
}

static uintptr_t probe_unmap(unsigned page)
{
    if (page >= PROBE_WINDOW || !leaves[page]) return 0;
    uintptr_t pa = leaves[page] & PROBE_MASK;
    if (native_pmap) {
        pm_call(PM_REMOVE,PROBE_VA+page*PROBE_PAGE,1);
    } else {
        leaves[page] = 0;
        probe_sync();
    }
    probe_fault(PROBE_VA + page*PROBE_PAGE,false,7);
    check(probe_read_fault(PROBE_VA + page*PROBE_PAGE) == 7);
    ++abort_count;
    mapped &= ~(1u << ((pa-PROBE_PA)/PROBE_PAGE));
    ++removals;
    return pa;
}

static void probe_pages(void)
{
    uintptr_t held[PROBE_COUNT];
    unsigned count = 0;
    while (count < PROBE_COUNT && (held[count] = take_frame())) ++count;
    check(count == PROBE_COUNT-2 && !take_frame());
    uintptr_t a = held[0], b = held[1];
    check(!put_frame(table_pa) && !probe_map(0,leaf_pa,false));
    check(!probe_map(PROBE_WINDOW,a,false) && !probe_map(0,a+1,false));
    check(probe_map(0,a,false) && !probe_map(0,b,false));
    check(!probe_map(1,a,false) && !put_frame(a));
    volatile uint64_t *alias = (volatile uint64_t *)PROBE_VA;
    *alias = 0x12345678;
    check(*(volatile uint64_t *)a == *alias);
    check(probe_unmap(0) == a && !probe_unmap(0));
    *(volatile uint64_t *)b = 0x87654321;
    check(probe_map(0,b,true) && *alias == 0x87654321);
    results[16] = count;
    results[17] = probe_fault(PROBE_VA,true,15); // L3 permission
    check(probe_write_fault(PROBE_VA) == (64|15) && *alias == 0x87654321);
    ++abort_count;
    check(probe_unmap(0) == b && put_frame(a) && !put_frame(a));
    check(!probe_map(0,a,false));
    uintptr_t reused = take_frame();
    check(reused == a);
    check(probe_map(0,a,false) && !*alias);
    check(probe_unmap(0) == a);
    results[18] = reused == a && !*(volatile uint64_t *)reused;
    for (unsigned i=0;i<count;i++) check(put_frame(held[i]));
}

// First fit in a small VA window. Adjacent extents share an unmapped guard.
// Publish the length only after every translation has been installed.
static void probe_guards(unsigned start, unsigned n)
{
    probe_fault(PROBE_VA+(start-1)*PROBE_PAGE,false,7);
    probe_fault(PROBE_VA+(start+n)*PROBE_PAGE,true,7);
    check(probe_read_fault(PROBE_VA+start*PROBE_PAGE-8) == 7);
    check(probe_write_fault(PROBE_VA+(start+n)*PROBE_PAGE) == (64|7));
    guard_checks += 2;
    abort_count += 2;
}

static void *probe_alloc(size_t bytes)
{
    if (!bytes || bytes > (PROBE_WINDOW-2)*PROBE_PAGE) return NULL;
    unsigned n = (bytes+PROBE_PAGE-1)/PROBE_PAGE;
    for (unsigned start=1;start+n<PROBE_WINDOW;start++) {
        unsigned j = 0;
        while (j <= n+1 && !leaves[start-1+j]) ++j;
        if (j != n+2) continue;
        for (j=0;j<n;j++) {
            uintptr_t pa = take_frame();
            if (!pa) {
                while (j) check(put_frame(probe_unmap(start+--j)));
                return NULL;
            }
            check(probe_map(start+j,pa,false));
        }
        extent[start] = n;
        probe_guards(start,n);
        return (void *)(PROBE_VA+start*PROBE_PAGE);
    }
    return NULL;
}

static bool probe_free(void *ptr)
{
    uintptr_t delta = (uintptr_t)ptr-PROBE_VA;
    if (delta >= PROBE_WINDOW*PROBE_PAGE || delta % PROBE_PAGE) return false;
    unsigned start = delta/PROBE_PAGE, n = extent[start];
    if (!n) return false;
    probe_guards(start,n);
    for (unsigned j=0;j<n;j++) check(put_frame(probe_unmap(start+j)));
    extent[start] = 0;
    return true;
}

static void probe_heap(void)
{
    uintptr_t held[PROBE_COUNT-3];
    for (unsigned i=0;i<PROBE_COUNT-3;i++) {
        held[i] = take_frame();
        check(held[i] != 0);
    }
    uint32_t before = frames.zm_bitmap;
    check(!probe_alloc(PROBE_PAGE+1) && frames.zm_bitmap == before && !mapped);
    check(installs == 1 && removals == 1);
    results[16] = removals;
    // Force the next three-page extent to span discontiguous physical pages.
    check(put_frame(held[1]) && put_frame(held[3]));
    unsigned char *a = probe_alloc(3*PROBE_PAGE);
    check(a && (leaves[2]&PROBE_MASK) != (leaves[1]&PROBE_MASK)+PROBE_PAGE);
    for (unsigned i=0;i<PROBE_COUNT-3;i++)
        if (i != 1 && i != 3) check(put_frame(held[i]));
    void *b = probe_alloc(1);
    void *c = probe_alloc(PROBE_PAGE+1);
    check(b && c && !probe_alloc(0) && !probe_alloc((size_t)-1));
    volatile unsigned char *p = a;
    for (unsigned i=0;i<3*PROBE_PAGE;i++) p[i] = (i/PROBE_PAGE)+1;
    for (unsigned i=0;i<3;i++) {
        volatile unsigned char *q = (void *)(leaves[i+1]&PROBE_MASK);
        check(*q == i+1 && q[PROBE_PAGE-1] == i+1);
    }
    results[17] = extent[1];
    check(!probe_free(a+1) && !probe_free(a+PROBE_PAGE));
    check(probe_free(a) && !probe_free(a));
    void *d = probe_alloc(2*PROBE_PAGE);
    check(d == a);
    for (unsigned i=0;i<2*PROBE_PAGE;i++) check(!p[i]);
    results[18] = extent[1];
    check(probe_free(b) && probe_free(c) && probe_free(d));
}

static void probe_stack(void *base, uintptr_t regs)
{
    uintptr_t sp;
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    check((uintptr_t)base-PROBE_VA < PROBE_WINDOW*PROBE_PAGE);
    unsigned start = ((uintptr_t)base-PROBE_VA)/PROBE_PAGE;
    check(start < PROBE_WINDOW && extent[start] == 2);
    check(sp >= (uintptr_t)base && sp <= regs && regs < (uintptr_t)base+2*PROBE_PAGE);
    probe_translation(sp,leaves[(sp-PROBE_VA)/PROBE_PAGE]&PROBE_MASK,true);
    ++probe_samples;
}

static void probe_permissions(void)
{
    uintptr_t a = take_frame(), b = take_frame();
    volatile uint64_t *alias = (void *)PROBE_VA;
    pm_call(PM_RW,PROBE_VA,a);
    *alias = 0x87654321;
    check(*(volatile uint64_t *)a == 0x87654321);
    pm_call(PM_RO,PROBE_VA,a);
    probe_translation(PROBE_VA,a,false);
    results[18] = probe_fault(PROBE_VA,true,15);
    check(probe_write_fault(PROBE_VA) == (64|15) && *alias == 0x87654321);
    ++abort_count;
    pm_call(PM_RW,PROBE_VA,a);
    *alias = 0x1234;
    *(volatile uint64_t *)b = 0x5678;
    // Same VA, new PA. XNU must remove the old PV before replacing it.
    pm_call(PM_RW,PROBE_VA,b);
    probe_translation(PROBE_VA,b,true);
    check(*alias == 0x5678 && *(volatile uint64_t *)a == 0x1234);
    pm_call(PM_REMOVE,PROBE_VA,1);
    check(probe_read_fault(PROBE_VA) == 7);
    pm_call(PM_REMOVE,PROBE_VA,1); // no new invalidation
    ++abort_count;
    check(put_frame(a) && put_frame(b));
}

static void probe_aliases(void)
{
    uintptr_t a = take_frame(), b = take_frame(), c = take_frame();
    uintptr_t va = PROBE_VA+PROBE_PAGE;
    volatile uint64_t *rw = (void *)PROBE_VA, *ro = (void *)va;
    pm_call(PM_RW,PROBE_VA,a);
    pm_call(PM_RO,va,a);
    pm_call(PM_RW,va+2*PROBE_PAGE,b);
    pm_call(PM_RW,va+3*PROBE_PAGE,c);
    *rw = 0xa55a;
    check(*ro == 0xa55a && probe_write_fault(va) == (64|15));
    ++abort_count;
    pm_call(PM_REMOVE,PROBE_VA,1);
    check(probe_read_fault(PROBE_VA) == 7 && *ro == 0xa55a);
    ++abort_count;
    probe_translation(va,a,false);
    probe_fault(va+PROBE_PAGE,false,7);
    // A single remove spans three live translations and one gap.
    pm_call(PM_REMOVE,va,4);
    for (unsigned i=0;i<4;i++) {
        check(probe_read_fault(va+i*PROBE_PAGE) == 7);
        ++abort_count;
    }
    check(put_frame(a) && put_frame(b) && put_frame(c));
}

static void probe_finish(void)
{
    check(!mapped && installs == removals);
    for (unsigned i=0;i<PROBE_WINDOW;i++) check(!leaves[i] && !extent[i]);
    check(*root_slot == (table_pa|3));
    struct pm_counts counts;
    if (native_pmap) pm_call(PM_FINISH,(uintptr_t)&counts,0);
    *root_slot = 0;
    probe_sync();
    results[23] = probe_fault(PROBE_VA,false,5);
    uintptr_t l2 = table_pa, l3 = leaf_pa;
    table_pa = leaf_pa = 0;
    check(put_frame(l3) && put_frame(l2) && frames.zm_bitmap == 0xffffffffu);
    if (resident_frames) {
        results[16] = resident_call(RES_AUDIT,frames.zm_bitmap);
        results[17] = resident_call(RES_FINISH,0);
    }
    results[19] = installs;
    results[20] = removals;
    results[21] = guard_checks;
    results[22] = frames.zm_bitmap;
    results[24] = abort_count;
    if (native_pmap) {
        if (installs) {
            check(counts.enters == installs && counts.flushes == removals);
            check(counts.pages == removals && !counts.nodes);
        } else {
            if (counts.nodes) results[18] = counts.nodes;
            results[19] = counts.enters;
            results[20] = counts.flushes;
            results[21] = counts.pages;
        }
    }
}
