// The XNU array has contiguous ARM64 page numbers, starting after the two
// stolen metadata pages. Verify the actual packed links, not just totals.
static unsigned resident_index(vm_page_t m)
{
    uintptr_t delta = (uintptr_t)m-(uintptr_t)vm_pages;
    require_vm(delta < vm_pages_count*sizeof(*m) && !(delta % sizeof(*m)));
    unsigned i = delta/sizeof(*m);
    require_vm(VM_PAGE_GET_PHYS_PAGE(m) == (FIRST_FRAME >> 12)+i);
    require_vm(VM_PAGE_PACK_PTR(m) == (VM_PAGE_PACKED_FROM_ARRAY | i));
    require_vm((vm_page_t)VM_PAGE_UNPACK_PTR(VM_PAGE_PACK_PTR(m)) == m);
    require_vm(m->vmp_busy && m->vmp_offset == (vm_object_offset_t)-1);
    require_vm(!m->vmp_tabled && !m->vmp_object && !m->vmp_dirty);
    return i;
}

static void account(vm_page_t m, unsigned state, uint32_t *seen)
{
    uint32_t bit = 1u << resident_index(m);
    require_vm(!(*seen & bit) && m->vmp_q_state == state);
    *seen |= bit;
}

static unsigned audit_queue(vm_page_queue_t q, unsigned color, bool low, uint32_t *seen)
{
    uintptr_t prev = (uintptr_t)q;
    unsigned count = 0;
    for (uintptr_t p = vm_page_queue_first(q); p != (uintptr_t)q;) {
        vm_page_t m = (vm_page_t)p;
        account(m,low ? VM_PAGE_ON_FREE_LOPAGE_Q : VM_PAGE_ON_FREE_Q,seen);
        require_vm(vm_page_queue_prev(&m->vmp_pageq) == prev);
        require_vm(m->vmp_lopage == low && (low || VM_PAGE_GET_COLOR(m) == color));
        prev = p;
        p = vm_page_queue_next(&m->vmp_pageq);
        ++count;
    }
    require_vm(vm_page_queue_last(q) == prev);
    return count;
}

static unsigned audit_resident(uint32_t available)
{
    uint32_t seen = 0;
    unsigned total = 0;
    require_vm(!free_lock && !preempt_level);
    for (unsigned i=0;i<MAX_COLORS;i++) total += audit_queue(&vm_page_queue_free[i].qhead,i,false,&seen);
    require_vm(total == vm_page_free_count);
    unsigned low = audit_queue(&vm_lopage_queue_free,0,true,&seen);
    require_vm(low == vm_lopage_free_count);
    for (vm_page_t m=local_free_pages;m;m=m->vmp_snext) {
        account(m,VM_PAGE_ON_FREE_LOCAL_Q,&seen);
        ++total;
    }
    require_vm(seen == available);
    for (unsigned i=0;i<vm_pages_count;i++) {
        if (!(seen & (1u << i))) require_vm(vm_pages[i].vmp_q_state == VM_PAGE_NOT_ON_Q);
    }
    return total;
}

static void boot_resident(unsigned low)
{
    require_vm(!vm_pages && PAGE_SIZE == 4096 && (low == 0 || low == 4));
    first_avail = ARENA_START;
    avail_end = ARENA_END;
    max_mem = avail_end-first_avail;
    vm_lopage_free_limit = low;
    vm_himemory_mode = low != 0;
    // A one-page reserve lets vm_page_grab return NULL instead of sleeping
    // once all ordinary pages have been taken by a non-privileged thread.
    vm_page_free_reserved = 1;
    require_vm(pmap_free_pages() == 34 && pmap_free_pages_span() == 34);
    __builtin_memset((void *)(kva_bias+ARENA_START),0xa5,2*4096);
    vm_offset_t start, end;
    vm_page_bootstrap(&start,&end);
    require_vm(start == kva_bias+FIRST_FRAME && end == kva_bias+ARENA_END);
    require_vm(stolen_maps == 2 && vm_page_stolen_count == 2 && vm_page_wire_count == 2);
    require_vm(vm_page_wire_count_initial == 2 && vm_page_bucket_count == 64);
    require_vm(vm_page_bucket_lock_count == 4 && vm_page_hash_mask == 63);
    for (unsigned i=0;i<vm_page_bucket_count;i++)
        require_vm(vm_page_buckets[i].page_list == VM_PAGE_PACK_PTR(VM_PAGE_NULL));
    require_vm(vm_pages_count == 32 && vm_page_pages == 32 && vm_colors == 32);
    require_vm(vm_first_phys_ppnum == FIRST_FRAME/4096 && !vm_delayed_count);
    require_vm(vm_page_array_ending_addr == vm_pages+32 && vm_lopage_free_count == low);
    require_vm(!pmap_free_pages() && !pmap_free_pages_span() && first_avail == avail_end);
    ppnum_t sentinel = 123;
    require_vm(!pmap_next_page(&sentinel) && sentinel == 123);
    require_vm(audit_resident(~0u) == 32-low);
    for (unsigned i=0;i<32;i++) require_vm(vm_pages[i].vmp_lopage == (i < low));
}

static uintptr_t resident_take(void)
{
    vm_page_t m = vm_page_grab();
    if (!m) return 0;
    resident_index(m);
    require_vm(!m->vmp_lopage && m->vmp_q_state == VM_PAGE_NOT_ON_Q);
    return (uintptr_t)VM_PAGE_GET_PHYS_PAGE(m) << 12;
}

static void resident_put(uintptr_t pa)
{
    require_vm(pa >= FIRST_FRAME && pa < ARENA_END && !(pa & 4095));
    vm_page_t m = &vm_pages[(pa-FIRST_FRAME)/4096];
    resident_index(m);
    require_vm(m->vmp_q_state == VM_PAGE_NOT_ON_Q);
    vm_page_release(m,FALSE);
    require_vm(m->vmp_q_state == VM_PAGE_ON_FREE_Q);
}

static void probe_exhaust(uint64_t *record)
{
    uint32_t available = ~0u;
    unsigned n = 32-vm_lopage_free_count;
    uintptr_t pages[32];
    for (unsigned i=0;i<n;i++) {
        uintptr_t pa = resident_take();
        require_vm(pa >= FIRST_FRAME && pa < ARENA_END);
        uint32_t bit = 1u << ((pa-FIRST_FRAME)/4096);
        require_vm(available & bit);
        pages[i] = pa;
        available &= ~bit;
        require_vm(audit_resident(available) == n-i-1);
        // XNU refills the local list in a batch, keeping one global reserve.
        if (!i) require_vm(vm_page_free_count == 1 && local_free_pages);
    }
    require_vm(!resident_take() && !local_free_pages && !vm_page_free_count);
    record[23] = !vm_page_free_count;
    for (unsigned i=n;i;i--) {
        resident_put(pages[i-1]);
        available |= 1u << ((pages[i-1]-FIRST_FRAME)/4096);
        require_vm(audit_resident(available) == n-i+1);
    }
    require_vm(available == ~0u);
    record[16] = vm_page_stolen_count;
    record[17] = vm_page_bucket_count;
    record[18] = vm_pages_count;
    record[19] = vm_page_free_count;
    record[20] = vm_lopage_free_count;
    record[21] = grab_count;
    record[22] = release_stats.vm_page_pages_freed;
    record[24] = vm_page_wire_count_initial;
}

// The caller and this unit use separate translation aliases of the same RAM.
uintptr_t resident_dispatch(unsigned op, uintptr_t arg, uintptr_t bias)
{
    require_vm((uintptr_t)&vm_pages >= bias+0x40000000UL && (uintptr_t)&vm_pages < bias+ARENA_START);
    kva_bias = bias;
    switch (op) {
    case RES_BOOT: boot_resident(arg); break;
    case RES_EXHAUST: probe_exhaust((uint64_t *)arg); break;
    case RES_TAKE: return resident_take();
    case RES_PUT: resident_put(arg); break;
    case RES_AUDIT: return audit_resident(arg);
    case RES_FINISH:
        require_vm(grab_count == release_stats.vm_page_pages_freed);
        // With one refill the global queue holds the reserve and every
        // returned frame. The stack cases refill again with two table pages
        // and, in the kernel-worker cases, eight more task pages held.
        require_vm(grab_count < 31 || grab_count == 34 || grab_count == 42 || grab_count == 43);
        require_vm(vm_page_free_count == (grab_count < 31 ? 1+grab_count : grab_count == 34 ? 7 : 23));
        require_vm(local_free_pages != NULL);
        return grab_count;
    default: resident_failed();
    }
    return 0;
}
