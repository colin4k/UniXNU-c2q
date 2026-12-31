static void enter_object(vm_object_t o)
{
    require_vm(__builtin_arm_rsr64("daif") & 0x80);
    require_vm(o && o->internal && o->alive && !o->pager && !o->vo_ledger_tag);
    require_vm(o->purgable == VM_PURGABLE_DENY && !o->all_reusable);
    require_vm(!held_object && !held_bucket);
    held_object = o;
}

static void leave_object(void)
{
    require_vm(held_object && !held_bucket);
    held_object = NULL;
}

vm_page_t resident_lookup(vm_object_t o, vm_object_offset_t off)
{
    enter_object(o);
    vm_page_t m = vm_page_lookup(o,off);
    if (m) {
        require_vm(m->vmp_tabled && m->vmp_hashed && VM_PAGE_OBJECT(m) == o);
        require_vm(m->vmp_offset == off && o->memq_hint == m);
    }
    leave_object();
    return m;
}

void resident_insert(vm_object_t o, vm_page_t m, vm_object_offset_t off)
{
    resident_index(m);
    require_vm(m->vmp_q_state == VM_PAGE_NOT_ON_Q && !m->vmp_hashed && !m->vmp_next_m);
    unsigned before = o->resident_page_count, total = vm_page_internal_count;
    enter_object(o);
    vm_page_insert(m,o,off);
    leave_object();
    require_vm(o->resident_page_count == before+1 && vm_page_internal_count == total+1);
    require_vm(resident_lookup(o,off) == m);
}

void resident_remove(vm_object_t o, vm_page_t m)
{
    vm_object_offset_t off = m->vmp_offset;
    require_vm(resident_lookup(o,off) == m);
    unsigned before = o->resident_page_count, total = vm_page_internal_count;
    enter_object(o);
    vm_page_remove(m,TRUE);
    leave_object();
    require_vm(o->resident_page_count+1 == before && vm_page_internal_count+1 == total);
    require_vm(!m->vmp_hashed && !m->vmp_next_m && !resident_lookup(o,off));
    resident_index(m);
    if (!o->resident_page_count)
        require_vm(!o->memq_hint && vm_page_queue_empty(&o->memq));
}

// All offsets differ by a multiple of the bucket count. The aligned second
// object has a distinct key for offset zero even though its bucket matches.
static unsigned chain_length(unsigned bucket, vm_page_t *live)
{
    uint32_t expected = 0, seen = 0;
    for (unsigned i=0;i<HASH_PAGES;i++) {
        if (live[i]) expected |= 1u << (live[i]-vm_pages);
    }
    for (unsigned j=0;j<vm_page_bucket_count;j++) {
        vm_page_packed_t p = vm_page_buckets[j].page_list;
        if (j != bucket) require_vm(!p);
        while (p) {
            vm_page_t m = (vm_page_t)VM_PAGE_UNPACK_PTR(p);
            require_vm(m >= vm_pages && m < vm_pages+32);
            unsigned bit = 1u << (m-vm_pages);
            require_vm(!(seen & bit) && (expected & bit));
            require_vm(vm_page_hash(VM_PAGE_OBJECT(m),m->vmp_offset) == bucket);
            seen |= bit;
            p = m->vmp_next_m;
        }
    }
    require_vm(seen == expected && vm_page_internal_count == __builtin_popcount(seen));
    return vm_page_internal_count;
}

void exercise_hash(vm_object_t a, vm_object_t b, volatile uint64_t *io)
{
    vm_page_t live[HASH_PAGES] = {0};
    uintptr_t stride = vm_page_bucket_count*PAGE_SIZE;
    unsigned bucket = vm_page_hash(a,0);
    require_vm(HASH_PAGES == 13 && bucket == vm_page_hash(b,0) && a != b);
    for (unsigned i=0;i<HASH_PAGES;i++) {
        uintptr_t pa = io[i];
        require_vm(pa >= FIRST_FRAME && pa < ARENA_END && !(pa & 4095));
        live[i] = &vm_pages[(pa-FIRST_FRAME)/4096];
        resident_insert(i == 12 ? b : a,live[i],i == 12 ? 0 : i*stride);
        require_vm(chain_length(bucket,live) == i+1);
    }
    // Clear the fast hint for each search. Require actual bucket locks
    // for both hits and misses above XNU's ten-page list threshold.
    unsigned visits = bucket_visits;
    for (unsigned i=0;i<12;i++) {
        a->memq_hint = NULL;
        require_vm(resident_lookup(a,i*stride) == live[i]);
    }
    require_vm(!resident_lookup(a,12*stride));
    unsigned slow = bucket_visits-visits;
    require_vm(slow == 13);
    require_vm(resident_lookup(b,0) == live[12]);
    // Remove a middle node and the tail, crossing the threshold.
    const unsigned order[] = {5,0,12,11,1,10,2,9,3,8,4,7,6};
    unsigned fast = 0;
    for (unsigned k=0;k<HASH_PAGES;k++) {
        unsigned i = order[k];
        resident_remove(i == 12 ? b : a,live[i]);
        live[i] = NULL;
        require_vm(chain_length(bucket,live) == HASH_PAGES-1-k);
        if (k == 1) {
            require_vm(resident_lookup(b,0) == live[12] && !resident_lookup(a,0));
            visits = bucket_visits;
            for (unsigned j=0;j<12;j++) if (live[j]) {
                a->memq_hint = NULL;
                require_vm(resident_lookup(a,j*stride) == live[j]);
                ++fast;
            }
            require_vm(visits == bucket_visits);
        }
    }
    io[0] = HASH_PAGES;
    io[1] = slow;
    io[2] = fast;
    io[3] = vm_page_internal_count;
}
