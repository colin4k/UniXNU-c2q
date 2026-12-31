static void setup_pages(void)
{
    uintptr_t index = zone_pva_from_addr(backing[0]).packed_address;
    zone_info.zi_meta_base = (void *)((uintptr_t)metadata-index*sizeof(*metadata));
    for (unsigned i=0;i<COPIES;i++) {
        zone_t z = &registrations[i];
        struct zone_page_metadata *m = &metadata[i];
        unsigned n = z->z_elems_free;
        boot_check(n && n <= 128 && n == 4096/zone_elem_outer_size(z));
        boot_check(zone_meta_from_addr(backing[i]) == m && zone_meta_to_addr(m) == backing[i]);
        z->z_chunk_pages = z->z_wired_empty = 1;
        z->z_chunk_elems = z->z_elems_avail = z->z_elems_free_min = n;
        z->z_quo_magic = Z_MAGIC_QUO(z->z_elem_size);
        z->z_stats = &stats[i];
        m->zm_chunk_len = 1;
        m->zm_index = i;
        if (n <= 32) {
            m->zm_inline_bitmap = 1;
            zone_meta_bits_init_inline(m,n);
        } else {
            m->zm_bitmap = 2*i | ((uint32_t)(n > 64) << ZBA_ORDER_SHIFT);
            zone_meta_bits_merge(m,0,n);
        }
        zone_meta_queue_push(z,&z->z_pageq_empty,m);
    }
}

static void audit_zone(zone_t z)
{
    unsigned i = z-registrations;
    struct zone_page_metadata *m = &metadata[i];
    unsigned available = z->z_elems_avail, free = 0;
    for (unsigned j=0;j<available;j++) free += zone_meta_is_free(m,j);
    boot_check(!held_zone && free == z->z_elems_free);
    boot_check(m->zm_alloc_size == (available-free)*zone_elem_outer_size(z));
    boot_check(z->z_wired_empty == (free == available));
    zone_pva_t *head = free == available ? &z->z_pageq_empty :
                       free ? &z->z_pageq_partial : &z->z_pageq_full;
    boot_check(zone_pva_is_equal(*head,zone_pva_from_meta(m)));
    boot_check(zone_pva_is_equal(m->zm_page_prev,zone_queue_encode(head)));
    boot_check(zone_pva_is_null(m->zm_page_next));
    boot_check(zone_pva_is_null(z->z_pageq_empty) == (free != available));
    boot_check(zone_pva_is_null(z->z_pageq_partial) == (!free || free == available));
    boot_check(zone_pva_is_null(z->z_pageq_full) == !!free);
}

static void *take_element(zone_t z, zalloc_flags_t flags)
{
    unsigned i = z-registrations;
    boot_check(i < COPIES);
    struct kalloc_result r = zalloc_item(z,&stats[i],flags);
    audit_zone(z);
    if (!r.addr) {
        boot_check(!z->z_elems_free && (flags & Z_NOWAIT) && !r.size);
        return NULL;
    }
    boot_check(r.size == z->z_elem_size && (uintptr_t)r.addr-backing[i] <= 4096-r.size);
    vm_offset_t slot;
    struct zone_page_metadata *m = zone_element_resolve(z,(uintptr_t)r.addr,&slot);
    boot_check(slot < z->z_elems_avail && !zone_meta_is_free(m,slot));
    ++allocated;
    return r.addr;
}
static void release_element(zone_t z, void *p)
{
    unsigned i = z-registrations;
    boot_check(i < COPIES && (uintptr_t)p-backing[i] <= 4096-z->z_elem_size);
    vm_offset_t slot;
    struct zone_page_metadata *m = zone_element_resolve(z,(uintptr_t)p,&slot);
    boot_check(slot < z->z_elems_avail && !zone_meta_is_free(m,slot));
    // The full zfree_ext front end normally handles clearing before zfree_item.
    __builtin_memset(p,0,z->z_elem_size);
    zfree_item(z,(uintptr_t)p);
    ++released;
    audit_zone(z);
}
static void audit_empty(void)
{
    boot_check(allocated == released);
    for (unsigned i=0;i<COPIES;i++) {
        zone_t z = &registrations[i];
        audit_zone(z);
        boot_check(z->z_elems_free == z->z_elems_avail);
    }
}
#undef zalloc_flags
#define zalloc_flags(z,f) take_element(z,f)

// Exercise complete chunks, including a two-word external bitmap. After
// exhaustion only the released slot may be returned, even after wraparound.
static void exercise_zones(volatile uint64_t *report)
{
    void *slots[128];
    unsigned total = 0, failed = 0, reused = 0, inline_count = 0;
    for (unsigned i=0;i<COPIES;i++) {
        zone_t z = &registrations[i];
        unsigned n = z->z_elems_avail;
        inline_count += metadata[i].zm_inline_bitmap;
        for (unsigned j=0;j<n;j++) {
            slots[j] = take_element(z,Z_NOWAIT);
            boot_check(slots[j] != NULL);
            for (unsigned k=0;k<j;k++) boot_check(slots[k] != slots[j]);
            __builtin_memset(slots[j],0xa5,z->z_elem_size);
        }
        total += n;
        boot_check(!take_element(z,Z_NOWAIT));
        failed += stats[i].zs_alloc_fail;
        unsigned hole = n/2;
        release_element(z,slots[hole]);
        void *p = take_element(z,Z_NOWAIT | Z_ZERO);
        boot_check(p == slots[hole]);
        for (unsigned j=0;j<z->z_elem_size;j++) boot_check(!((volatile uint8_t *)p)[j]);
        ++reused;
        boot_check(stats[i].zs_mem_allocated == (n+1)*z->z_elem_size);
        while (n) release_element(z,slots[--n]);
    }
    audit_empty();
    report[0] = total;
    report[1] = failed;
    report[2] = reused;
    report[3] = inline_count;
}
