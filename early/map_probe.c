// Compare XNU's RB tree, ordered list and free-space tracking against a
// separate eight-page model after every individual link and unlink.
enum { MAP_PAGES = 8 };
static unsigned lookups, peak_holes, links, unlinks;

static void inspect_map(vm_map_t map, vm_map_entry_t *pages)
{
    vm_map_entry_t head = vm_map_to_entry(map), prev = head;
    struct vm_map_links *hole = map->holelistenabled ? map->holes_list : NULL;
    unsigned count = 0, holes = 0;
    for (unsigned i=0;i<MAP_PAGES;i++) {
        uintptr_t start = map->min_offset + i*4096;
        for (unsigned end=0;end<2;end++) {
            vm_map_entry_t got = NULL;
            bool found = vm_map_lookup_entry(map,start + end*4095,&got);
            boot_check(found == !!pages[i] && got == (found ? pages[i] : prev));
            ++lookups;
        }
        if (pages[i]) {
            boot_check(prev->vme_next == pages[i] && pages[i]->vme_prev == prev);
            prev = pages[i];
            ++count;
        } else if (map->holelistenabled && (!i || pages[i-1])) {
            unsigned j=i+1;
            while (j<MAP_PAGES && !pages[j]) ++j;
            boot_check(hole && hole->start == start && hole->end == map->min_offset+j*4096);
            boot_check(hole->next->vme_prev == CAST_TO_VM_MAP_ENTRY(hole));
            hole = (struct vm_map_links *)hole->next;
            ++holes;
        }
    }
    boot_check(count == map->hdr.nentries && prev->vme_next == head && head->vme_prev == prev);
    boot_check(!!RB_ROOT(&map->hdr.rb_head_store) == !!count);
    if (map->holelistenabled) {
        boot_check(hole == map->holes_list);
        boot_check(holes == vm_map_holes_zone->z_elems_avail-vm_map_holes_zone->z_elems_free);
        if (holes > peak_holes) peak_holes = holes;
    } else {
        boot_check(first_free_is_valid_ll(map));
    }
}

static void exercise_maps(uintptr_t base, volatile uint64_t *report)
{
    const unsigned insert[] = {3,1,5,2,4,0}, remove[] = {3,2,5,0,1,4};
    for (unsigned pass=0;pass<2;pass++) {
        vm_map_entry_t pages[MAP_PAGES] = {0};
        uintptr_t limit = base+MAP_PAGES*4096;
        vm_map_t map = pass ? vm_map_create_options(kernel_pmap,base,limit,VM_MAP_CREATE_DISABLE_HOLELIST)
                            : vm_map_create_external(kernel_pmap,base,limit,true);
        boot_check(map->min_offset == base && map->max_offset == limit && map->pmap == kernel_pmap);
        boot_check(map->hdr.page_shift == 12 && map->hdr.entries_pageable == !pass);
        boot_check(map->holelistenabled == !pass && os_atomic_load(&map->map_refcnt,relaxed) == 1);
        inspect_map(map,pages);
        for (unsigned k=0;k<6;k++) {
            unsigned i = insert[k];
            vm_map_entry_t entry = vm_map_entry_create(map), after;
            boot_check(entry && entry->inheritance == VM_INHERIT_DEFAULT);
            entry->vme_start = base+i*4096;
            entry->vme_end = entry->vme_start+4096;
            entry->map_aligned = 1;
            boot_check(!vm_map_lookup_entry(map,entry->vme_start,&after));
            vm_map_store_entry_link(map,after,entry,(vm_map_kernel_flags_t){0});
            pages[i] = entry;
            ++links;
            inspect_map(map,pages);
        }
        boot_check(vm_map_set_page_shift(map,14) == KERN_FAILURE && map->hdr.page_shift == 12);
        for (unsigned k=0;k<6;k++) {
            unsigned i = remove[k];
            vm_map_store_entry_unlink(map,pages[i],true);
            vm_map_entry_dispose(pages[i]);
            pages[i] = NULL;
            ++unlinks;
            inspect_map(map,pages);
        }
        if (map->holelistenabled) release_element(vm_map_holes_zone,map->holes_list);
        release_element(vm_map_zone,map);
        audit_empty();
    }
    report[0] = links;
    report[1] = unlinks;
    report[2] = lookups;
    report[3] = peak_holes;
}
