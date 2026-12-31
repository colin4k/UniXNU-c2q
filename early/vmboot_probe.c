static void check_object(vm_object_t object, vm_object_size_t size)
{
    boot_check(((uintptr_t)object & (VM_PAGE_PACKED_PTR_ALIGNMENT-1)) == 0);
    boot_check(object->vo_size == size && object->ref_count == 1);
    boot_check(object->alive && object->internal && !object->resident_page_count);
    boot_check(vm_page_queue_empty(&object->memq));
}

void vmboot_dispatch(uintptr_t base, volatile uint64_t *report, enum vm_stage mode)
{
    boot_check(!(base & 4095) && PAGE_SIZE == 4096);
    if (mode == VM_INTERNAL) return internal_fault(base,report);
    if (mode == VM_FAULT_RESOLVE) return service_fault(base,report[0]);
    if (mode == VM_FAULT_RELEASE) {
        if (completed) {
            boot_check(completed == 2 && !fault_page->vmp_busy);
            fault_page->vmp_busy = true; // resident_remove expects a claimed page
        }
        return dispose_fault_map(base,report);
    }
    backing[OBJECTS] = base;
    map_data = base+4096;
    kentry_data = base+8192;
    map_holes_data = base+12288;
    map_data_size = kentry_data_size = map_holes_data_size = 4096;
    zone_bootstrap();
    boot_check(zpercpu_early_count == 1 && scheduled == 2 && random_inits == 1);
#if ZSECURITY_CONFIG(SAD_FENG_SHUI)
    boot_check(submap_inputs == MAX_ZONES-1);
#endif
    vm_object_bootstrap();
    for (unsigned i=0;i<4;i++) {
        check_object(&special[i].obj,VM_MAX_KERNEL_ADDRESS+1);
        boot_check(special[i].obj.copy_strategy == MEMORY_OBJECT_COPY_NONE);
    }
    boot_check(kernel_object_default->no_tag_update && created == 1);
    boot_check(vm_object_zone->z_elem_size >= sizeof(struct vm_object));
    vm_object_zone->z_elems_free = 4096/vm_object_zone->z_elem_size;
    vm_map_init();
    boot_check(created == GROUPS && crammed == 3);
    boot_check(vm_map_entry_zone->z_elems_rsv == 32);
    boot_check(vm_map_holes_zone->z_elems_rsv == 16384/sizeof(struct vm_map_links));
    setup_pages();
    if (mode == VM_TASK_SETUP) return;
    if (mode == VM_ZONE_CHECK) return exercise_zones(report);
    if (mode == VM_MAP_CHECK) return exercise_maps(base,report);
    if (mode == VM_FAULT_SETUP) return create_fault_map(report[0],NULL);
    if (mode == VM_HASH_CHECK) {
        vm_object_t a = vm_object_allocate(4*1024*1024);
        vm_object_t b = vm_object_allocate(4096);
        check_object(a,4*1024*1024);
        check_object(b,4096);
        exercise_hash(a,b,report);
        check_object(a,4*1024*1024);
        check_object(b,4096);
        release_element(vm_object_zone,a);
        release_element(vm_object_zone,b);
        return audit_empty();
    }
    boot_check(mode == VM_BOOT_CHECK);
    vm_object_t obj = vm_object_allocate(4097);
    check_object(obj,8192);
    boot_check(obj->copy_strategy == MEMORY_OBJECT_COPY_SYMMETRIC);

    // Check list primitives independently of the full vm_map_create path.
    vm_map_t map = take_element(vm_map_zone,Z_NOFAIL);
    vm_map_entry_t first = take_element(vm_map_entry_zone,Z_NOFAIL);
    vm_map_entry_t last = take_element(vm_map_entry_zone,Z_NOFAIL);
    vm_map_entry_t head = vm_map_to_entry(map);
    map->hdr.page_shift = 12;
    vm_map_store_init_ll(&map->hdr);
    first->vme_start = base;
    first->vme_end = base+4096;
    last->vme_start = base+8192;
    last->vme_end = base+16384;
    first->map_aligned = last->map_aligned = 1;
    vm_map_store_entry_link_ll(&map->hdr,head,first);
    vm_map_store_entry_link_ll(&map->hdr,first,last);
    boot_check(map->hdr.nentries == 2 && head->vme_next == first && head->vme_prev == last);
    boot_check(first->vme_next == last && last->vme_prev == first && allocated == 4);
    report[0] = created;
    report[1] = map->hdr.nentries;
    report[2] = crammed;
    report[3] = obj->vo_size;
    vm_map_store_entry_unlink_ll(&map->hdr,first);
    boot_check(head->vme_next == last && last->vme_prev == head);
    vm_map_store_entry_unlink_ll(&map->hdr,last);
    boot_check(!map->hdr.nentries && head->vme_next == head && head->vme_prev == head);
    release_element(vm_map_entry_zone,first);
    release_element(vm_map_entry_zone,last);
    release_element(vm_map_zone,map);
    release_element(vm_object_zone,obj);
    audit_empty();
}

// task_init discards the original pageable map before assigning kernel_map.
// Both VM maps must be empty. The final drop also audits every zone.
void release_boot_map(vm_map_t map)
{
    boot_check(!map->hdr.nentries && map->hint == vm_map_to_entry(map));
    bool initial = map->holelistenabled;
    if (initial) release_element(vm_map_holes_zone,map->holes_list);
    release_element(vm_map_zone,map);
    boot_check(vm_map_zone->z_elems_avail-vm_map_zone->z_elems_free == initial);
    if (!initial) audit_empty();
}
