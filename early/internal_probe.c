// Only vm_page_alloc may request a frame from the worker.
// XNU must choose whether to allocate, zero or reuse a page. Neither a denied
// access nor a retry may consume another frame or leave a lock held.
static unsigned completed;
static kern_return_t invoke_fault(uintptr_t va, vm_prot_t access)
{
    thread_t t = current_thread();
    unsigned options = t->options;
    boot_check(t->map == fault_map && !map_held && !object_level);
    kern_return_t kr = vm_fault_internal(t->map,va,access,FALSE,VM_KERN_MEMORY_NONE,
                                        THREAD_UNINT,PMAP_NULL,0,NULL);
    boot_check(t->options == options && !map_held && !object_level);
    return kr;
}

static void internal_fault(uintptr_t va, volatile uint64_t *io)
{
    boot_check(borrowed_map && fault_entry->vme_start == va && completed < 2);
    boot_check(fault_object->internal && !fault_object->code_signed && !fault_entry->used_for_jit);
    boot_check(fault_entry->protection == VM_PROT_READ && current_task()->map == fault_map);
    boot_check(!pmap_vtophys(kernel_pmap,va) && current_thread()->map == fault_map);
    if (!completed) {
        boot_check(io[0] && !fault_page && !zero_count && !allocations);
        io[2] = invoke_fault(va,VM_PROT_WRITE);
        io[3] = invoke_fault(va-4096,VM_PROT_READ);
        boot_check(io[2] == KERN_PROTECTION_FAILURE && io[3] == KERN_INVALID_ADDRESS);
        boot_check(!pmap_vtophys(kernel_pmap,va) && !pmap_vtophys(kernel_pmap,va-4096));
        boot_check(!fault_object->resident_page_count && !zero_count && map_reads == 2);
        boot_check(!allocations && !fill_frame && !request_frame);
        request_frame = (frame_request_t)(uintptr_t)io[0];
        lose_upgrade = io[1] != 0;
    } else {
        boot_check(!io[0] && !fill_frame && fault_page && !fault_page->vmp_busy);
    }
    boot_check(invoke_fault(va,VM_PROT_READ) == KERN_SUCCESS);
    boot_check(!request_frame && !lose_upgrade && lost == io[1] && upgrades == 1 && map_reads == 3+completed+lost);
    boot_check(allocations == 1 && zero_count == 1 && !vm_pmap_enter_retried && !vm_pmap_enter_blocked);
    boot_check(fault_page && resident_lookup(fault_object,0) == fault_page && !fault_page->vmp_busy);
    boot_check(fault_page->vmp_pmapped && !fault_page->vmp_wpmapped && !fault_page->vmp_xpmapped);
    uintptr_t pa = (uintptr_t)VM_PAGE_GET_PHYS_PAGE(fault_page)<<12;
    if (!completed) boot_check(pa == fill_frame);
    fill_frame = 0;
    fixture_fault_mapped(va,pa,false);
    io[0] = ++completed;
    io[1] = map_reads;
}
