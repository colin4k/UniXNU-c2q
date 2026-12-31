// One anonymous, read-only entry with no pager or shadow. The harness
// performs the object association normally done by the resident hash path.
static vm_map_t fault_map;
static vm_object_t fault_object;
static vm_map_entry_t fault_entry;
static vm_page_t fault_page;

static void create_fault_map(uintptr_t va)
{
    fault_map = vm_map_create_external(kernel_pmap,va-4096,va+8192,false);
    fault_object = vm_object_allocate(4096);
    fault_entry = vm_map_entry_create(fault_map);
    VME_OBJECT_SET(fault_entry,fault_object,false,0);
    fault_entry->vme_start = va;
    fault_entry->vme_end = va+4096;
    fault_entry->protection = fault_entry->max_protection = VM_PROT_READ;
    fault_entry->map_aligned = true;
    vm_map_store_entry_link(fault_map,vm_map_to_entry(fault_map),fault_entry,(vm_map_kernel_flags_t){0});
    boot_check(!pmap_vtophys(kernel_pmap,va) && !fault_object->resident_page_count);
}

static void service_fault(uintptr_t va, uintptr_t pa)
{
    vm_map_entry_t entry;
    boot_check(!fault_page && fault_map && vm_map_lookup_entry(fault_map,va,&entry));
    boot_check(entry == fault_entry && VME_OBJECT(entry) == fault_object);
    boot_check(entry->vme_start == va && entry->protection == VM_PROT_READ);
    unsigned index = (pa>>12)-vm_first_phys_ppnum;
    boot_check(index < 32 && !(pa & 4095));
    vm_page_t m = &vm_pages[index];
    boot_check(m->vmp_busy && !m->vmp_object && m->vmp_q_state == VM_PAGE_NOT_ON_Q);
    boot_check(VM_PAGE_GET_PHYS_PAGE(m) == (pa>>12));
    fault_page = m;
    m->vmp_object = VM_OBJECT_PACK(fault_object);
    m->vmp_offset = 0;
    boot_check(VM_PAGE_OBJECT(m) == fault_object);
    vm_page_queue_enter(&fault_object->memq,m,vmp_listq);
    ++fault_object->resident_page_count;
    fill_frame = pa;
    boot_check(vm_fault_zero_page(m,false) == DBG_ZERO_FILL_FAULT && m->vmp_pmapped);
    fill_frame = 0;
    vm_prot_t prot = entry->protection;
    boolean_t retry = false;
    kern_return_t kr = vm_fault_pmap_enter(fault_map->pmap,va,4096,0,m,&prot,prot,
                                           VM_PROT_READ,true,0,&retry);
    boot_check(kr == KERN_SUCCESS && prot == VM_PROT_READ && !retry && !vm_pmap_enter_retried);
    fixture_fault_mapped(va,pa);
}

static void dispose_fault_map(uintptr_t va, volatile uint64_t *report)
{
    vm_page_t m = fault_page;
    boot_check(m && !pmap_vtophys(kernel_pmap,va) && zero_count == 1);
    boot_check(fault_object->resident_page_count == 1 && vm_page_queue_first(&fault_object->memq) == (uintptr_t)m);
    vm_page_queue_remove(&fault_object->memq,m,vmp_listq);
    --fault_object->resident_page_count;
    boot_check(vm_page_queue_empty(&fault_object->memq));
    m->vmp_object = VM_OBJECT_PACK(NULL);
    m->vmp_offset = (vm_object_offset_t)-1;
    m->vmp_pmapped = false;
    vm_map_store_entry_unlink(fault_map,fault_entry,true);
    vm_map_entry_dispose(fault_entry);
    release_element(vm_object_zone,fault_object);
    release_element(vm_map_holes_zone,fault_map->holes_list);
    release_element(vm_map_zone,fault_map);
    audit_empty();
    report[1] = zero_count;
}
