static zone_t zone_for_id(zone_id_t zid)
{
    if (zid == ZONE_ID_VM_MAP) return vm_map_zone;
    if (zid == ZONE_ID_VM_MAP_ENTRY) return vm_map_entry_zone;
    if (zid == ZONE_ID_VM_MAP_HOLES) return vm_map_holes_zone;
    resident_failed();
}
#undef zalloc_id
#define zalloc_id(id,flags) take_element(zone_for_id(id),flags)
#undef zfree_id
#define zfree_id(id,addr) release_element(zone_for_id(id),(addr))
#undef zfree
#define zfree(z,addr) release_element((z),(addr))
#define vm_debug_events 0
#undef DTRACE_VM4
#define DTRACE_VM4(...) ((void)0)
#undef vm_map_lock_init
#define vm_map_lock_init(m) boot_check((m)!=NULL)
#undef os_ref_init_count_raw
#define os_ref_init_count_raw(ptr,group,count) os_atomic_store(ptr,count,relaxed)
#define early_map_count (~0u)
extern pmap_t fixture_pmap(void);
#define kernel_pmap fixture_pmap()
#define pgz_owned(a) false
#define first_free_is_valid first_free_is_valid_ll
#define btref_put(...) resident_failed()
