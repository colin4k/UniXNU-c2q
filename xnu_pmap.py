"""Isolate kernel leaf operations from the pinned ARM pmap."""
from pathlib import Path

EARLY = Path(__file__).resolve().parent/'early'


def unit(src):
    arm = src/'osfmk/arm/pmap'
    code = (arm/'pmap.c').read_text()
    pv = (arm/'pmap_data.c').read_text()

    def section(start,end):
        begin = code.index(start)
        return code[begin:code.index(end,begin)]

    return '\n'.join([
        '#include <kern/thread.h>\n#include <kern/task.h>\n#include <vm/pmap.h>',
        '#include <vm/vm_map.h>\n#include <vm/vm_page.h>\n#include <vm/vm_kern.h>',
        '#include <arm/pmap/pmap_internal.h>',
        '#include <arm/cpu_data_internal.h>',
        (EARLY/'pmap_probe.h').read_text(),
        (EARLY/'pmap_env.h').read_text(),
        section('const struct page_table_level_info pmap_table_level_info_4k[]',
                'const struct page_table_attr pmap_pt_attr_16k ='),
        'const struct page_table_attr * const native_pt_attr = &pmap_pt_attr_4k;',
        pv[pv.index('MARK_AS_PMAP_TEXT static pv_alloc_return_t\npepv_convert_ptep_to_pvep('):
           pv.index('/**\n * Bootstrap the initial Page Table Descriptor')],
        section('#define ARM_PTE_IS_COMPRESSED(', '#if HAS_FEAT_XS'),
        section('#define PMAP_UPDATE_TLBS(', '/**\n * Writes enough page table entries to map a single VM page and then'),
        section('MARK_AS_PMAP_TEXT static int\npmap_remove_range(', '#ifdef PVH_FLAG_EXEC'),
        section('MARK_AS_PMAP_TEXT int\npmap_remove_range_options(', '/*\n *\tRemove phys addr if mapped'),
        section('\nkern_return_t\npmap_enter_addr(\n', '/*\n *\tRoutine:\tpmap_change_wiring'),
        section('pmap_paddr_t\npmap_vtophys(\n','/*\n *\tpmap_init_pte_page'),
        (EARLY/'pmap_probe.c').read_text(),
    ])


def zone_unit(zone):
    """Extract the uncached allocator, packed page queues and both bitmap paths."""
    from xnu_queue import part
    return [
        part(zone,'__enum_closed_decl(zm_len_t,', '/*!\n * @typedef zone_magazine_t'),
        (EARLY/'zone_env.h').read_text(),
        part(zone,'#define zone_counter_sub(', '__abortlike\nstatic void\nzone_nofail_panic'),
        part(zone,'__header_always_inline bool\nzone_pva_is_null(', '__header_always_inline zone_pva_t *\nzone_pageq_base'),
        part(zone,'__header_always_inline void\nzone_queue_set_head(', '/* prevents a given metadata'),
        part(zone,'static struct zone_page_metadata *\nzone_element_resolve(', '#if ZSECURITY_CONFIG(PGZ_OOB_ADJUST)'),
        part(zone,'#define ZBA_PTR_MASK', 'static_assert(2ul * ZBA_GRANULE'),
        part(zone,'#define zba_map_index(', '#if !ZALLOC_TEST'),
        part(zone,'static uint32_t\nzba_bits_ref_order(', '/*!\n * @function zone_meta_bits_alloc_init'),
        part(zone,'static void\nzone_meta_bits_merge(', '/*!\n * @function zone_bits_free'),
        part(zone,'static bool\nzone_meta_is_free(', '#if VM_TAG_SIZECLASSES'),
        part(zone,'__header_always_inline void\nzfree_drop(', 'static void\nzfree_cached_depot_recirculate'),
        part(zone,'__header_always_inline vm_size_t\nzalloc_import(', 'static void\nzalloc_cached_import'),
        (EARLY/'zone_probe.c').read_text(),
    ]


def boot_unit(src):
    """Boot VM zone clients with fixed early storage and no background workers."""
    from xnu_queue import part
    vm = src/'osfmk/vm'
    zalloc = (src/'osfmk/kern/zalloc.c').read_text()
    fault = (vm/'vm_fault.c').read_text()
    obj = (vm/'vm_object.c').read_text()
    maps = (vm/'vm_map.c').read_text()
    ll = (vm/'vm_map_store_ll.c').read_text()
    rb = (vm/'vm_map_store_rb.c').read_text()
    return '\n'.join([
        '#include <kern/thread.h>\n#include <kern/task.h>\n#include <kern/zalloc_internal.h>',
        '#include <vm/vm_map.h>\n#include <vm/vm_page.h>\n#include <vm/vm_kern.h>',
        '#include <vm/vm_purgeable_internal.h>\n#include <vm/vm_object.h>\n#include <vm/vm_protos.h>',
        '#include <sys/resource.h>\n#include <vm/vm_fault.h>\n#include <vm/vm_pageout.h>',
        (EARLY/'pmap_probe.h').read_text(),
        (EARLY/'vmboot_env.h').read_text(),
        *zone_unit(zalloc),
        part(zalloc,'void\nzone_bootstrap(void)', '#define ZONE_GUARD_SIZE'),
        part(obj,'static const struct vm_object vm_object_template =', 'LCK_GRP_DECLARE(vm_object_lck_grp'),
        part(obj,'void\nvm_object_set_size(\n', 'TUNABLE(bool, workaround_41447923'),
        part(obj,'void\nvm_object_bootstrap(void)', '#if CONFIG_IOSCHED'),
        part(maps,'#define VM_MAP_ZONE_NAME', '/*\n * Asserts that a vm_map_copy'),
        part(maps,'void\nvm_map_init(void)', '__startup_func\nstatic void\nvm_map_steal_memory'),
        (EARLY/'map_env.h').read_text(),
        ll[ll.index('bool\nfirst_free_is_valid_ll('):],
        rb[rb.index('RB_GENERATE('):],
        part((vm/'vm_map_store.c').read_text(),'bool\nvm_map_store_has_RB_support(',
             'void\nvm_map_store_copy_reset('),
        part(maps,'kern_return_t\nvm_map_set_page_shift(', 'kern_return_t\nvm_map_query_volatile('),
        part(maps,'vm_map_t\nvm_map_create_options(', '/*\n * Adjusts a submap'),
        part(maps,'vm_map_t\nvm_map_create_external(', '__startup_func'),
        part(maps,'#define vm_map_entry_create(map)', '#define vm_map_copy_entry_dispose('),
        part(maps,'boolean_t\nvm_map_lookup_entry(', 'boolean_t\nvm_map_lookup_entry_or_next('),
        (EARLY/'map_probe.c').read_text(),
        (EARLY/'hash_api.h').read_text(),
        (EARLY/'fault_env.h').read_text(),
        part((vm/'vm_resident.c').read_text(),'void\nvm_page_zero_fill(', '/*\n *\tvm_page_part_copy:'),
        part(fault,'static void\nvm_fault_cs_clear(', '/*\n * Enqueues the given page'),
        part(fault,'static int\nvm_fault_zero_page(', '/*\n *\tRoutine:\tvm_fault_page'),
        part(fault,'static kern_return_t\npmap_enter_options_check(',
             '/*\n * Enter the given page into the pmap.\n * The vm map must be locked shared.'),
        (EARLY/'fault_probe.c').read_text(),
        (EARLY/'internal_env.h').read_text(),
        part((src/'osfmk/kern/sched_prim.c').read_text(),'__private_extern__\nwait_interrupt_t\nthread_interrupt_level(', '/*\n *\tassert_wait:'),
        part((vm/'vm_resident.c').read_text(),'vm_page_t\nvm_page_alloc(', '/*\n *\tvm_page_free_prepare:'),
        part(maps,'uint64_t vm_map_lookup_and_lock_object_copy_slowly_count =', '/*\n *\tvm_map_verify:'),
        part((src/'osfmk/arm/pmap/pmap.c').read_text(),'bool\npmap_has_prot_policy(', '/*\n *\tSet the physical protection'),
        part(fault,'static bool\nvm_fault_cs_need_validation(', 'static kern_return_t\nvm_fault_cs_handle_violation('),
        part(fault,'static kern_return_t\nvm_fault_validate_cs(', 'static void\nvm_fault_enqueue_page('),
        part(fault,'static bool\nvm_fault_enter_set_mapped(', '/*\n * wrapper for pmap_enter_options()'),
        part(fault,'static kern_return_t\nvm_fault_pmap_enter_with_object_lock(', 'void\nvm_pre_fault('),
        part(fault,'static void\nvm_fault_complete(', '/*\n *\tvm_fault_wire:'),
        (EARLY/'internal_probe.c').read_text(),
        (EARLY/'vmboot_probe.c').read_text(),
    ])
