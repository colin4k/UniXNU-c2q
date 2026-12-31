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


def boot_unit(src):
    """Boot VM zone clients with fixed early storage and no background workers."""
    from xnu_queue import part
    vm = src/'osfmk/vm'
    zalloc = (src/'osfmk/kern/zalloc.c').read_text()
    obj = (vm/'vm_object.c').read_text()
    maps = (vm/'vm_map.c').read_text()
    return '\n'.join([
        '#include <kern/thread.h>\n#include <kern/task.h>\n#include <kern/zalloc_internal.h>',
        '#include <vm/vm_map.h>\n#include <vm/vm_page.h>\n#include <vm/vm_kern.h>',
        '#include <vm/vm_purgeable_internal.h>\n#include <vm/vm_object.h>\n#include <vm/vm_protos.h>',
        (EARLY/'vmboot_env.h').read_text(),
        part(zalloc,'void\nzone_bootstrap(void)', '#define ZONE_GUARD_SIZE'),
        part(obj,'static const struct vm_object vm_object_template =', 'LCK_GRP_DECLARE(vm_object_lck_grp'),
        part(obj,'void\nvm_object_set_size(\n', 'TUNABLE(bool, workaround_41447923'),
        part(obj,'void\nvm_object_bootstrap(void)', '#if CONFIG_IOSCHED'),
        part(maps,'#define VM_MAP_ZONE_NAME', '/*\n * Asserts that a vm_map_copy'),
        part(maps,'void\nvm_map_init(void)', '__startup_func\nstatic void\nvm_map_steal_memory'),
        part((vm/'vm_map_store_ll.c').read_text(), 'void\nvm_map_store_init_ll(',
             'void\nvm_map_store_copy_reset_ll('),
        (EARLY/'vmboot_probe.c').read_text(),
    ])
