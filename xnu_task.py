"""Kernel-task startup functions isolated from the pinned XNU and BSD trees."""
from pathlib import Path

EARLY = Path(__file__).resolve().parent/'early'


def unit(src):
    from xnu_queue import part
    task = (src/'osfmk/kern/task.c').read_text()
    policy = (src/'osfmk/kern/task_policy.c').read_text()
    ref = (src/'osfmk/kern/task_ref.c').read_text()
    return '\n'.join([
        '#include <kern/thread.h>\n#include <kern/task.h>\n#include <kern/sched_prim.h>',
        '#include <vm/vm_map.h>\n#include <vm/vm_kern.h>\n#include <vm/vm_protos.h>',
        '#include <vm/vm_shared_region.h>\n#include <sys/proc_ro.h>',
        '#include <sys/resource.h>',
        part((src/'osfmk/kern/policy_internal.h').read_text(),'#define THROTTLE_LEVEL_TIER2 ', '\n'),
        '#include <kern/zalloc_internal.h>',
        part(task,'#define PHYS_FOOTPRINT_WARNING_LEVEL', 'TUNABLE('),
        part(task,'#define IOMON_DEFAULT_LIMIT', 'int64_t global_logical_writes_count'),
        part(ref,'#define TASK_REF_COUNT_INITIAL', '\n'),
        (EARLY/'task_env.h').read_text(),
        part(ref,'static enum {\n\tTASK_REF_CONFIG_DEFAULT,', 'os_refgrp_decl_flags('),
        part(ref,'kern_return_t\ntask_ref_count_init(', 'void\ntask_ref_count_fini('),
        part(ref,'void\ntask_ref_init(', '#else /* DEVELOPMENT || DEBUG */'),
        part(policy,'const int proc_default_bg_iotier ', '/*\n * Default parameters for CPU usage monitor.'),
        part(task,'void\ntask_set_uniqueid(', '/*\n *\ttask_clear_corpse'),
        part(task,'static inline void\ntask_zone_init(', '/*\n * Task ledgers'),
        part(task,'kern_return_t\ntask_create_internal(', '/*\n *\ttask_rollup_accounting_info'),
        part(task,'void\ntask_init(void)', 'static inline void\ntask_zone_init('),
        (EARLY/'task_probe.c').read_text(),
    ])


def bsd(src):
    from xnu_queue import part
    proc = (src/'bsd/kern/kern_proc.c').read_text()
    return '\n'.join([
        '#include <sys/proc_internal.h>',
        'size_t proc_struct_size = sizeof(struct proc);',
        'const size_t proc_alignment = _Alignof(struct proc);',
        part(proc,'task_t\nproc_get_task_raw(', '/*\n * Obtain the first thread'),
        part(proc,'void\ntask_ref_hold_proc_task_struct(', 'void\ntask_release_proc_task_struct('),
        'unsigned proc_task_hold(proc_t p) { return os_atomic_load(&p->p_refcount,relaxed) & P_REF_TASK_HOLD; }',
    ])
