"""Kernel-task startup functions isolated from the pinned XNU and BSD trees."""
from pathlib import Path

EARLY = Path(__file__).resolve().parent/'early'


def unit(src):
    import xnu_ipc
    from xnu_queue import part
    task = (src/'osfmk/kern/task.c').read_text()
    policy = (src/'osfmk/kern/task_policy.c').read_text()
    ref = (src/'osfmk/kern/task_ref.c').read_text()
    return '\n'.join([
        '#define waitq_held ipc_probe_held',
        '#include <kern/thread.h>\n#include <kern/task.h>\n#include <kern/sched_prim.h>',
        '#include <vm/vm_map.h>\n#include <vm/vm_kern.h>\n#include <vm/vm_protos.h>',
        '#include <vm/vm_shared_region.h>\n#include <sys/proc_ro.h>',
        '#include <sys/resource.h>',
        part((src/'osfmk/kern/policy_internal.h').read_text(),'#define THROTTLE_LEVEL_TIER2 ', '\n'),
        '#include <kern/zalloc_internal.h>',
        '#include <ipc/port.h>',
        part((src/'osfmk/kern/policy_internal.h').read_text(),'#define THROTTLE_LEVEL_END ', '\n'),
        '#include <ipc/ipc_right.h>\n#include <ipc/ipc_pset.h>\n#include <ipc/ipc_notify.h>\n#include <ipc/ipc_kmsg.h>',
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
        xnu_ipc.unit(src),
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


def threads(src):
    """Kernel worker creation and activation, backed by two reserved slots."""
    from xnu_queue import part
    kern = src/'osfmk/kern'
    thread = (kern/'thread.c').read_text()
    bsd_kern = (kern/'bsd_kern.c').read_text()
    return '\n'.join([
        '#include <kern/thread.h>\n#include <kern/task.h>\n#include <kern/sched_prim.h>',
        '#include <kern/ipc_tt.h>\n#include <vm/vm_map.h>\n#include <vm/vm_kern.h>',
        part(thread,'static SECURITY_READ_ONLY_LATE(struct thread) thread_template =', '#define CTID_SIZE_BIT'),
        part(thread,'static uint64_t         thread_unique_id =', '\n'),
        part((kern/"policy_internal.h").read_text(),"#define TASK_RUSECPU_FLAGS_PERTHR_LIMIT", "\n"),
        part(thread,'__options_decl(thread_create_internal_options_t,', 'void\nmain_thread_set_immovable_pinned('),
        (EARLY/'kthread_api.h').read_text(),
        (EARLY/'kthread_env.h').read_text(),
        part(bsd_kern,'thread_ro_t\nget_thread_ro(thread_t th)', '__attribute__((always_inline))'),
        part(bsd_kern,'task_t\nget_threadtask(thread_t th)', 'task_t\nget_threadtask_early('),
        part((kern/'sched_traditional.c').read_text(),'static sched_mode_t\nsched_traditional_initial_thread_sched_mode(task_t parent_task)\n',
             '/*\n *\tsched_traditional_processor_enqueue:'),
        part((kern/'priority.c').read_text(),'void\nsched_set_thread_base_priority(', '/*\n *\tsched_set_kernel_thread_priority:'),
        part(thread,'static inline void\ninit_thread_from_template(', '__startup_func\nthread_t\nthread_bootstrap('),
        part(thread,'static kern_return_t\nthread_create_internal(', 'static kern_return_t\nthread_create_with_options_internal('),
        part((kern/'thread_act.c').read_text(),'void\nthread_start(', '/*\n * Internal routine to mark a thread as waiting'),
        part(thread,'kern_return_t\nkernel_thread_create(', '/* Separated into helper function'),
        *termination(src, thread),
        (EARLY/'kthread_probe.c').read_text(),
    ])


def termination(src, thread):
    from xnu_queue import part
    kern = src/'osfmk/kern'
    act = (kern/'thread_act.c').read_text()
    mpsc = (kern/'mpsc_queue.c').read_text()
    refs = (src/'libkern/os/refcnt.c').read_text()
    sched = (kern/'sched_prim.c').read_text()
    return [
        (EARLY/'termination_env.h').read_text(),
        part(refs,'static inline void\nos_ref_check_underflow(', 'static inline void\nos_ref_check_overflow('),
        part(refs,'static inline os_ref_count_t\n_os_ref_release_inline(', 'os_ref_count_t\nos_ref_release_relaxed_internal('),
        part(mpsc,'mpsc_queue_chain_t\nmpsc_queue_dequeue_batch(', '#pragma mark "GCD"'),
        part(mpsc,'static void\n_mpsc_daemon_queue_drain(', 'static void\n_mpsc_daemon_queue_wakeup('),
        part(mpsc,'static void\n_mpsc_daemon_queue_enqueue(', 'void\nmpsc_daemon_queue_activate('),
        part(thread,'__dead2\nstatic void\nthread_terminate_continue(', '/*\n *\tthread_inspect_deallocate:'),
        part((kern/'ast.c').read_text(),'void\nast_propagate(', 'void\nast_dtrace_on('),
        part(act,'static void\nthread_set_apc_ast_locked(', '/*\n * Activation control support routines'),
        part(act,'static void\nact_abort(', 'kern_return_t\nthread_abort('),
        part(act,'kern_return_t\nthread_terminate_internal(', '/*\n * [MIG Call] Terminate a thread.'),
        part(act,'void\nthread_apc_ast(', '#if CONFIG_ROSETTA'),
        part(thread,'static void\nthread_terminate_queue_invoke(', '/*\n * thread_terminate_crashed_threads:'),
        # Run just the off-core, waiting branch after Switch_context returns.
        'static void dispatch_exit(thread_t thread) {',
        part(sched,'boolean_t should_terminate = FALSE;\n\t\t\t\tuint32_t new_run_count;',
             '\n\t\t\t}\n\t\t}\n\t\t/*\n\t\t * The thread could have been added'),
        '}',
        (EARLY/'termination_probe.c').read_text(),
    ]
