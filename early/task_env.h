// QEMU-only service adapters for the initial parentless task. Ledger and
// coalition markers are opaque. Task kobject ports and BSD daemons are absent.
extern void resident_failed(void) __attribute__((noreturn));
static void task_check(int ok) { if (!ok) resident_failed(); }
#undef panic
#define panic(...) resident_failed()
#undef printf
#define printf(...) ((void)0)
#undef assert
#define assert(x) task_check(!!(x))
#define PE_parse_boot_argn(...) FALSE
int max_task_footprint_mb;
static unsigned max_task_footprint_warning_level, hwm_user_cores;
static ledger_amount_t max_task_footprint;
#define proc_init_cpumon_params() ((void)0)
static int64_t next_taskuniqueid;
#define task_alignment _Alignof(struct task)
extern const size_t proc_alignment;
extern size_t proc_struct_size;
extern task_t proc_get_task_raw(struct proc *);
extern void task_ref_hold_proc_task_struct(task_t);
extern unsigned proc_task_hold(struct proc *);
static size_t task_struct_size;
size_t proc_and_task_size;
zone_t proc_task_zone;
task_t kernel_task;
struct proc *kernproc;
queue_head_t tasks;
int tasks_count;
static bool tasks_suspend_state;
static struct proc_ro task_ro;
static struct io_stat_info kernel_io;
static unsigned ledger_marker, coalition_marker;
static unsigned ipc_phase, counters, requested_pmap, map_drops;
static uintptr_t storage;
static struct zone proc_zone;
extern pmap_t fixture_pmap(void);
extern void release_boot_map(vm_map_t);
vm_map_t kernel_map;

static struct proc_ro *record_ro(task_t t, task_ro_data_t data)
{
    task_check(t == kernel_task && !task_ro.pr_task);
    task_ro.pr_task = t;
    task_ro.task_data = *data;
    return &task_ro;
}
static void open_space(task_t);
static void close_space(task_t, volatile uint64_t *);
static void record_ipc(task_t t, unsigned phase)
{
    task_check(t == kernel_task && ipc_phase+1 == phase && t->active);
    task_check((phase == 1 && !tasks_count) || (phase == 2 && tasks_count == 1));
    if (phase == 1) open_space(t);
    task_check(t->itk_space && t->itk_space->is_task == t);
    ipc_phase = phase;
}
static void drop_initial_map(vm_map_t map)
{
    task_check(map && map != kernel_map && map == kernel_task->map);
    task_check(map->hdr.entries_pageable && !map->hdr.nentries && ipc_phase == 2);
    release_boot_map(map);
    ++map_drops;
}
static zone_t register_proc(size_t bytes, zone_create_flags_t flags, zone_id_t id)
{
    task_check(id == ZONE_ID_PROC_TASK && (flags & ZC_ZFREE_CLEARMEM) && (flags & ZC_SEQUESTER));
    task_check(bytes == proc_and_task_size && bytes <= 4*4096);
    proc_zone.z_elem_size = bytes;
    return &proc_zone;
}
static void *allocate_proc(zone_t z, unsigned flags)
{
    task_check(z == &proc_zone && z->z_elem_size == proc_and_task_size && storage && (flags & Z_ZERO) && !kernproc);
    __builtin_memset((void *)storage,0,proc_and_task_size);
    return (void *)storage;
}
#define zone_create_ext(name,size,flags,id,setup) register_proc(size,flags,id)
#undef zalloc_flags
#define zalloc_flags(z,f) allocate_proc(z,f)
static void *task_ledger_template;
#define ledger_instantiate(...) ((ledger_t)&ledger_marker)
#define ledger_set_limit(...) resident_failed()
#define ledger_dereference(...) resident_failed()
#define task_ref_count_fini(...) resident_failed()
#define task_suspend_internal(...) resident_failed()
#define ipc_task_init(t,p) record_ipc(t,1)
#define ipc_task_enable(t) record_ipc(t,2)
#define task_importance_init_from_parent(...) ((void)0)
#define proc_ro_alloc(p,d,t,data) record_ro(t,data)
#define proc_ro_ref_task(...) (resident_failed(),NULL)
#define coalitions_adopt_init_task(t) ((t)->coalition[COALITION_TYPE_RESOURCE]=(coalition_t)&coalition_marker)
#define coalitions_adopt_task(...) resident_failed()
#define coalitions_adopt_corpse_task(...) resident_failed()
#define coalition_is_swappable(...) (resident_failed(),false)
#define coalitions_set_roles(...) resident_failed()
#define task_coalition_roles(...) resident_failed()
#define task_policy_create(...) resident_failed()
#define vm_map_deallocate(m) drop_initial_map(m)
#define pmap_create_options(l,s,f) (task_check((f)==PMAP_CREATE_64BIT && !requested_pmap++),fixture_pmap())
#define vm_map_fork(...) (resident_failed(),NULL)
#undef counter_alloc
#define counter_alloc(p) (++counters)
#undef counter_free
#define counter_free(...) resident_failed()
#undef kalloc_data
#define kalloc_data(s,f) (&kernel_io)
#undef bzero
#define bzero(p,n) __builtin_memset(p,0,n)
#define lck_mtx_init(...) ((void)0)
#define lck_mtx_lock(...) task_check(!tasks_count)
#define lck_mtx_unlock(...) task_check(tasks_count==1)
#undef task_objq_lock_init
#define task_objq_lock_init(...) ((void)0)
#define task_wakeups_monitor_ctl(...) ((void)0)
#define task_io_monitor_ctl(...) ((void)0)
#define machine_task_init(t,p,i) task_check((t)==kernel_task && !(p) && !(i))
#define recount_task_init(...) ((void)0)
#undef OSIncrementAtomic64
#define OSIncrementAtomic64(v) __atomic_fetch_add(v,1,__ATOMIC_RELAXED)
#define PE_parse_boot_arg_str(k,b,n) __builtin_memcpy(b,"off",4)
#define os_ref_log_init(...) resident_failed()
#define allocate_refgrp_default(...) resident_failed()
#define allocate_refgrp_full(...) resident_failed()
#undef os_ref_init_count
#define os_ref_init_count(r,g,n) os_atomic_store(&(r)->ref_count,n,relaxed)

// There is no parent process or shared region during this bootstrap.
#define vm_map_inherit_limits(...) resident_failed()
#define task_ro_flags_get(...) (resident_failed(),0)
#define vm_shared_region_get(...) (resident_failed(),NULL)
#define vm_shared_region_set(...) resident_failed()
#define task_get_sec_token(...) (resident_failed(),(security_token_t *)NULL)
#define task_get_audit_token(...) (resident_failed(),(audit_token_t *)NULL)
#define task_get_control_port_options(...) (resident_failed(),0)
#define task_get_mach_kobj_filter_mask(...) (resident_failed(),NULL)
#define task_get_mach_trap_filter_mask(...) (resident_failed(),NULL)
#define task_affinity_create(...) resident_failed()
#define task_choose_pset(...) (resident_failed(),NULL)
#define set_task_crash_label(t,l) task_check((t)==kernel_task && !(l))
#define sched_group_create() NULL
const security_token_t KERNEL_SECURITY_TOKEN = KERNEL_SECURITY_TOKEN_VALUE;
const audit_token_t KERNEL_AUDIT_TOKEN = KERNEL_AUDIT_TOKEN_VALUE;
