// Single CPU with IRQs masked. Keep the two worker allocations separate
// from the bootstrap thread. The RO records are ordinary fixture memory.
extern void queue_failed(void) __attribute__((noreturn));
static void verify(bool ok) { if (!ok) queue_failed(); }
#undef assert
#define assert(x) verify(!!(x))
#undef panic
#define panic(...) queue_failed()
static struct worker_storage {
    thread_t thread;
    struct thread_ro ro;
    struct io_stat_info io;
    uintptr_t stack;
    unsigned ipc, freed;
} workers[2], *slot;
static unsigned locks, ledger_refs;
enum { GLOBAL_LOCK = 1, TASK_LOCK = 2, WORKER_LOCK = 4 };
static void acquire(unsigned bit)
{
    verify(!locks || (locks == GLOBAL_LOCK && bit == TASK_LOCK));
    locks |= bit;
}
static void release(unsigned bit)
{
    verify(locks == bit || (locks == (GLOBAL_LOCK | TASK_LOCK) && bit == TASK_LOCK));
    locks &= ~bit;
}
queue_head_t threads;
int threads_count;
static struct thread init_thread;
static const struct thread_requested_policy default_thread_requested_policy;
#define zone_require_ro(id,size,p) verify((p)==&workers[0].ro || (p)==&workers[1].ro)
#define __thread_ro_circularity_panic(...) queue_failed()
#undef zalloc_flags
#define zalloc_flags(z,f) slot->thread
#undef zalloc_ro
#define zalloc_ro(z,f) (&slot->ro)
#undef zalloc_ro_update_elem
#define zalloc_ro_update_elem(z,p,t) (*(p)=*(t))
#undef zfree_ro
#define zfree_ro(z,p) __builtin_memset(p,0,sizeof(*(p)))
#undef zfree
#define zfree(z,p) verify((p)==slot->thread)
#undef kalloc_data
#define kalloc_data(s,f) (&slot->io)
#undef kfree_data
#define kfree_data(p,s) verify((p)==&slot->io)
#define uthread_cred_free(p) verify(!(p) || (p)==(struct ucred *)&cred_marker)
static thread_t vm_pageout_scan_thread;
#define ctid_table_init() queue_failed()
#define ctid_table_add(t) verify((t)==slot->thread)
#undef os_ref_init_count_raw
#define os_ref_init_count_raw(p,g,n) os_atomic_store(p,n,relaxed)
#define machine_thread_create(t,p,f) verify(!(f) && (p)==kernel_task && (t)==slot->thread)
#define machine_thread_process_signature(...) ((void)0)
#define machine_thread_inherit_taskwide(...) ((void)0)
#define machine_thread_destroy(...) ((void)0)
static unsigned cred_marker;
#define uthread_init(p,u,r,w) do { \
    verify(!(w) && (p)==kernel_task); \
    (r)->tro_proc=task_get_proc_raw(p); (r)->tro_cred=(struct ucred *)&cred_marker; \
} while (0)
#define uthread_cleanup(...) ((void)0)
#define uthread_destroy(...) ((void)0)
#undef thread_lock_init
#undef wake_lock_init
#define thread_lock_init(...) ((void)0)
#define wake_lock_init(...) ((void)0)
#define lck_mtx_init(...) ((void)0)
#define lck_mtx_destroy(...) ((void)0)
#define ipc_thread_init(p,t,r,o) verify((o)==IPC_THREAD_INIT_NONE && !slot->ipc++)
#define ipc_thread_disable(t) verify(slot->ipc++==1)
#define ipc_thread_terminate(t) verify(slot->ipc++==2)
#define lck_mtx_lock(...) acquire(GLOBAL_LOCK)
#define lck_mtx_unlock(...) release(GLOBAL_LOCK)
#undef task_lock
#undef task_unlock
#define task_lock(p) (verify((p)==kernel_task),acquire(TASK_LOCK))
#define task_unlock(p) (verify((p)==kernel_task),release(TASK_LOCK))
#undef thread_mtx_lock
#undef thread_mtx_unlock
#define thread_mtx_lock(t) (verify((t)==slot->thread),acquire(WORKER_LOCK))
#define thread_mtx_unlock(t) (verify((t)==slot->thread),release(WORKER_LOCK))
#define task_reference_grp(p,g) os_atomic_inc(&(p)->ref_count.ref_count,relaxed)
#define act_set_astledger(...) queue_failed()
#define ledger_instantiate(...) LEDGER_NULL
#define ledger_entry_setactive(...) queue_failed()
#define ledger_reference(l) (verify((l)==kernel_task->ledger),++ledger_refs)
#define recount_thread_init(...) ((void)0)
#define timer_call_alloc(...) NULL
#define kpc_thread_create(...) ((void)0)
#undef SCHED
#define SCHED(name) sched_traditional_##name
#define sched_traditional_update_thread_bucket(...) ((void)0)
#define thread_recompute_sched_pri(t,f) ((t)->sched_pri=(t)->base_pri)
#define machine_switch_perfcontrol_state_update(...) queue_failed()
#define mach_approximate_time() (queue_failed(),0)
#define thread_group_init_thread(...) ((void)0)
#define sched_thread_mode_demote(...) queue_failed()
#define thread_policy_create(...) ((void)0)
#define turnstile_alloc() ((struct turnstile *)&slot->io)
#define turnstile_compact_id_get() 0
#define kdebug_enable 0
#define kdbg_trace_data(...) queue_failed()
#define kdebug_proc_name_args(...) queue_failed()
#undef KDBG_RELEASE
#define KDBG_RELEASE(...) queue_failed()
#undef DTRACE_PROC1
#define DTRACE_PROC1(...) ((void)0)
#define debug_task 0
#define stack_alloc(t) machine_stack_attach(t,slot->stack)
#define exc_resource_threads_enabled false
#define SENDING_NOTIFICATION__TASK_HAS_TOO_MANY_THREADS(...) queue_failed()
#define task_threadmax CONFIG_THREAD_MAX
#define task_is_a_corpse(t) (verify((t)==kernel_task),false)
#define task_ro_flags_get(t) (verify((t)==kernel_task),0)
#define sched_tick 0
#define sched_clutch_thread_pri_shift(t,b) INT8_MAX
