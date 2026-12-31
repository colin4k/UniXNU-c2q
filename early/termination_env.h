// Only the two private queues may be signalled. A drains both on its own
// stack, with interrupts masked. No asynchronous wakeup or cancellation.
static struct mpsc_daemon_queue thread_terminate_queue, thread_deallocate_queue;
queue_head_t terminated_threads;
static queue_head_t crashed_threads_queue;
int terminated_threads_count;
static unsigned wakes, preempt, exit_locks;
static void thread_deallocate_enqueue(thread_t);
void thread_deallocate_complete(thread_t);
static void signal_queue(mpsc_daemon_queue_t dq)
{
    verify(preempt == 1 && !locks && !exit_locks);
    unsigned bit = dq == &thread_terminate_queue ? 1 : 2;
    verify(bit == 1 || dq == &thread_deallocate_queue);
    verify(!(wakes & bit));
    wakes |= bit;
}
#define _mpsc_daemon_queue_wakeup(q) signal_queue(q)
#define _mpsc_queue_wait_for_enqueuer(p) (queue_failed(),NULL)
#undef disable_preemption
#undef enable_preemption
#define disable_preemption() verify(!preempt++)
#define enable_preemption() verify(preempt-- == 1)
#undef assert_wait
#define assert_wait(...) queue_failed()
#undef thread_wakeup
#define thread_wakeup(...) queue_failed()
#undef KDBG_RELEASE
#define KDBG_RELEASE(...) ((void)0)
#undef OS_REFCNT_DEBUG
#define OS_REFCNT_DEBUG 0
static struct os_refgrp thread_refgrp;
#define __debug_only
#define os_ref_panic_underflow(...) queue_failed()
#define pal_thread_terminate_self(t) verify((t) == current_thread() && !(t)->active)
#undef DTRACE_PROC
#define DTRACE_PROC(...) ((void)0)
#define get_bsdtask_info(t) NULL
#define thread_sched_call(t,c) verify(!(t)->sched_call && !(c))
#undef splsched
#undef splx
#define splsched() 0
#define splx(s) verify(!exit_locks)
#undef thread_lock
#undef thread_unlock
#define thread_lock(t) verify((t) == slot->thread && !exit_locks++)
#define thread_unlock(t) verify((t) == slot->thread && exit_locks-- == 1)
#define thread_depress_abort_locked(...) ((void)0)
#define thread_reset_pcs_ack_IPI(...) ((void)0)
#define thead_remove_taskwatch(...) ((void)0)
#define work_interval_thread_terminate(...) ((void)0)
#define thread_policy_reset(...) ((void)0)
#define bank_swap_thread_bank_ledger(t,l) verify(!(t)->t_bankledger && !(l))
#define bsd_hasthreadname(...) false
#define bsd_getthreadname(...) queue_failed()
#define kernel_debug_string_simple(...) queue_failed()
#define coalitions_remove_task(t) verify((t)==kernel_task)
#define proc_encode_exit_exception_code(...) (queue_failed(),0)
#define proc_exit(...) queue_failed()
#define get_exception_from_corpse_crashinfo(...) (queue_failed(),0)
#define task_deliver_crash_notification(...) queue_failed()
#define ipc_task_reset(...) queue_failed()
#define ipc_task_enable(...) queue_failed()
#define delay(...) queue_failed()
#define timer_call_cancel(...) (queue_failed(),false)
#define stack_free_reserved(t) verify((t)->reserved_stack == slot->stack && (t)->kernel_stack == slot->stack)
extern void worker_handoff(thread_t) __attribute__((noreturn));
static void block_exiting(thread_continue_t) __attribute__((noreturn));
#define thread_block(c) block_exiting((thread_continue_t)(c))
#define thread_suspended queue_failed
#define thread_affinity_terminate(...) queue_failed()
#define ipc_thread_port_unpin(port) verify(!(port))
#define thread_wait(...) queue_failed()
#define cause_ast_check(...) queue_failed()
#define kpc_thread_destroy(...) ((void)0)
#define proc_thread_qos_deallocate(...) ((void)0)
#define ledger_dereference(l) verify((l)==kernel_task->ledger && ledger_refs-- > 0)
#define turnstile_deallocate(ts) verify((void *)(ts)==&slot->io)
#define turnstile_compact_id_put(id) verify(!(id))
#define ipc_voucher_release(...) queue_failed()
#define thread_group_release(...) queue_failed()
#define stack_free(t) verify(current_thread()!=(t) && machine_stack_detach(t)==slot->stack)
#define recount_thread_deinit(...) ((void)0)
#define task_deallocate_grp(t,g) verify((t)==kernel_task && os_atomic_dec(&(t)->ref_count.ref_count,relaxed)>=2)
#define timer_call_free(t) verify(!(t))
#define ctid_table_remove(t) verify((t)==slot->thread)
#undef zfree
#define zfree(z,t) verify((t)==slot->thread && !slot->freed++)
#undef simple_lock
#undef simple_unlock
#define simple_lock(...) queue_failed()
#define simple_unlock(...) queue_failed()
#define recount_task_rollup_thread(...) ((void)0)
#define ml_gpu_stat(...) 0
#define thread_update_qos_cpu_time(...) ((void)0)
#define thread_get_tag(...) 0
#define uthread_joiner_port(...) (queue_failed(),0)
#define copyoutmap_atomic32(...) queue_failed()
#define uthread_joiner_wake(...) queue_failed()
#define timer_stop(...) ((void)0)
#define sched_traditional_run_count_decr(t) 0
#undef CONFIG_SCHED_AUTO_JOIN
#define CONFIG_SCHED_AUTO_JOIN 0
#define machine_thread_going_off_core(t,term,ts,b) verify(term && current_thread() != (t))
#undef KERNEL_DEBUG_CONSTANT_IST
#define KERNEL_DEBUG_CONSTANT_IST(...) ((void)0)
#undef wake_unlock
#define wake_unlock(t) verify(!exit_locks && (t)==slot->thread)
