// No concurrent waiters or port sets in these non-blocking queue probes.
#undef ip_release
#define ip_release(p) io_release(ip_to_object(p))
#define os_ref_panic_retain(...) resident_failed()
#define os_ref_release_raw(rc,g) _os_ref_release_inline(rc,1,g,memory_order_release,memory_order_acquire)
#define get_preemption_level() 0
static struct ipc_kmsg packets[MACH_PORT_QLIMIT_DEFAULT+1] __attribute__((aligned(256)));
#define ikm_require_aligned(k) task_check((k)>=packets && (k)<packets+MACH_PORT_QLIMIT_DEFAULT+1 && !((uintptr_t)(k)&255))
#define ipc_kmsg_descriptors_copyout_size(...) (resident_failed(),0)
#define ipc_kmsg_trace_send(...) ((void)0)
#define ipc_kmsg_destroy(...) resident_failed()
#define waitq_assert_wait64_leeway(...) (resident_failed(),THREAD_INTERRUPTED)
#define waitq_assert_wait64_locked(...) (resident_failed(),THREAD_INTERRUPTED)
#define waitq_wakeup64_one(...) (resident_failed(),KERN_FAILURE)
#define waitq_wakeup64_identify_locked(q,...) (task_check((q)==&endpoint.ip_waitq && port_locked),THREAD_NULL)
#define waitq_resume_identified_thread(...) resident_failed()
#define waitq_set_first_prepost(...) (resident_failed(),NULL)
#define waitq_clear_prepost_locked(q) task_check((q)==&endpoint.ip_waitq && port_locked && !endpoint.ip_messages.imq_msgcount)
#define waitq_clear_promotion_locked(q,t) task_check((q)==&endpoint.ip_waitq && port_locked)
#define waitq_unlock(q) do { task_check((q)==&endpoint.ip_waitq); ip_mq_unlock(&endpoint); } while (0)
#define waitq_is_valid(q) waitq_valid(q)
#define turnstile_prepare(...) (resident_failed(),NULL)
#define turnstile_update_inheritor_complete(...) resident_failed()
#define turnstile_complete(...) resident_failed()
#define turnstile_cleanup(...) resident_failed()
#define thread_set_pending_block_hint(...) resident_failed()
#define ipc_port_send_update_inheritor(...) resident_failed()
#define ipc_port_recv_update_inheritor(...) resident_failed()
#define thread_block(...) (resident_failed(),THREAD_INTERRUPTED)
#define clock_interval_to_deadline(...) resident_failed()
#undef KNOTE
#define KNOTE(k,hint) task_check(!(k)->slh_first && port_locked)
#undef counter_inc
static unsigned posted, removed;
static void account_message(counter_t *counter)
{
    task_check(current_thread()->t_tro->tro_task == kernel_task);
    if (counter == &kernel_task->messages_sent) ++posted;
    else {
        task_check(counter == &kernel_task->messages_received);
        ++removed;
    }
}
#define current_task() (current_thread()->t_tro->tro_task)
#define counter_inc(c) account_message(c)
