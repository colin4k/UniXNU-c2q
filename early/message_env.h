// Separate packet storage for each port, including blocked sends.
#undef ip_release
#define ip_release(p) io_release(ip_to_object(p))
#define os_ref_panic_retain(...) resident_failed()
#define os_ref_release_raw(rc,g) _os_ref_release_inline(rc,1,g,memory_order_release,memory_order_acquire)
#define get_preemption_level() 0
static struct ipc_kmsg packet_storage[2][DUAL_SEND_COUNT] __attribute__((aligned(256)));
#define packets (packet_storage[endpoint_index])
#define ikm_require_aligned(k) task_check((k)>=packets && (k)<packets+DUAL_SEND_COUNT && !((uintptr_t)(k)&255))
#define ipc_kmsg_descriptors_copyout_size(...) (resident_failed(),0)
#define ipc_kmsg_trace_send(...) ((void)0)
#define ipc_kmsg_destroy(...) resident_failed()
#define waitq_set_first_prepost(...) (resident_failed(),NULL)
#define waitq_clear_prepost_locked(q) task_check((q)==&endpoint.ip_waitq && port_locked && !endpoint.ip_messages.imq_msgcount)
#define waitq_unlock(q) do { task_check((q)==&endpoint.ip_waitq); ip_mq_unlock(&endpoint); } while (0)
#define waitq_is_valid(q) waitq_valid(q)
#undef KNOTE
#define KNOTE(k,hint) task_check(!(k)->slh_first && port_locked)
#undef counter_inc
static bool chained;
static unsigned posted, removed, in_flight[2];
static void account_message(counter_t *counter)
{
    task_check(current_thread()->t_tro->tro_task == kernel_task);
    if (counter == &kernel_task->messages_sent) {
        ++posted;
        if (chained) ++in_flight[endpoint_index];
    } else {
        task_check(counter == &kernel_task->messages_received);
        ++removed;
        if (chained) {
            task_check(in_flight[endpoint_index]);
            --in_flight[endpoint_index];
        }
    }
}
#define current_task() (current_thread()->t_tro->tro_task)
#define counter_inc(c) account_message(c)
