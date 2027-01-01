// One namespace with up to two live ports. Unsupported
// side effects must fail the guest rather than silently skipping work.
#undef OS_REFCNT_DEBUG
#define OS_REFCNT_DEBUG 0
#define __debug_only
#undef first_free
#undef os_ref_init_count_mask
#define os_ref_panic_underflow(...) resident_failed()
static struct os_refgrp is_refgrp;
static struct ipc_space namespace;
static struct ipc_entry entries[IPC_ENTRY_TABLE_MIN];
static struct ipc_port endpoints[2];
static bool live_ports[2];
static unsigned endpoint_index;
#define endpoint (endpoints[endpoint_index])
#define port_live (live_ports[endpoint_index])
static bool space_locked, port_locked, reading, retired_table, space_freed;
static void select_endpoint(unsigned index)
{
    task_check(index < 2 && !space_locked && !port_locked && !reading);
    endpoint_index = index;
}
static unsigned destroyed, no_senders;
static ipc_entry_table_t new_table(unsigned n, unsigned flags)
{
    task_check(n == IPC_ENTRY_TABLE_MIN && (flags & Z_ZERO) && !retired_table);
    return (ipc_entry_table_t)entries;
}
struct kalloc_result __kalloc_array_decode(vm_address_t array)
{
    task_check(array == (uintptr_t)entries);
    return (struct kalloc_result){.addr = entries, .size = sizeof(entries)};
}
#define ipc_entry_table_alloc_by_count(n,f) new_table(n,f)
#define ipc_space_alloc() (&namespace)
#define ipc_space_free(s) do { task_check((s)==&namespace && retired_table && !space_freed); space_freed=true; } while (0)
#define ipc_space_retire_table(t) do { task_check((t)==(ipc_entry_table_t)entries && !reading && !retired_table); retired_table=true; } while (0)
#define ipc_space_check_limit_exceeded(s) task_check((s)==&namespace && space_locked)
#define ipc_entry_grow_table(...) (resident_failed(),KERN_NO_SPACE)
#define ipc_right_terminate(...) resident_failed()
#define ipc_space_lock_sleep(...) resident_failed()
static void space_lock(ipc_space_t s, bool lock)
{
    task_check(s == &namespace && !space_freed && space_locked != lock && !reading);
    space_locked = lock;
}
#define ipc_space_lock(s) space_lock(s,true)
#define ipc_space_unlock(s) space_lock(s,false)
#define random_bool_init(...) ((void)0)
// Deterministic test inputs for the free list and generation roll points.
static unsigned seed;
#define random_bool_gen_bits(g,e,n,b) ((++seed) & ((1u<<(b))-1))
#undef KERNEL_DEBUG_CONSTANT
#define KERNEL_DEBUG_CONSTANT(...) ((void)0)
#undef smr_ipc_enter
#undef smr_ipc_leave
#define smr_ipc_enter() do { task_check(!reading && !space_locked && !port_locked); reading=true; } while (0)
#define smr_ipc_leave() do { task_check(reading); reading=false; } while (0)
static ipc_object_t new_object(unsigned type, unsigned flags)
{
    task_check(!port_live && !port_locked && !space_locked && type == IOT_PORT && (flags & Z_ZERO));
    __builtin_memset(&endpoint,0,sizeof(endpoint));
    port_live = true;
    return ip_to_object(&endpoint);
}
#undef io_alloc
#define io_alloc(t,f) new_object(t,f)
#define ipc_object_free(...) resident_failed()
static bool lock_port(ipc_object_t o, bool lock)
{
    task_check(o == ip_to_object(&endpoint) && port_live && lock != port_locked);
    port_locked = lock;
    return true;
}
#define ipc_object_lock(o,t) lock_port(o,true)
#define ipc_object_unlock(o) lock_port(o,false)
#define ipc_object_lock_allow_invalid(o) (task_check(reading),lock_port(o,true))
#undef io_lock_held
#define io_lock_held(o) task_check(port_locked && (o)==ip_to_object(&endpoint))
#undef hw_lck_ticket_init_locked
#undef hw_lck_ticket_init
static void init_port_ticket(hw_lck_ticket_t *ticket)
{
    task_check(ticket == &endpoint.ip_waitq.waitq_interlock && !ticket->lck_valid);
    ticket->lck_valid = 1;
    lock_port(ip_to_object(&endpoint),true);
}
#define hw_lck_ticket_init_locked(l,g) init_port_ticket(l)
#define hw_lck_ticket_init(...) resident_failed()
#define current_task_early() (resident_failed(),kernel_task)
#define task_is_hardened_binary(...) (resident_failed(),false)
#define ipc_port_init_debug(...) ((void)0)
#define klist_init(k) __builtin_memset(k,0,sizeof(*(k)))
#define __ipc_port_translate_receive_panic(...) resident_failed()
#define ipc_pset_destroy(...) resident_failed()
#define mach_port_guard_exception_pinned(...) resident_failed()
#define mach_port_guard_exception(...) resident_failed()
#define ipc_hash_delete(...) resident_failed()
#define ipc_right_request_cancel(...) (resident_failed(),IP_NULL)
#define ipc_notify_send_once_and_unlock(...) resident_failed()
#define ipc_notify_port_deleted(...) resident_failed()
#undef ip_release
#define ip_release(...) resident_failed()
#define waitq_unlink_all_locked(...) resident_failed()
static void changed(ipc_space_t s) { task_check(s == &namespace && port_locked); }
#define ipc_mqueue_changed(s,q) changed(s)
#define ipc_port_timestamp() (destroyed+1)
static bool retire_queue(ipc_mqueue_t mq)
{
    task_check(mq == &endpoint.ip_messages && port_locked && waitq_valid(&endpoint.ip_waitq));
    task_check(!mq->imq_msgcount && ipc_kmsg_queue_empty(&mq->imq_messages));
    endpoint.ip_waitq.waitq_interlock.lck_valid = 0;
    return false;
}
#define ipc_mqueue_destroy_locked(m,l) retire_queue(m)
#define ipc_notify_no_senders_prepare(p) (task_check(!(p)->ip_nsrequest && !(p)->ip_srights),++no_senders,(ipc_notify_nsenders_t){0})
#define ipc_notify_no_senders_emit(n) task_check(!(n).ns_notify)
static void dispose_port(ipc_port_t p);
#define ipc_port_destroy(p) dispose_port(p)

bool ipc_probe_held(waitq_t q)
{
    return q.wq_q == &endpoint.ip_waitq && port_locked;
}
void __ipc_port_inactive_panic(ipc_port_t p) { resident_failed(); }
void __ipc_right_delta_overflow_panic(ipc_port_t p,natural_t *field,int delta) { resident_failed(); }
