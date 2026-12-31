// Single CPU, private WQT_QUEUE only. No allocation, promotion, timeout,
// port sets or turnstiles. All simulated locks must balance with IRQs masked.
static struct waitq channel;
static int channel_lock, wait_preempt;
static thread_t locked_waiter;
static void lock_waiter(thread_t t)
{
    check(!ml_get_interrupts_enabled() && !locked_waiter && t);
    locked_waiter = t;
}
static void unlock_waiter(thread_t t)
{
    check(locked_waiter == t);
    locked_waiter = NULL;
}
static void init_ticket(hw_lck_ticket_t *ticket)
{
    check(ticket == &channel.waitq_interlock && !channel_lock);
    ticket->lck_valid = 1;
}
void waitq_lock(waitq_t q)
{
    check(!ml_get_interrupts_enabled() && q.wq_q == &channel && waitq_type(q) == WQT_QUEUE);
    take(&channel_lock);
}
bool waitq_held(waitq_t q) { return q.wq_q == &channel && channel_lock; }
void waitq_unlock(waitq_t q)
{
    check(waitq_held(q) && !locked_waiter);
    drop(&channel_lock);
}

#undef hw_lck_ticket_init
#define hw_lck_ticket_init(ticket,...) init_ticket(ticket)
#undef hw_lck_ticket_init_locked
#define hw_lck_ticket_init_locked(...) queue_failed()
#undef thread_lock
#define thread_lock(t) lock_waiter(t)
#undef thread_unlock
#define thread_unlock(t) unlock_waiter(t)
#undef splsched
#define splsched() splclock()
#undef disable_preemption
#define disable_preemption() take(&wait_preempt)
#undef enable_preemption
#define enable_preemption() drop(&wait_preempt)
#undef SCHED_HYGIENE_DEBUG
#define SCHED_HYGIENE_DEBUG 0
#undef ml_set_interrupts_enabled
#define ml_set_interrupts_enabled(...) queue_failed()
#undef DTRACE_SCHED
#define DTRACE_SCHED(...)
#undef is_kerneltask
#define is_kerneltask(...) (queue_failed(),false)
#undef turnstile_stats_update
#define turnstile_stats_update(...)
#define turnstile_waitq_add_thread_priority_queue(...) queue_failed()
#define turnstile_recompute_priority_locked(...) queue_failed()
#define turnstile_update_inheritor_locked(...) queue_failed()
#define waitq_stats_count_wait(...) ((void)0)
#define waitq_stats_count_wakeup(...) ((void)0)
#define waitq_set_first_prepost(...) (queue_failed(),NULL)
#define waitq_get_safeq(...) (queue_failed(),(struct waitq *)NULL)
static bool waitq_is_global(waitq_t q) { check(q.wq_q == &channel); return false; }
#define waitq_empty(...) (queue_failed(),false)
#define waitq_prioq_iterate_locked(...) queue_failed()
#define do_waitq_select_n_locked_sets(...) queue_failed()
#define timer_call_enter_with_leeway(...) (queue_failed(),false)
#define __waitq_invalid_panic(...) queue_failed()
#define maybe_adjust_thread_pri(t,flags,q) check(!((flags) & WAITQ_PROMOTE_PRIORITY))
