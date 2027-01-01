// Single CPU. An event FIFO or up to two distinct port priority queues.
// The port interlock belongs to the IPC unit. Its callback checks ownership.
static struct waitq channel;
static struct turnstile port_ts, relay_ts;
static struct waitq *wait_port;
static bool in_port_lock;
#ifndef C2Q_INTERLOCK
static thread_t locked_waiter;
static struct waitq *local_safeq(waitq_t q)
{
    // A timeout may pull the thread under its own lock without the port lock.
    check(wait_port && q.wq_q == wait_port && waitq_type(q) == WQT_PORT);
    check(in_port_lock || (locked_waiter && locked_waiter->waitq.wq_q == wait_port));
    check(q.wq_q->waitq_ts == &port_ts);
    return &port_ts.ts_waitq;
}
static bool local_queue(struct waitq *q)
{
    return q == &channel || q == &port_ts.ts_waitq || q == &relay_ts.ts_waitq;
}
static int channel_lock, wait_preempt;
static struct waitq *locked_queue;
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
    check((ticket == &channel.waitq_interlock || ticket == &port_ts.ts_waitq.waitq_interlock ||
           ticket == &relay_ts.ts_waitq.waitq_interlock) && !channel_lock);
    ticket->lck_valid = 1;
}
void waitq_lock(waitq_t q)
{
    check(!ml_get_interrupts_enabled() && local_queue(q.wq_q) && waitq_valid(q));
    take(&channel_lock);
    locked_queue = q.wq_q;
}
bool waitq_held(waitq_t q)
{
    if (wait_port && q.wq_q == wait_port) return in_port_lock;
    return channel_lock && locked_queue == q.wq_q;
}
void waitq_unlock(waitq_t q)
{
    check(waitq_held(q) && (!locked_waiter || (locked_waiter->state & TH_WAKING)));
    locked_queue = NULL;
    drop(&channel_lock);
}

#endif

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
#define turnstile_update_inheritor_locked(ts) check(((ts)==&port_ts || (ts)==&relay_ts) && !(ts)->ts_inheritor)
#define turnstile_kernel_update_inheritor_on_wake_locked(...) queue_failed()
#ifndef max
#define max(a,b) MAX(a,b)
#endif
#define waitq_stats_count_wait(...) ((void)0)
#define waitq_stats_count_wakeup(...) ((void)0)
#define waitq_set_first_prepost(...) (queue_failed(),NULL)
#define waitq_get_safeq(q) local_safeq(q)
static bool waitq_is_global(waitq_t q) { check(local_queue(q.wq_q)); return false; }
#define waitq_empty(...) (queue_failed(),false)
#define do_waitq_select_n_locked_sets(q,args) check(in_port_lock && (q).wq_q==wait_port && circle_queue_empty(&wait_port->waitq_links))
#define __waitq_invalid_panic(...) queue_failed()
// No running-queue migration. A current or waking fixed-priority thread
// may change its effective priority before it is placed on a run queue.
#undef KDBG
#define KDBG(...)
#define kdebug_enable 0
#define compute_timeshare_priority(t) (queue_failed(),0)
static void apply_fixed_priority(thread_t, int);
#define set_sched_pri(t,p,o) do { check((o)==SETPRI_DEFAULT); apply_fixed_priority(t,p); } while (0)
