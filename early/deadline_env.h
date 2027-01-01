// Private CPU timer queue. No coalescing, migration or long-term timers.
#undef simple_lock_init
#define simple_lock_init(...) check(!call_lock)
#undef simple_lock
#define simple_lock(...) take(&call_lock)
#undef cpu_datap
#define cpu_datap(...) (queue_failed(),(cpu_data_t *)NULL)
#define timer_call_slop(...) 0
#define timer_call_past_deadline_timer_handle(...) (queue_failed(),0)
#define timer_longterm_enqueue_unlocked(...) NULL
#define timer_longterm_dequeued_locked(...) queue_failed()
#undef TIMER_ASSERT
#define TIMER_ASSERT 0
#undef TIMER_TRACE
#define TIMER_TRACE 0
#undef KERNEL_DEBUG_CONSTANT_IST
#define KERNEL_DEBUG_CONSTANT_IST(...)
#define waitq_stats_count_clear_wakeup(...) ((void)0)
#ifndef C2Q_INTERLOCK
#define waitq_lock_wait(...) queue_failed()
bool waitq_lock_reserve(waitq_t q, uint32_t *ticket)
{
    check(locked_waiter && !channel_lock && ticket);
    waitq_lock(q);
    return true;
}

#endif

// Accounting adapters for thread_unblock.
#undef CONFIG_SCHED_AUTO_JOIN
#define CONFIG_SCHED_AUTO_JOIN 0
#undef SCHED_TRACE_THREAD_WAKEUPS
#define SCHED_TRACE_THREAD_WAKEUPS 0
#undef KPERF
#define KPERF 0
#undef DTRACE_SCHED2
#define DTRACE_SCHED2(...)
#undef KTRC
#define KTRC(...)
#define ml_get_power_state(irq,idle) do { *(irq)=false; *(idle)=false; } while (0)
#define thread_get_tag_internal(...) 0
#define ledger_credit_thread(...) queue_failed()
#define mach_approximate_time() mach_absolute_time()
#define thread_allowed_for_handoff(...) (queue_failed(),false)
#define run_count_incr(t) (check(locked_waiter == (t)),1u)
uint32_t sched_run_buckets[TH_BUCKET_MAX];
static const uint64_t timer_deadline_tracking_bin_1, timer_deadline_tracking_bin_2;
