// QEMU-only substitutes for facilities outside the single-CPU experiment.
extern void queue_failed(void) __attribute__((noreturn));
static struct processor test_proc;
static mpqueue_head_t longterm;
static mpqueue_head_t *timer_longterm_queue = &longterm;
static uint64_t timer_scan_limit_abs;
static int queue_lock, call_lock;
static void check(int ok) { if (!ok) queue_failed(); }
static int take(int *lock) { check(!*lock); return *lock = 1; }
static void drop(int *lock) { check(*lock); *lock = 0; }
#undef PERCPU_GET_RELATIVE
#define PERCPU_GET_RELATIVE(...) (&test_proc)
#undef current_processor
#define current_processor() (&test_proc)
#undef KDBG_RELEASE
#define KDBG_RELEASE(...)
#undef SCHED_STATS_INC
#define SCHED_STATS_INC(...)
#undef TIMER_KDEBUG_TRACE
#define TIMER_KDEBUG_TRACE(...)
#undef TCOAL_DEBUG
#define TCOAL_DEBUG(...)
#define DBG(...)
#undef CONFIG_DTRACE
#define CONFIG_DTRACE 0
#define timer_queue_lock_spin(q) take(&queue_lock)
#define timer_queue_unlock(q) drop(&queue_lock)
#undef simple_lock_try
#define simple_lock_try(...) take(&call_lock)
#undef simple_unlock
#define simple_unlock(...) drop(&call_lock)
#define timer_call_entry_dequeue_async(...) queue_failed()
#define timer_call_trace_cancel(...)
#define timer_call_trace_expire_entry(...)
#define timer_call_trace_expire_return(...)
#define timer_resort_threshold(...) (queue_failed(),0)
#undef counter_inc
#define counter_inc(...) queue_failed()
#define timer_scan_interval_abs 0
#undef splclock
#define splclock() (check(!ml_get_interrupts_enabled()),0)
#undef splx
#define splx(s) check(!(s) && !ml_get_interrupts_enabled())
#define ClearIdlePop(...) queue_failed()
#define clock_absolutetime_interval_to_deadline(...) queue_failed()
