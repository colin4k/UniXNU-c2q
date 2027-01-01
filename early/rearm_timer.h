// QEMU supplies CPU selection, locks and the clock. XNU owns the two
// queue representations, cancellation, migration and callback dispatch.
static cpu_data_t clock_cpu[8];
static struct processor clock_proc[8];
static struct ticket_lock clock_lock[8];
static unsigned held_queues[8];
struct guarded_call {
    struct timer_call call;
    unsigned owner;
};
static mpqueue_head_t *clock_queue(unsigned cpu)
{
    return &clock_cpu[cpu].rtclock_timer.queue;
}
static unsigned clock_index(mpqueue_head_t *queue)
{
    unsigned i=worker_id();
    if (queue==clock_queue(i)) return i;
    REQUIRE_LOCK(queue==clock_queue(i+1));
    return i+1;
}
static void clock_take(mpqueue_head_t *q)
{
    unsigned i=clock_index(q), cpu=cpu_id();
    REQUIRE_LOCK(!held_queues[cpu] || (i&1 && held_queues[cpu]==(1u<<(i-1))));
    acquire_ticket(&clock_lock[i],issue(&clock_lock[i]));
    held_queues[cpu]|=1u<<i;
}
static void clock_drop(mpqueue_head_t *q)
{
    unsigned i=clock_index(q), cpu=cpu_id();
    REQUIRE_LOCK(held_queues[cpu]&(1u<<i));
    held_queues[cpu]&=~(1u<<i);
    release_ticket(&clock_lock[i]);
}
static bool call_try(struct guarded_call *g)
{
    unsigned free=0;
    return __atomic_compare_exchange_n(&g->owner,&free,cpu_id()+1,false,
                                       __ATOMIC_ACQUIRE,__ATOMIC_RELAXED);
}
static void call_drop(struct guarded_call *g)
{
    REQUIRE_LOCK(ACQUIRE(&g->owner)==cpu_id()+1);
    RELEASE(&g->owner,0);
}
#undef current_processor
#define current_processor() (&clock_proc[cpu_id()])
#undef getCpuDatap
#define getCpuDatap() (&clock_cpu[cpu_id()])
#define timer_set_deadline(d) (getCpuDatap()->rtclock_timer.deadline=(d))
// Preserve the programmed cutoff if TCG deschedules a vCPU during registration.
#undef timer_call_past_deadline_timer_handle
#define timer_call_past_deadline_timer_handle(d,now) (d)
#undef timer_queue_lock_spin
#undef timer_queue_unlock
#define timer_queue_lock_spin(q) clock_take(q)
#define timer_queue_unlock(q) clock_drop(q)
#undef simple_lock_init
#undef simple_lock
#undef simple_lock_try
#undef simple_unlock
#define GUARDED(p) __container_of(__container_of(p,struct timer_call,tc_lock),struct guarded_call,call)
#define simple_lock_init(p,...) REQUIRE_LOCK(!GUARDED(p)->owner)
#define simple_lock_try(p,...) call_try(GUARDED(p))
#define simple_lock(p,...) REQUIRE_LOCK(call_try(GUARDED(p)))
#define simple_unlock(p) call_drop(GUARDED(p))
int serverperfmode;
static uint64_t ticks(void) { return __builtin_arm_rsr64("cntvct_el0"); }
#define mach_absolute_time() ticks()
