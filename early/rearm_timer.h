// QEMU supplies CPU selection, locks and the clock. XNU owns the two
// queue representations, cancellation, migration and callback dispatch.
static cpu_data_t clock_cpu[8];
static struct processor clock_proc[8];
static struct ticket_lock clock_lock[8];
static unsigned held_queues[8];
#ifdef C2Q_HOTPLUG
static bool live_mode;
static unsigned live_scan;
static void hp_live_locked(void);
// Only CPU 1 sets and reads moving_call, during the first two shutdowns.
static struct guarded_call *moving_call;
static void hp_moving(struct guarded_call *);
static void hp_publish(struct guarded_call *);
static void hp_contended(struct guarded_call *);
#endif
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
#ifdef C2Q_HOTPLUG
    if (queue==clock_queue(0)) return 0;
    if (live_mode && !cpu_id() && queue==clock_queue(1)) return 1;
    REQUIRE_LOCK(queue==clock_queue(cpu_id()));
    return cpu_id();
#else
    unsigned i=worker_id();
    if (queue==clock_queue(i)) return i;
    REQUIRE_LOCK(queue==clock_queue(i+1));
    return i+1;
#endif
}
// Force two real lock orders. The scanner holds the old queue until
// the other CPU owns the call and has a pending ticket for that queue.
struct collision {
    struct guarded_call target;
    unsigned scanning, pending, finished;
    unsigned canceled, rearmed, fired, detached;
    unsigned token[8];
};
static struct collision collisions[8];
static unsigned scan_gate[8], edit_gate[8];
static unsigned expire_skips[8], migrate_skips[8];
#define timer_queue_expire_lock_skips expire_skips[cpu_id()]
#define timer_queue_migrate_lock_skips migrate_skips[cpu_id()]
#undef timer_call_entry_dequeue_async

static bool during_expiry(unsigned epoch) { return ((epoch-1)&2)!=0; }
static void scan_locked(struct collision *c,unsigned epoch)
{
#ifdef C2Q_HOTPLUG
    REQUIRE_LOCK(live_mode && cpu_id()==1 && held_queues[1]==2);
#else
    REQUIRE_LOCK(held_queues[cpu_id()]==((during_expiry(epoch)?1u:3u)<<worker_id()));
#endif
    RELEASE(&c->scanning,epoch);
    await_epoch(&c->pending,epoch);
    REQUIRE_LOCK(ACQUIRE(&c->target.owner)==(cpu_id()^1)+1);
}
static void edit_queued(struct collision *c,unsigned epoch,unsigned ticket)
{
    REQUIRE_LOCK(ACQUIRE(&c->target.owner)==cpu_id()+1);
    REQUIRE_LOCK(ticket==ACQUIRE(&clock_lock[cpu_id()^1].serving)+1);
    RELEASE(&c->pending,epoch);
}
static void check_detached(struct collision *c,mpqueue_head_t *q)
{
    timer_call_t target=&c->target.call;
    REQUIRE_LOCK(target->tc_queue==&q->head && target->tc_async_dequeue);
    timer_call_t item;
    unsigned count=0;
    qe_foreach_element(item,&q->head,tc_qlink) {
        REQUIRE_LOCK(item!=target && ++count<=q->count);
    }
    REQUIRE_LOCK(count==q->count);
    REQUIRE_LOCK(priority_queue_min(&q->mpq_pqhead,struct timer_call,tc_pqlink)!=target);
    ++c->detached;
}
#ifdef C2Q_HOTPLUG
static unsigned batch_n;
static void hp_ticket(unsigned,unsigned);
#endif
static void clock_take(mpqueue_head_t *q)
{
    unsigned i=clock_index(q), cpu=cpu_id();
    struct collision *c=&collisions[worker_id()];
    REQUIRE_LOCK(!held_queues[cpu] || (i&1 && held_queues[cpu]==(1u<<(i-1))));
#ifdef C2Q_HOTPLUG
    if (cpu==1 && !i && moving_call) hp_moving(moving_call);
    // Reserve the first boot-queue ticket for the in-progress expiry scan.
    if (live_mode && cpu && !i) await_epoch(&live_scan,1);
#endif
    unsigned ticket=issue(&clock_lock[i]);
#ifdef C2Q_HOTPLUG
    if (!i && cpu && batch_n) hp_ticket(cpu,ticket);
#endif
    unsigned editing=edit_gate[cpu];
    if (editing) {
        REQUIRE_LOCK(i==(cpu^1));
        edit_gate[cpu]=0;
        edit_queued(c,editing,ticket);
    }
    acquire_ticket(&clock_lock[i],ticket);
    held_queues[cpu]|=1u<<i;
    if (editing) check_detached(c,q);
    if (scan_gate[cpu] && i==cpu) {
        unsigned epoch=scan_gate[cpu];
        scan_gate[cpu]=0;
#ifdef C2Q_HOTPLUG
        if (!cpu) {
            hp_live_locked();
            return;
        }
#endif
        scan_locked(c,epoch);
    }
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
#ifdef C2Q_HOTPLUG
    if (cpu_id()==1 && g==moving_call) {
        hp_publish(g);
        return;
    }
#endif
    RELEASE(&g->owner,0);
}
#undef current_processor
#define current_processor() (&clock_proc[cpu_id()])
#undef getCpuDatap
#define getCpuDatap() (&clock_cpu[cpu_id()])
#ifdef C2Q_HOTPLUG
#undef cpu_datap
int master_cpu=0;
static cpu_data_t *boot_clock(int number)
{
    REQUIRE_LOCK(number==0 && clock_cpu[0].cpu_running);
    return &clock_cpu[number];
}
#define cpu_datap(cpu) boot_clock(cpu)
#endif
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
#ifdef C2Q_HOTPLUG
// Keep simple_lock_try nonblocking. Only the selected blocking acquisition
// can wait, and the probe checks both the expected owner and transfer phase.
static void hp_call_lock(struct guarded_call *g)
{
    if (!call_try(g)) hp_contended(g);
}
#define simple_lock(p,...) hp_call_lock(GUARDED(p))
#else
#define simple_lock(p,...) REQUIRE_LOCK(call_try(GUARDED(p)))
#endif
#define simple_unlock(p) call_drop(GUARDED(p))
int serverperfmode;
static uint64_t ticks(void) { return __builtin_arm_rsr64("cntvct_el0"); }
#define mach_absolute_time() ticks()
