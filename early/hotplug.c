// Linked only into the PSCI hotplug probe. One departing CPU at a time.
void queue_failed(void) { smp_fail(0x7400); }
extern void notify_boot(unsigned);
extern void ml_cpu_down(void);
struct hp_set {
    struct guarded_call first, second, local;
    unsigned epoch, order, local_fires;
    uint64_t due, local_due;
};
static struct hp_set sets[8];
static unsigned source_cpu;

static void empty_clock(unsigned i)
{
    mpqueue_head_t *q=clock_queue(i);
    REQUIRE_LOCK(!q->count && queue_empty(&q->head));
    REQUIRE_LOCK(!priority_queue_min(&q->mpq_pqhead,struct timer_call,tc_pqlink));
    REQUIRE_LOCK(clock_lock[i].next==clock_lock[i].serving && !held_queues[i]);
}

static void migrated_callback(void *arg,void *token)
{
    unsigned i=ACQUIRE(&source_cpu);
    struct hp_set *p=&sets[i];
    REQUIRE_LOCK(!cpu_id() && i && arg==p && ticks()>=p->due);
    struct guarded_call *g=p->order ? &p->first : &p->second;
    REQUIRE_LOCK(token==g && !g->owner && !g->call.tc_queue && !held_queues[0]);
    REQUIRE_LOCK(g->call.tc_soft_deadline==p->due && p->order<=2);
    p->order=p->order*10+(g==&p->first ? 1 : 2);
}
static void local_callback(void *arg,void *token)
{
    unsigned i=cpu_id();
    struct hp_set *p=&sets[i];
    REQUIRE_LOCK(i && arg==p && token==&p->local && ticks()>=p->local_due);
    REQUIRE_LOCK(!held_queues[i] && !p->local.owner && !p->local.call.tc_queue);
    REQUIRE_LOCK(++p->local_fires==p->epoch && p->order==21);
}
void hp_init(void)
{
    unsigned i=cpu_id();
    rtclock_timer_t *rt=&getCpuDatap()->rtclock_timer;
    if (!i) timer_scan_limit_abs=60*__builtin_arm_rsr64("cntfrq_el0");
    getCpuDatap()->cpu_number=i;
    getCpuDatap()->cpu_running=true;
    rt->deadline=UINT64_MAX;
    queue_init(&rt->queue.head);
    priority_queue_init(&rt->queue.mpq_pqhead);
    rt->queue.earliest_soft_deadline=UINT64_MAX;
    struct hp_set *p=&sets[i];
    timer_call_setup(&p->first.call,migrated_callback,p);
    timer_call_setup(&p->second.call,migrated_callback,p);
    timer_call_setup(&p->local.call,local_callback,p);
}
static void add_timer(struct guarded_call *g,uint64_t due,unsigned flags)
{
    REQUIRE_LOCK(!timer_call_enter_with_leeway(&g->call,g,due,0,flags,false));
    REQUIRE_LOCK(g->call.tc_queue==&clock_queue(cpu_id())->head && g->call.tc_pqlink.deadline==due);
}
void hp_depart(unsigned epoch,uint64_t due)
{
    unsigned i=cpu_id();
    struct hp_set *p=&sets[i];
    empty_clock(i);
    REQUIRE_LOCK(i && getCpuDatap()->cpu_running && p->local_fires+1==epoch);
    p->epoch=epoch;
    p->order=0;
    p->due=due;
    // XNU requires LOCAL calls to be canceled before shutdown in debug builds.
    add_timer(&p->local,due,TIMER_CALL_LOCAL);
    add_timer(&p->first,due,0);
    add_timer(&p->second,due,0);
    REQUIRE_LOCK(timer_call_cancel(&p->local.call) && !p->local.call.tc_queue);
    REQUIRE_LOCK(clock_queue(i)->count==2);
    ml_cpu_down();
    REQUIRE_LOCK(!getCpuDatap()->cpu_running && !timer_queue_shutdown_lock_skips);
    REQUIRE_LOCK(!timer_queue_shutdown_discarded);
    empty_clock(i);
}
static kern_return_t hp_xcall(unsigned target,void (*fn)(void *),void *arg)
{
    unsigned i=cpu_id();
    struct hp_set *p=&sets[i];
    REQUIRE_LOCK(!target && fn==timer_queue_expire_local && arg==(void *)&ml_cpu_down);
    REQUIRE_LOCK(!getCpuDatap()->cpu_running && !clock_queue(i)->count);
    REQUIRE_LOCK(clock_queue(0)->count==2 && clock_queue(0)->earliest_soft_deadline==p->due);
    REQUIRE_LOCK(p->first.call.tc_queue==&clock_queue(0)->head);
    REQUIRE_LOCK(p->second.call.tc_queue==&clock_queue(0)->head);
    RELEASE(&source_cpu,i);
    notify_boot(i);
    return KERN_SUCCESS;
}
uint64_t hp_dispatch(unsigned from)
{
    unsigned i=cpu_id();
    unsigned src=ACQUIRE(&source_cpu);
    REQUIRE_LOCK(from==src && (!i || i==src));
    timer_queue_expire_local(NULL);
    rtclock_timer_t *rt=&getCpuDatap()->rtclock_timer;
    if (rt->deadline!=UINT64_MAX) {
        REQUIRE_LOCK(!i && !sets[src].order && rt->deadline==sets[src].due);
        REQUIRE_LOCK(rt->queue.count==2 && rt->queue.earliest_soft_deadline==rt->deadline);
    } else {
        empty_clock(i);
        REQUIRE_LOCK(sets[src].order==21 && rt->queue.earliest_soft_deadline==UINT64_MAX);
    }
    return rt->deadline;
}
unsigned hp_rejoin(unsigned epoch,uint64_t due)
{
    unsigned i=cpu_id();
    struct hp_set *p=&sets[i];
    REQUIRE_LOCK(getCpuDatap()->cpu_number==i);
    REQUIRE_LOCK(i && !getCpuDatap()->cpu_running && p->epoch==epoch && p->order==21);
    empty_clock(i);
    REQUIRE_LOCK(!p->first.call.tc_queue && !p->second.call.tc_queue && !p->local.call.tc_queue);
    rtclock_timer_t *rt=&getCpuDatap()->rtclock_timer;
    // Shutdown drains entries. Invalidate cached deadlines without reinitializing the heap.
    rt->deadline=rt->queue.earliest_soft_deadline=UINT64_MAX;
    getCpuDatap()->cpu_running=true;
    p->local_due=due;
    add_timer(&p->local,due,TIMER_CALL_LOCAL);
    REQUIRE_LOCK(rt->deadline==due && rt->queue.count==1);
    return p->order;
}
unsigned hp_check_local(void)
{
    unsigned i=cpu_id();
    empty_clock(i);
    REQUIRE_LOCK(sets[i].local_fires==sets[i].epoch);
    return sets[i].local_fires;
}

#undef BootCpuData
#define BootCpuData clock_cpu[0]
#define cpu_xcall(cpu,fn,arg) hp_xcall(cpu,fn,(void *)(arg))
#define cpu_signal_handler_internal(x) REQUIRE_LOCK((x) && !held_queues[cpu_id()])
#undef panic
#define panic(...) queue_failed()
