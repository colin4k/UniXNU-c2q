// Linked only into the PSCI hotplug probe.
void queue_failed(void) { smp_fail(0x7400); }
extern void notify_boot(unsigned);
extern void ml_cpu_down(void);
struct hp_set {
    struct guarded_call first, second, local;
    unsigned id, epoch, order, local_fires, issued, tickets;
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

static unsigned ticket_base, queued;
static uint64_t deliveries;

void hp_batch_begin(unsigned n)
{
    empty_clock(0);
    REQUIRE_LOCK(!cpu_id() && n && n<=7);
    batch_n=n;
    ticket_base=clock_lock[0].next;
    queued=0;
    deliveries=0;
}
// All first tickets must be outstanding together, before any insertion.
// This rendezvous is outside the critical section and only used in this probe.
static __attribute__((noinline)) void hp_ticket(unsigned i,unsigned ticket)
{
    struct hp_set *p=&sets[i];
    unsigned t=ticket-ticket_base;
    if (!p->issued) {
        REQUIRE_LOCK(t<batch_n && ACQUIRE(&clock_lock[0].serving)==ticket_base);
        p->tickets=t;
        __atomic_fetch_add(&queued,1,__ATOMIC_ACQ_REL);
        while (ACQUIRE(&queued)<batch_n) __asm__ volatile("yield");
    } else {
        REQUIRE_LOCK(p->issued==1 && t>=batch_n && t<2*batch_n);
        p->tickets|=t<<8;
    }
    ++p->issued;
}
unsigned hp_tickets(unsigned i) { return sets[i].tickets; }

void hp_batch_check(unsigned epoch,uint64_t due)
{
    mpqueue_head_t *q=clock_queue(0);
    REQUIRE_LOCK(!cpu_id() && queued==batch_n && q->count==2*batch_n);
    REQUIRE_LOCK(clock_lock[0].next==ticket_base+q->count && clock_lock[0].serving==clock_lock[0].next);
    REQUIRE_LOCK(!deliveries && q->earliest_soft_deadline==due);
    timer_call_t head=priority_queue_min(&q->mpq_pqhead,struct timer_call,tc_pqlink);
    REQUIRE_LOCK(head && head->tc_pqlink.deadline==due);
    timer_call_t item;
    unsigned count=0;
    qe_foreach_element(item,&q->head,tc_qlink) {
        REQUIRE_LOCK(item->tc_soft_deadline==due && ++count<=q->count);
    }
    REQUIRE_LOCK(count==q->count);
    for (unsigned i=1;i<=batch_n;i++) {
        struct hp_set *p=&sets[i];
        REQUIRE_LOCK(p->epoch==epoch && !p->order && p->issued==2 && p->due==due);
        REQUIRE_LOCK(!p->first.owner && !p->second.owner);
        REQUIRE_LOCK(p->first.call.tc_queue==&q->head && p->second.call.tc_queue==&q->head);
    }
}
uint64_t hp_deliveries(void) { return deliveries; }
static bool complete_pair(struct hp_set *p)
{
    return p->order==21 || (batch_n && p->order==12);
}
static void migrated_callback(void *arg,void *token)
{
    struct hp_set *p=arg;
    unsigned i=p->id;
    REQUIRE_LOCK(!cpu_id() && i && i<8 && p==&sets[i] && ticks()>=p->due);
    REQUIRE_LOCK(batch_n ? i<=batch_n : i==ACQUIRE(&source_cpu));
    struct guarded_call *g=token;
    REQUIRE_LOCK(g==&p->first || g==&p->second);
    REQUIRE_LOCK(!g->owner && !g->call.tc_queue && !held_queues[0]);
    unsigned which=g==&p->first ? 1 : 2;
    REQUIRE_LOCK(g->call.tc_soft_deadline==p->due && p->order<=2 && p->order!=which);
    p->order=p->order*10+which;
    if (batch_n) deliveries=(deliveries<<4)|(2*(i-1)+which);
}
static void local_callback(void *arg,void *token)
{
    unsigned i=cpu_id();
    struct hp_set *p=&sets[i];
    REQUIRE_LOCK(i && arg==p && token==&p->local && ticks()>=p->local_due);
    REQUIRE_LOCK(!held_queues[i] && !p->local.owner && !p->local.call.tc_queue);
    REQUIRE_LOCK(++p->local_fires==p->epoch && complete_pair(p));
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
    p->id=i;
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
    p->issued=0;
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
    // Peers may still be inserting. Inspect shared queue metadata only after OFF.
    if (batch_n) REQUIRE_LOCK(p->issued==2);
    else {
        REQUIRE_LOCK(clock_queue(0)->count==2 && clock_queue(0)->earliest_soft_deadline==p->due);
        RELEASE(&source_cpu,i);
    }
    REQUIRE_LOCK(p->first.call.tc_queue==&clock_queue(0)->head);
    REQUIRE_LOCK(p->second.call.tc_queue==&clock_queue(0)->head);
    notify_boot(i);
    return KERN_SUCCESS;
}
uint64_t hp_dispatch(unsigned from)
{
    unsigned i=cpu_id();
    unsigned src=batch_n ? from : ACQUIRE(&source_cpu);
    REQUIRE_LOCK(from==src && (!i || i==src));
    timer_queue_expire_local(NULL);
    rtclock_timer_t *rt=&getCpuDatap()->rtclock_timer;
    if (rt->deadline!=UINT64_MAX) {
        REQUIRE_LOCK(!i && !sets[src].order && rt->deadline==sets[src].due);
        REQUIRE_LOCK(rt->queue.count==(batch_n ? 2*batch_n : 2) && rt->queue.earliest_soft_deadline==rt->deadline);
    } else {
        empty_clock(i);
        REQUIRE_LOCK(rt->queue.earliest_soft_deadline==UINT64_MAX);
        if (!i && batch_n) {
            for (unsigned j=1;j<=batch_n;j++) REQUIRE_LOCK(complete_pair(&sets[j]));
        } else REQUIRE_LOCK(complete_pair(&sets[src]));
    }
    return rt->deadline;
}
unsigned hp_rejoin(unsigned epoch,uint64_t due)
{
    unsigned i=cpu_id();
    struct hp_set *p=&sets[i];
    REQUIRE_LOCK(getCpuDatap()->cpu_number==i);
    REQUIRE_LOCK(i && !getCpuDatap()->cpu_running && p->epoch==epoch && complete_pair(p));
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
