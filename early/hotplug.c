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
static struct {
    uint64_t start, due, canceled, locked, seed, published, first, last, returned;
    unsigned writers, fired, initial, after_sgi;
    bool hold_seed;
} live;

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
        REQUIRE_LOCK(t<batch_n && ACQUIRE(&clock_lock[0].serving)==ticket_base-(live_mode ? 1u : 0u));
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
// Final shutdown. CPU 0 cancels a timer on CPU 1 while shutdown holds
// its queue lock, then scans its own queue while every secondary inserts.
extern void hp_word(uint64_t);
extern void hp_live_signal(unsigned);

static void canceled_callback(void *arg,void *token)
{
    (void)arg; (void)token;
    queue_failed();
}
static uint64_t live_due(unsigned i,unsigned which)
{
    // Second entries in ascending CPU order, then first entries in reverse.
    if (which==2) return live.start-2*batch_n+i-1;
    return i==1 ? live.due : live.start-i;
}
static void live_callback(void *arg,void *token)
{
    struct hp_set *p=arg;
    unsigned i=p->id;
    REQUIRE_LOCK(!cpu_id() && i && i<=batch_n && p==&sets[i]);
    struct guarded_call *g=token;
    REQUIRE_LOCK(g==&p->first || g==&p->second);
    unsigned which=g==&p->first ? 1 : 2;
    uint64_t now=ticks(), due=live_due(i,which);
    REQUIRE_LOCK(live.published && !held_queues[0] && !g->owner && !g->call.tc_queue);
    REQUIRE_LOCK(now>=due && g->call.tc_soft_deadline==due && g->call.tc_pqlink.deadline==due);
    unsigned k=live.fired++;
    REQUIRE_LOCK(k<2*batch_n && i==(k<batch_n ? k+1 : 2*batch_n-k));
    REQUIRE_LOCK(which==(k<batch_n ? 2 : 1));
    deliveries=(deliveries<<4)|(2*(i-1)+which);
    if (!k) live.first=now;
    if (live.fired==2*batch_n) live.last=now;
}
static void hp_live_locked(void)
{
    REQUIRE_LOCK(live_mode && held_queues[0]==1 && clock_queue(0)->count==1);
    ticket_base=clock_lock[0].serving+1;
    REQUIRE_LOCK(ticket_base==clock_lock[0].next);
    RELEASE(&live_scan,1);
    await_epoch(&queued,batch_n);
    REQUIRE_LOCK(ACQUIRE(&clock_lock[0].next)==ticket_base+batch_n);
    live.locked=ticks();
}
static void seed_callback(void *arg,void *token)
{
    REQUIRE_LOCK(!cpu_id() && arg==&live && token==&sets[0].local && !held_queues[0]);
    REQUIRE_LOCK(live.locked && !live.seed && !sets[0].local.call.tc_queue);
    live.seed=ticks();
    // XNU drops the queue lock around callbacks. Keep this scan open
    // until every writer has released both the queue and its call lock.
    unsigned mask=(2u<<batch_n)-2;
    while (ACQUIRE(&live.writers)!=mask) __asm__ volatile("yield");
    live.published=ticks();
    if (live.hold_seed) {
        while (ticks()<live.due) __asm__ volatile("yield");
    }
    REQUIRE_LOCK(clock_queue(0)->count==2*batch_n && clock_lock[0].next==ticket_base+2*batch_n);
    REQUIRE_LOCK(clock_lock[0].serving==clock_lock[0].next && !live.fired);
}
uint64_t hp_live_begin(unsigned n,unsigned hold_seed)
{
    hp_batch_begin(n);
    live_mode=true;
    live.hold_seed=hold_seed;
    live.start=ticks();
    live.due=live.start+__builtin_arm_rsr64("cntfrq_el0")/40;
    timer_call_setup(&sets[0].local.call,seed_callback,&live);
    add_timer(&sets[0].local,live.start-2*n-1,TIMER_CALL_LOCAL);
    return live.due;
}
void hp_live_depart(void)
{
    unsigned i=cpu_id();
    struct hp_set *p=&sets[i];
    empty_clock(i);
    REQUIRE_LOCK(i && getCpuDatap()->cpu_running && complete_pair(p));
    p->issued=0;
    if (i==1) {
        struct guarded_call *target=&collisions[0].target;
        timer_call_setup(&target->call,canceled_callback,NULL);
        add_timer(target,live.start,0);
    }
    timer_call_setup(&p->first.call,live_callback,p);
    timer_call_setup(&p->second.call,live_callback,p);
    add_timer(&p->first,live_due(i,1),0);
    add_timer(&p->second,live_due(i,2),0);
    if (i==1) scan_gate[1]=1;
    ml_cpu_down();
    empty_clock(i);
    REQUIRE_LOCK(!getCpuDatap()->cpu_running && !timer_queue_shutdown_discarded);
}
static void live_check(uint64_t next)
{
    mpqueue_head_t *q=clock_queue(0);
    REQUIRE_LOCK(!cpu_id() && !expire_skips[0] && q->earliest_soft_deadline==next);
    if (next==UINT64_MAX) {
        REQUIRE_LOCK(live.fired==2*batch_n && live.last>=live.due);
        empty_clock(0);
    } else {
        REQUIRE_LOCK(next==live.due && live.fired+1==2*batch_n && q->count==1);
        REQUIRE_LOCK(priority_queue_min(&q->mpq_pqhead,struct timer_call,tc_pqlink)==&sets[1].first.call);
    }
}
void hp_live_scan(void)
{
    struct collision *c=&collisions[0];
    await_epoch(&c->scanning,1);
    edit_gate[0]=1;
    REQUIRE_LOCK(timer_call_cancel(&c->target.call));
    REQUIRE_LOCK(c->detached==1 && timer_queue_shutdown_lock_skips==1);
    REQUIRE_LOCK(!c->target.call.tc_queue && !c->target.call.tc_async_dequeue && !c->target.owner);
    REQUIRE_LOCK(!timer_call_cancel(&c->target.call));
    live.canceled=ticks();
    scan_gate[0]=1;
    timer_queue_expire_local(NULL);
    live.returned=ticks();
    live.initial=live.fired;
    live_check(getCpuDatap()->rtclock_timer.deadline);
}
void hp_live_report(void)
{
    hp_word(live.start); hp_word(live.due); hp_word(live.canceled); hp_word(live.locked);
    hp_word(live.seed); hp_word(live.published); hp_word(live.first); hp_word(live.returned);
    hp_word(live.last); hp_word(live.initial); hp_word(live.after_sgi);
    hp_word(timer_queue_shutdown_lock_skips); hp_word(collisions[0].detached);
    hp_word(live.writers); hp_word(deliveries);
    for (unsigned i=1;i<=batch_n;i++) hp_word(sets[i].tickets);
}

// Exercise one timer across callback, re-registration and CPU shutdown.
// Epoch 1 cancels the migrated entry. Epoch 2 replaces it on the boot CPU.
struct handoff {
    struct guarded_call slot;
    unsigned token[4];
    unsigned ready, active, updated, resumed, moving, waiting, finished;
    uint64_t entered, miss, armed, replaced, exited, held, blocked, published;
    uint64_t acquired, edited, fired, done, sequence;
};
static struct handoff cases[2];

static struct handoff *handoff_for(struct guarded_call *g)
{
    REQUIRE_LOCK(g==&cases[0].slot || g==&cases[1].slot);
    return g==&cases[0].slot ? &cases[0] : &cases[1];
}
static void handoff_callback(void *arg,void *token)
{
    struct handoff *r=arg;
    struct guarded_call *g=&r->slot;
    REQUIRE_LOCK(!cpu_id() && !held_queues[0] && !g->owner && !g->call.tc_queue);
    REQUIRE_LOCK(ticks()>=g->call.tc_soft_deadline);
    if (token==&r->token[0]) {
        REQUIRE_LOCK(!r->sequence);
        r->sequence=1;
        r->entered=ticks();
        RELEASE(&r->active,1);
        await_epoch(&r->updated,1);
        // XNU captured the old parameters before dropping the locks.
        REQUIRE_LOCK(g->call.tc_param1==&r->token[2] && g->call.tc_queue==&clock_queue(1)->head);
        r->exited=ticks();
    } else {
        REQUIRE_LOCK(r==&cases[1] && token==&r->token[3] && r->sequence==1);
        REQUIRE_LOCK(r->edited && !r->fired);
        r->fired=ticks();
        r->sequence=14;
    }
}
static void handoff_edit(struct handoff *r)
{
    timer_call_t call=&r->slot.call;
    RELEASE(&r->ready,1);
    await_epoch(&r->active,1);
    REQUIRE_LOCK(!timer_call_cancel(call));
    r->miss=ticks();
    uint64_t step=__builtin_arm_rsr64("cntfrq_el0");
    REQUIRE_LOCK(!timer_call_enter_with_leeway(call,&r->token[1],r->miss+2*step,0,0,false));
    r->armed=ticks();
    REQUIRE_LOCK(timer_call_enter_with_leeway(call,&r->token[2],r->miss+step,0,0,false));
    REQUIRE_LOCK(call->tc_pqlink.deadline==r->miss+step && clock_queue(1)->count==1);
    REQUIRE_LOCK(!r->exited && !r->slot.owner);
    r->replaced=ticks();
    RELEASE(&r->updated,1);
    await_epoch(&r->resumed,1);
}
// Called between the source dequeue and the destination queue lock.
static void hp_moving(struct guarded_call *g)
{
    struct handoff *r=handoff_for(g);
    REQUIRE_LOCK(!held_queues[1] && !getCpuDatap()->cpu_running && g->owner==2);
    REQUIRE_LOCK(!r->held && !g->call.tc_queue && g->call.tc_param1==&r->token[2]);
    r->held=ticks();
    RELEASE(&r->moving,1);
    await_epoch(&r->waiting,1);
}
// A real failed try precedes the wait. Re-read the queue only after taking
// the call lock, so the caller sees the destination rather than a stale link.
static void hp_contended(struct guarded_call *g)
{
    struct handoff *r=handoff_for(g);
    REQUIRE_LOCK(!cpu_id() && !held_queues[0] && ACQUIRE(&r->moving)==1);
    REQUIRE_LOCK(ACQUIRE(&g->owner)==2 && !r->blocked);
    r->blocked=ticks();
    RELEASE(&r->waiting,1);
    while (!call_try(g)) __asm__ volatile("yield");
    r->acquired=ticks();
    REQUIRE_LOCK(r->published && g->call.tc_queue==&clock_queue(0)->head);
    REQUIRE_LOCK(g->call.tc_param1==&r->token[2] && !g->call.tc_async_dequeue);
}
static void hp_publish(struct guarded_call *g)
{
    struct handoff *r=handoff_for(g);
    REQUIRE_LOCK(!held_queues[1] && r->blocked && !r->published);
    REQUIRE_LOCK(g->call.tc_queue==&clock_queue(0)->head && clock_queue(0)->count==1);
    r->published=ticks();
    moving_call=NULL;
    RELEASE(&g->owner,0);
    // Isolate this result before transferring the ordinary pair.
    await_epoch(&r->finished,1);
}
void hp_handoff(unsigned epoch)
{
    struct handoff *r=&cases[epoch-1];
    timer_call_t call=&r->slot.call;
    await_epoch(&r->ready,1);
    empty_clock(0);
    timer_call_setup(call,handoff_callback,r);
    REQUIRE_LOCK(!timer_call_enter_with_leeway(call,&r->token[0],ticks(),0,0,false));
    timer_queue_expire_local(NULL);
    empty_clock(0);
    REQUIRE_LOCK(r->exited && r->sequence==1);
    RELEASE(&r->resumed,1);
    await_epoch(&r->moving,1);
    if (epoch==1) {
        REQUIRE_LOCK(timer_call_cancel(call));
        r->edited=ticks();
        REQUIRE_LOCK(!timer_call_cancel(call));
    } else {
        REQUIRE_LOCK(timer_call_enter_with_leeway(call,&r->token[3],ticks(),0,0,false));
        r->edited=ticks();
        REQUIRE_LOCK(clock_queue(0)->count==1 && call->tc_param1==&r->token[3]);
    }
    timer_queue_expire_local(NULL);
    empty_clock(0);
    REQUIRE_LOCK(!call->tc_queue && !call->tc_async_dequeue && !r->slot.owner);
    REQUIRE_LOCK(r->acquired && r->sequence==(epoch==1 ? 1 : 14));
    REQUIRE_LOCK(getCpuDatap()->rtclock_timer.deadline==UINT64_MAX && !expire_skips[0]);
    r->done=ticks();
    RELEASE(&r->finished,1);
}
void hp_handoff_report(void)
{
    for (unsigned k=0;k<2;k++) {
        struct handoff *r=&cases[k];
        hp_word(r->entered); hp_word(r->miss); hp_word(r->armed); hp_word(r->replaced);
        hp_word(r->exited); hp_word(r->held); hp_word(r->blocked); hp_word(r->published);
        hp_word(r->acquired); hp_word(r->edited); hp_word(r->fired); hp_word(r->done);
        hp_word(r->sequence);
    }
}

void hp_depart(unsigned epoch,uint64_t due)
{
    unsigned i=cpu_id();
    struct hp_set *p=&sets[i];
    empty_clock(i);
    REQUIRE_LOCK(i && getCpuDatap()->cpu_running && p->local_fires+1==epoch);
    bool race=i==1 && epoch<=2;
    if (race) handoff_edit(&cases[epoch-1]);
    p->epoch=epoch;
    p->order=0;
    p->issued=0;
    p->due=due;
    // XNU requires LOCAL calls to be canceled before shutdown in debug builds.
    add_timer(&p->local,due,TIMER_CALL_LOCAL);
    add_timer(&p->first,due,0);
    add_timer(&p->second,due,0);
    REQUIRE_LOCK(timer_call_cancel(&p->local.call) && !p->local.call.tc_queue);
    REQUIRE_LOCK(clock_queue(i)->count==(race ? 3 : 2));
    if (race) moving_call=&cases[epoch-1].slot;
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
    if (live_mode) {
        hp_live_signal(i);
        REQUIRE_LOCK(!(__atomic_fetch_or(&live.writers,1u<<i,__ATOMIC_ACQ_REL)&(1u<<i)));
    } else notify_boot(i);
    return KERN_SUCCESS;
}
uint64_t hp_dispatch(unsigned from)
{
    unsigned i=cpu_id();
    unsigned src=batch_n ? from : ACQUIRE(&source_cpu);
    REQUIRE_LOCK(from==src && (!i || i==src));
    timer_queue_expire_local(NULL);
    rtclock_timer_t *rt=&getCpuDatap()->rtclock_timer;
    if (live_mode) {
        live_check(rt->deadline);
        if (!live.after_sgi) live.after_sgi=live.fired;
        return rt->deadline;
    }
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
