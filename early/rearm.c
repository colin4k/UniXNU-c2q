// One worker migrates between two CPUs. Timer delivery records survive
// reuse of the same XNU timer_call. All slot changes hold the worker lock.
extern void stream_enqueue(unsigned,unsigned);
extern unsigned stream_pick(unsigned,unsigned);
extern void stream_detach(unsigned,unsigned);
void queue_failed(void) { smp_fail(0x7103); }
static bool local_queue(struct waitq *q) { return q==&channel; }
#define turnstile_waitq_add_thread_priority_queue(...) queue_failed()
#define turnstile_recompute_priority_locked(...) queue_failed()
#define sched_thread_promote_reason(...) queue_failed()
#define sched_thread_unpromote_reason(...) queue_failed()
static void apply_fixed_priority(thread_t t,int pri) { queue_failed(); }

enum { EMPTY, ARMED, PENDING, FIRING, RETIRED };
struct delivery {
    uint64_t deadline;
    unsigned generation, state;
};
struct worker {
    struct guarded_call wait, migrant, remote;
    unsigned ready, transferred, fired, moved, removed, blocked, dispatches;
    uint64_t cutoff;
    struct delivery slot[2];
    unsigned generation, published, taken, canceled;
};
static struct worker workers[8];
static struct worker *self(void) { return &workers[worker_id()]; }
static event64_t key(unsigned g)
{
    return ((event64_t)(16*g+worker_id())<<32)|0xc2;
}
static struct delivery *slot(unsigned g) { return &self()->slot[(g-1)&1]; }

static bool schedule_call(timer_call_t call,void *param,uint64_t deadline,
                          uint64_t leeway,uint32_t flags,boolean_t limited)
{
    struct worker *w=self();
    REQUIRE_LOCK(locked_waiter==job_thread(worker_id()) && call==&w->wait.call);
    unsigned g=++w->generation;
    struct delivery *d=slot(g);
    REQUIRE_LOCK((d->state==EMPTY || d->state==RETIRED) && d->generation==(g>2 ? g-2 : 0));
    REQUIRE_LOCK(locked_waiter->wait_timer_active==((g-1)&1));
    d->deadline=deadline;
    d->generation=g;
    d->state=ARMED;
    bool active=timer_call_enter_with_leeway(call,param,deadline,leeway,flags,limited);
    REQUIRE_LOCK(!active && call->tc_queue==&clock_queue(cpu_id())->head);
    REQUIRE_LOCK(call->tc_soft_deadline==deadline && call->tc_pqlink.deadline==deadline);
    return active;
}
static bool cancel_call(timer_call_t call)
{
    struct worker *w=self();
    REQUIRE_LOCK(locked_waiter==job_thread(worker_id()) && call==&w->wait.call);
    REQUIRE_LOCK((w->generation&1) && slot(w->generation)->state==PENDING);
    REQUIRE_LOCK(++w->canceled==(w->generation+1)/2);
    bool removed=timer_call_cancel(call);
    REQUIRE_LOCK(!removed && !call->tc_queue);
    return removed;
}
static void rearm_claim(void *,void *);
static void migrated_fire(void *arg,void *token)
{
    struct worker *w=self();
    REQUIRE_LOCK(arg==w && cpu_id()==worker_id() && !held_queues[cpu_id()]);
    REQUIRE_LOCK(token==&w->migrant && !w->migrant.call.tc_queue && !w->migrant.owner);
    REQUIRE_LOCK(ticks()>=w->cutoff && w->migrant.call.tc_soft_deadline==w->cutoff);
    REQUIRE_LOCK(++w->fired==ACQUIRE(&w->transferred));
}

// The original registration carries NULL. A replacement gets its own
// token and is allowed to fire exactly once, only on the editing CPU.
static void replacement_fire(void *arg,void *token)
{
    struct collision *c=&collisions[worker_id()];
    unsigned epoch=ACQUIRE(&c->finished);
    REQUIRE_LOCK(arg==c && epoch && epoch<=8 && !(epoch&1));
    REQUIRE_LOCK(token==&c->token[epoch-1] && (cpu_id()&1)==during_expiry(epoch));
    REQUIRE_LOCK(!held_queues[cpu_id()] && !c->target.owner);
    REQUIRE_LOCK(!c->target.call.tc_queue && !c->target.call.tc_async_dequeue);
    REQUIRE_LOCK(ticks()>=c->target.call.tc_soft_deadline);
    REQUIRE_LOCK(++c->fired==epoch/2 && c->fired==c->rearmed);
}
static void install_conflict(unsigned epoch,uint64_t due)
{
    struct collision *c=&collisions[worker_id()];
    REQUIRE_LOCK(ACQUIRE(&c->finished)==epoch-1 && !c->target.call.tc_queue);
    REQUIRE_LOCK(!timer_call_enter_with_leeway(&c->target.call,NULL,due,0,0,false));
}
static void edit_conflict(unsigned epoch)
{
    unsigned i=cpu_id();
    struct collision *c=&collisions[worker_id()];
    timer_call_t call=&c->target.call;
    await_epoch(&c->scanning,epoch);
    REQUIRE_LOCK((i&1)==during_expiry(epoch) && !held_queues[i]);
    edit_gate[i]=epoch;
    if (epoch&1) {
        REQUIRE_LOCK(timer_call_cancel(call));
        REQUIRE_LOCK(!call->tc_queue && !call->tc_async_dequeue);
        ++c->canceled;
    } else {
        // A can use the current PPI deadline. B will shorten its new
        // registration once the worker computes its next wait deadline.
        uint64_t deadline=self()->cutoff;
        if (i&1) deadline+=__builtin_arm_rsr64("cntfrq_el0");
        REQUIRE_LOCK(timer_call_enter_with_leeway(call,&c->token[epoch-1],deadline,0,0,false));
        REQUIRE_LOCK(call->tc_queue==&clock_queue(i)->head && !call->tc_async_dequeue);
        REQUIRE_LOCK(call->tc_soft_deadline==deadline && call->tc_param1==&c->token[epoch-1]);
        ++c->rearmed;
    }
    REQUIRE_LOCK(!edit_gate[i] && !held_queues[i] && !c->target.owner && c->detached==epoch);
    RELEASE(&c->finished,epoch);
}
static void scan_complete(unsigned epoch)
{
    struct collision *c=&collisions[worker_id()];
    REQUIRE_LOCK(!scan_gate[cpu_id()]);
    await_epoch(&c->finished,epoch);
    REQUIRE_LOCK(c->detached==epoch && c->canceled+c->rearmed==epoch);
}
static void shorten_replacement(unsigned epoch,uint64_t due)
{
    struct collision *c=&collisions[worker_id()];
    timer_call_t call=&c->target.call;
    REQUIRE_LOCK(call->tc_queue==&clock_queue(cpu_id())->head && !call->tc_async_dequeue);
    REQUIRE_LOCK(timer_call_enter_with_leeway(call,&c->token[epoch-1],due,0,0,false));
    REQUIRE_LOCK(clock_queue(cpu_id())->count==2 && call->tc_pqlink.deadline==due);
}

// B moves two calls onto A's existing deadline. One must fire on A,
// while B cancels the other remotely before A enables its timer.
void rearm_transfer(unsigned epoch)
{
    struct worker *w=self();
    unsigned i=cpu_id();
    REQUIRE_LOCK(i&1);
    await_epoch(&w->ready,epoch);
    REQUIRE_LOCK(ACQUIRE(&w->ready)==epoch && w->fired==epoch-1);
    mpqueue_head_t *from=clock_queue(i), *to=clock_queue(i-1);
    timer_call_t first=&w->migrant.call, last=&w->remote.call;
    uint64_t due=w->cutoff, later=due+__builtin_arm_rsr64("cntfrq_el0");
    REQUIRE_LOCK(!from->count && to->count==1 && to->earliest_soft_deadline==due);
    REQUIRE_LOCK(timer_queue_migrate(from,to)==-2);
    REQUIRE_LOCK(!timer_call_enter_with_leeway(first,&w->migrant,due,0,0,false));
    REQUIRE_LOCK(!timer_call_enter_with_leeway(last,&w->remote,later,0,TIMER_CALL_LOCAL,false));
    int rc=timer_queue_migrate(from,to);
    REQUIRE_LOCK(rc==-3 && from->count==2 && to->count==1);
    REQUIRE_LOCK(first->tc_queue==&from->head && last->tc_queue==&from->head);
    ++w->blocked;
    REQUIRE_LOCK(timer_call_enter_with_leeway(last,&w->remote,later,0,0,false));
    bool collide=!during_expiry(epoch);
    bool replaced=collide && !(epoch&1);
    if (collide) {
        install_conflict(epoch,later);
        scan_gate[i]=epoch;
    }
    rc=timer_queue_migrate(from,to);
    if (collide) scan_complete(epoch);
    unsigned count=3+replaced;
    REQUIRE_LOCK(rc==2 && to->count==count && !from->count && queue_empty(&from->head));
    REQUIRE_LOCK(!priority_queue_min(&from->mpq_pqhead,struct timer_call,tc_pqlink));
    REQUIRE_LOCK(from->earliest_soft_deadline==UINT64_MAX && to->earliest_soft_deadline==due);
    REQUIRE_LOCK(first->tc_queue==&to->head && last->tc_queue==&to->head);
    w->moved+=rc;
    REQUIRE_LOCK(timer_call_cancel(last) && !last->tc_queue && to->count==count-1);
    REQUIRE_LOCK(!timer_call_cancel(last) && to->count==count-1 && !held_queues[i]);
    timer_call_t head=priority_queue_min(&to->mpq_pqhead,struct timer_call,tc_pqlink);
    REQUIRE_LOCK(head==(replaced ? &collisions[i-1].target.call : first));
    ++w->removed;
    getCpuDatap()->rtclock_timer.deadline=UINT64_MAX;
    RELEASE(&w->transferred,epoch);
    if (!collide) edit_conflict(epoch);
}
// Both producers have stopped touching this queue before the idle CPU
// arms its PPI. Cross-check the ARM deadline against the heap root.
uint64_t rearm_next(void)
{
    rtclock_timer_t *rt=&getCpuDatap()->rtclock_timer;
    timer_call_t head=priority_queue_min(&rt->queue.mpq_pqhead,struct timer_call,tc_pqlink);
    REQUIRE_LOCK(head && rt->deadline==head->tc_pqlink.deadline);
    REQUIRE_LOCK(rt->queue.earliest_soft_deadline==rt->deadline);
    return rt->deadline;
}
void rearm_expire(unsigned g,uint64_t due)
{
    struct worker *w=self();
    rtclock_timer_t *rt=&getCpuDatap()->rtclock_timer;
    REQUIRE_LOCK(g==w->generation && rt->deadline==due && ticks()>=due);
    unsigned epoch=(g+1)/2;
    bool collide=(g&1) && during_expiry(epoch);
    bool replacement=!(epoch&1) && ((cpu_id()&1)==during_expiry(epoch));
    REQUIRE_LOCK(rt->queue.count==1+(g&1)+collide+replacement);
    REQUIRE_LOCK(rt->queue.earliest_soft_deadline==due);
    if (collide) scan_gate[cpu_id()]=epoch;
    rt->deadline=timer_queue_expire(&rt->queue,ticks());
    if (collide) scan_complete(epoch);
    if (replacement) REQUIRE_LOCK(collisions[worker_id()].fired==epoch/2);
    REQUIRE_LOCK(rt->deadline==UINT64_MAX && !rt->queue.count && queue_empty(&rt->queue.head));
    REQUIRE_LOCK(!w->wait.call.tc_queue && slot(g)->state==PENDING && w->dispatches==g);
    REQUIRE_LOCK(w->fired==(g+1)/2 && !held_queues[cpu_id()]);
}
unsigned rearm_metric(unsigned id,unsigned metric)
{
    struct worker *w=&workers[id];
    switch (metric) {
    case 0: return w->blocked;
    case 1: return w->moved;
    case 2: return w->removed;
    case 3: return w->fired;
    case 4: return w->dispatches;
    case 5: return migrate_skips[id+1];
    case 6: return expire_skips[id];
    case 7: return collisions[id].detached;
    case 8: return collisions[id].canceled;
    case 9: return collisions[id].rearmed;
    case 10: return collisions[id].fired;
    default: queue_failed();
    }
}

#define timer_call_enter_with_leeway schedule_call
#define timer_call_cancel cancel_call

void rearm_init(unsigned n)
{
    timer_scan_limit_abs=60*__builtin_arm_rsr64("cntfrq_el0");
    for (unsigned i=0;i<n;i++) {
        clock_cpu[i].cpu_running=true;
        clock_cpu[i].rtclock_timer.deadline=UINT64_MAX;
        mpqueue_head_t *q=clock_queue(i);
        queue_init(&q->head);
        priority_queue_init(&q->mpq_pqhead);
        q->earliest_soft_deadline=UINT64_MAX;
    }
    waitq_init(&channel,WQT_QUEUE,SYNC_POLICY_FIFO);
    for (unsigned id=0;id<n;id+=2) {
        thread_t t=job_thread(id);
        REQUIRE_LOCK(t->thread_magic==THREAD_MAGIC);
        t->state=TH_RUN;
        t->options=THREAD_ABORTSAFE;
        t->started=true;
        t->sched_mode=TH_MODE_FIXED;
        struct worker *w=&workers[id];
        t->wait_timer=&w->wait.call;
        struct collision *c=&collisions[id];
        timer_call_setup(&c->target.call,replacement_fire,c);
        timer_call_setup(t->wait_timer,rearm_claim,w);
        timer_call_setup(&w->migrant.call,migrated_fire,w);
        timer_call_setup(&w->remote.call,migrated_fire,w);
    }
}
void rearm_register(unsigned g,uint64_t deadline)
{
    thread_t t=job_thread(worker_id());
    REQUIRE_LOCK(t==current_thread() && t->state==TH_RUN && !t->__runq.runq);
    REQUIRE_LOCK(self()->generation+1==g && self()->taken==g-1 && waitq_wait_possible(t));
    REQUIRE_LOCK(!t->wait_timer_armed && !HERE.queue && !locked_waiter);
    HERE.reserved=HERE.released=HERE.retaken=0;
    REQUIRE_LOCK(waitq_assert_wait64(&channel,key(g),THREAD_ABORTSAFE,deadline)==THREAD_WAITING);
    REQUIRE_LOCK(t->state==(TH_RUN|TH_WAIT) && t->at_safe_point && waitq_same(t->waitq,&channel));
    REQUIRE_LOCK(t->wait_timer_active==1+((g-1)&1) && t->wait_timer_armed);
    REQUIRE_LOCK(self()->generation==g && t->wait_event==key(g));
    if (!(g&1) && during_expiry(g/2) && !((g/2)&1)) shorten_replacement(g/2,deadline);
}
void rearm_block(void)
{
    thread_t t=job_thread(worker_id());
    lock_waiter(t);
    REQUIRE_LOCK(t!=current_thread() && t->state==(TH_RUN|TH_WAIT) && waitq_same(t->waitq,&channel));
    t->state &= ~TH_RUN;
    unlock_waiter(t);
    if (!(cpu_id()&1)) {
        struct worker *w=self();
        unsigned epoch=(w->generation+1)/2;
        w->cutoff=slot(w->generation)->deadline;
        RELEASE(&w->ready,epoch);
        if (!during_expiry(epoch)) edit_conflict(epoch);
        await_epoch(&w->transferred,epoch);
        if (during_expiry(epoch)) install_conflict(epoch,w->cutoff);
    }
}
void thread_setrun(thread_t t,sched_options_t opts)
{
    struct worker *w=self();
    unsigned id=worker_id(), g=w->generation;
    REQUIRE_LOCK(t==job_thread(id) && locked_waiter==t && t->state==TH_RUN && !t->__runq.runq);
    REQUIRE_LOCK(opts==(SCHED_PREEMPT|SCHED_TAILQ) && !HERE.queue && waitq_wait_possible(t));
    REQUIRE_LOCK(w->taken==g-1 && w->published==g-1 && !t->wait_timer_armed);
    REQUIRE_LOCK(t->wait_result==(g&1 ? THREAD_AWAKENED : THREAD_TIMED_OUT));
    stream_enqueue(id+(g&1),id);
    w->published=g;
}

void rearm_event(unsigned g)
{
    REQUIRE_LOCK(g&1);
    REQUIRE_LOCK(waitq_wakeup64_one(&channel,key(g),THREAD_AWAKENED,WAITQ_WAKEUP_DEFAULT)==KERN_SUCCESS);
    REQUIRE_LOCK(!HERE.queue && !locked_waiter && !wait_preempt);
}
static void rearm_claim(void *arg,void *param)
{
    struct worker *w=self();
    REQUIRE_LOCK(arg==w && !param && !w->wait.call.tc_queue && !w->wait.owner);
    REQUIRE_LOCK(!held_queues[cpu_id()] && ++w->dispatches==w->generation);
    unsigned g=w->generation;
    uint64_t deadline=w->wait.call.tc_soft_deadline;
    thread_t t=job_thread(worker_id());
    lock_waiter(t);
    struct delivery *d=slot(g);
    REQUIRE_LOCK(g==self()->generation && d->generation==g && d->state==ARMED);
    REQUIRE_LOCK(t->wait_timer_armed && t->wait_event==key(g) && t->state==TH_WAIT);
    REQUIRE_LOCK(ticks()>=deadline && deadline==d->deadline && deadline==self()->wait.call.tc_soft_deadline);
    d->state=PENDING;
    unlock_waiter(t);
}

// The immutable generation comes from the dispatching CPU. A stale
// delivery owns exactly one reference and cannot clear the current wait.
// For a valid delivery the worker stays off-core until this call returns.
unsigned rearm_deliver(unsigned g)
{
    thread_t t=job_thread(worker_id());
    lock_waiter(t);
    struct worker *w=self();
    struct delivery *d=slot(g);
    if (d->generation!=g || d->state!=PENDING) {
        unlock_waiter(t);
        return 0;
    }
    REQUIRE_LOCK(t->wait_timer_active && ticks()>=d->deadline);
    if (g!=w->generation) {
        REQUIRE_LOCK(g+1==w->generation && (g&1) && w->canceled==(g+1)/2);
        unsigned before=t->wait_timer_active;
        unsigned armed=t->wait_timer_armed;
        REQUIRE_LOCK(before==1 || before==2);
        if (armed) {
            REQUIRE_LOCK(before==2 && t->wait_event==key(g+1) && waitq_same(t->waitq,&channel));
            REQUIRE_LOCK(t->state & TH_WAIT);
        }
        d->state=RETIRED;
        t->wait_timer_active--;
        unlock_waiter(t);
        return (before<<1)|armed;
    }
    REQUIRE_LOCK(!(g&1) && t->wait_timer_armed && t->wait_event==key(g));
    d->state=FIRING;
    unlock_waiter(t);
    thread_timer_expire(t,NULL);
    lock_waiter(t);
    REQUIRE_LOCK(d->state==FIRING && d->generation==g && w->generation==g);
    REQUIRE_LOCK(!t->wait_timer_armed && t->wait_result==THREAD_TIMED_OUT);
    REQUIRE_LOCK(HERE.reserved && HERE.released==HERE.retaken && HERE.retaken==(HERE.reserved==2));
    d->state=RETIRED;
    unlock_waiter(t);
    return 1;
}

void rearm_take(unsigned g)
{
    unsigned id=worker_id(), cpu=cpu_id();
    thread_t t=job_thread(id);
    struct worker *w=self();
    lock_waiter(t);
    REQUIRE_LOCK(cpu==id+(g&1) && w->published==g && w->taken==g-1 && w->generation==g);
    REQUIRE_LOCK(t->state==TH_RUN && t->__runq.runq && waitq_wait_possible(t));
    REQUIRE_LOCK(!t->wait_timer_armed && t->wait_timer_active==(g&1));
    REQUIRE_LOCK(slot(g)->state==(g&1 ? PENDING : RETIRED));
    if (!(g&1)) REQUIRE_LOCK(slot(g-1)->state==RETIRED);
    REQUIRE_LOCK(stream_pick(cpu,cpu+1)==(0x100|(cpu<<4)|id));
    stream_detach(cpu,id);
    w->taken=g;
    unlock_waiter(t);
    REQUIRE_LOCK(waitq_wakeup64_one(&channel,key(g),THREAD_AWAKENED,WAITQ_WAKEUP_DEFAULT)==KERN_NOT_WAITING);
}
unsigned rearm_finish(unsigned n,unsigned cycles)
{
    REQUIRE_LOCK(circle_queue_empty(&channel.waitq_queue) && fifo.next==fifo.serving);
    for (unsigned i=0;i<n;i+=2) {
        struct collision *c=&collisions[i];
        REQUIRE_LOCK(!c->target.call.tc_async_dequeue && !c->target.call.tc_queue && !c->target.owner);
        REQUIRE_LOCK(c->finished==cycles && c->rearmed==c->fired && c->detached==cycles);
        REQUIRE_LOCK(!migrate_skips[i] && !expire_skips[i+1]);
        REQUIRE_LOCK(worker_locks[i].next==worker_locks[i].serving);
        REQUIRE_LOCK(workers[i].taken==2*cycles && workers[i].canceled==cycles);
    }
    for (unsigned i=0;i<n;i++) {
        REQUIRE_LOCK(!held_queues[i] && clock_lock[i].next==clock_lock[i].serving);
        REQUIRE_LOCK(!clock_queue(i)->count && queue_empty(&clock_queue(i)->head));
        REQUIRE_LOCK(clock_queue(i)->earliest_soft_deadline==UINT64_MAX);
    }
    return fifo.serving;
}
