// One worker migrates between two CPUs. Timer delivery records survive
// reuse of the same XNU timer_call. All slot changes hold the worker lock.
extern void stream_enqueue(unsigned,unsigned);
extern unsigned stream_pick(unsigned,unsigned);
extern void stream_detach(unsigned,unsigned);
void queue_failed(void) { smp_fail(0x7103); }
static bool local_queue(struct waitq *q) { return q==&channel; }
static uint64_t ticks(void) { return __builtin_arm_rsr64("cntvct_el0"); }
#define mach_absolute_time() ticks()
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
    struct timer_call timer;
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

static bool schedule_call(timer_call_t call,uint64_t deadline)
{
    struct worker *w=self();
    REQUIRE_LOCK(locked_waiter==job_thread(worker_id()) && call==&w->timer);
    unsigned g=++w->generation;
    struct delivery *d=slot(g);
    REQUIRE_LOCK((d->state==EMPTY || d->state==RETIRED) && d->generation==(g>2 ? g-2 : 0));
    REQUIRE_LOCK(locked_waiter->wait_timer_active==((g-1)&1));
    d->deadline=call->tc_soft_deadline=deadline;
    d->generation=g;
    d->state=ARMED;
    return false;
}
static bool cancel_call(timer_call_t call)
{
    struct worker *w=self();
    REQUIRE_LOCK(locked_waiter==job_thread(worker_id()) && call==&w->timer);
    REQUIRE_LOCK((w->generation&1) && slot(w->generation)->state==PENDING);
    REQUIRE_LOCK(++w->canceled==(w->generation+1)/2);
    return false; // already dispatched by PPI 27
}
#define timer_call_enter_with_leeway(c,p,d,...) schedule_call(c,d)
#define timer_call_cancel(c) cancel_call(c)

void rearm_init(unsigned n)
{
    waitq_init(&channel,WQT_QUEUE,SYNC_POLICY_FIFO);
    for (unsigned id=0;id<n;id+=2) {
        thread_t t=job_thread(id);
        REQUIRE_LOCK(t->thread_magic==THREAD_MAGIC);
        t->state=TH_RUN;
        t->options=THREAD_ABORTSAFE;
        t->started=true;
        t->sched_mode=TH_MODE_FIXED;
        t->wait_timer=&workers[id].timer;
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
}
void rearm_block(void)
{
    thread_t t=job_thread(worker_id());
    lock_waiter(t);
    REQUIRE_LOCK(t!=current_thread() && t->state==(TH_RUN|TH_WAIT) && waitq_same(t->waitq,&channel));
    t->state &= ~TH_RUN;
    unlock_waiter(t);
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
void rearm_claim(unsigned g,uint64_t deadline)
{
    thread_t t=job_thread(worker_id());
    lock_waiter(t);
    struct delivery *d=slot(g);
    REQUIRE_LOCK(g==self()->generation && d->generation==g && d->state==ARMED);
    REQUIRE_LOCK(t->wait_timer_armed && t->wait_event==key(g) && t->state==TH_WAIT);
    REQUIRE_LOCK(ticks()>=deadline && deadline==d->deadline && deadline==self()->timer.tc_soft_deadline);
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
        REQUIRE_LOCK(worker_locks[i].next==worker_locks[i].serving);
        REQUIRE_LOCK(workers[i].taken==2*cycles && workers[i].canceled==cycles);
    }
    return fifo.serving;
}
