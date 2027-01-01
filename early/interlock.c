// Test adapters for the FIFO and XNU scheduler fragments. The deadline
// source is a polled virtual counter. Only the waiting CPU drives expiry.
extern void stream_enqueue(unsigned,unsigned);
extern unsigned stream_pick(unsigned,unsigned);
extern void stream_detach(unsigned,unsigned);
void queue_failed(void) { smp_fail(0x7102); }
static bool local_queue(struct waitq *q) { return q==&channel; }
static struct timer_call timers[8];
static unsigned runs[8], canceled[8];
static uint64_t ticks(void) { return __builtin_arm_rsr64("cntvct_el0"); }
#define mach_absolute_time() ticks()
#define turnstile_waitq_add_thread_priority_queue(...) queue_failed()
#define turnstile_recompute_priority_locked(...) queue_failed()
#define sched_thread_promote_reason(...) queue_failed()
#define sched_thread_unpromote_reason(...) queue_failed()
static void apply_fixed_priority(thread_t t,int pri) { queue_failed(); }
static bool arm_call(timer_call_t c,uint64_t d)
{
    REQUIRE_LOCK(locked_waiter && c==locked_waiter->wait_timer && d);
    c->tc_soft_deadline=d;
    return false;
}
static bool dispatched(timer_call_t c)
{
    REQUIRE_LOCK(locked_waiter && c==locked_waiter->wait_timer && ticks()>=c->tc_soft_deadline);
    ++canceled[worker_id()];
    return false;
}
#define timer_call_enter_with_leeway(c,p,d,...) arm_call(c,d)
#define timer_call_cancel(c) dispatched(c)
static event64_t event_key(unsigned id,unsigned epoch)
{
    return ((event64_t)(16*epoch+id)<<32)|0xc2;
}
static void balanced(void)
{
    REQUIRE_LOCK(!HERE.queue && !locked_waiter && !wait_preempt && !HERE.pending && !HERE.timer);
    REQUIRE_LOCK(!ml_get_interrupts_enabled());
}
void inter_init(unsigned n)
{
    waitq_init(&channel,WQT_QUEUE,SYNC_POLICY_FIFO);
    for (unsigned id=0;id<n;id+=2) {
        thread_t t=job_thread(id);
        REQUIRE_LOCK(t->thread_magic==THREAD_MAGIC);
        t->state=TH_RUN;
        t->options=THREAD_ABORTSAFE;
        t->started=true;
        t->sched_mode=TH_MODE_FIXED;
        t->wait_timer=&timers[id];
    }
}
void inter_arm(unsigned epoch,uint64_t deadline)
{
    unsigned id=worker_id();
    thread_t t=job_thread(id);
    REQUIRE_LOCK(t==current_thread() && t->state==TH_RUN && !t->__runq.runq);
    REQUIRE_LOCK(waitq_wait_possible(t) && !t->wait_timer_armed && !t->wait_timer_active);
    runs[id]=canceled[id]=0;
    HERE.reserved=HERE.released=HERE.retaken=HERE.clear=0;
    REQUIRE_LOCK(waitq_assert_wait64(&channel,event_key(id,epoch),THREAD_ABORTSAFE,deadline)==THREAD_WAITING);
    REQUIRE_LOCK(t->state==(TH_RUN|TH_WAIT) && t->at_safe_point && waitq_same(t->waitq,&channel));
    REQUIRE_LOCK(t->wait_timer_armed==!!deadline && t->wait_timer_active==!!deadline);
    balanced();
}
unsigned inter_commit(void)
{
    thread_t t=job_thread(worker_id());
    REQUIRE_LOCK(t!=current_thread());
    lock_waiter(t);
    bool block=(t->state & TH_WAIT)!=0;
    if (block) {
        REQUIRE_LOCK(t->state==(TH_RUN|TH_WAIT) && waitq_same(t->waitq,&channel));
        t->state &= ~TH_RUN;
    } else {
        REQUIRE_LOCK(t->state==TH_RUN && waitq_wait_possible(t));
    }
    unlock_waiter(t);
    return block;
}
void thread_setrun(thread_t t,sched_options_t opts)
{
    unsigned id=worker_id();
    REQUIRE_LOCK(t==job_thread(id) && locked_waiter==t && t->state==TH_RUN);
    REQUIRE_LOCK(!t->__runq.runq && !runs[id] && waitq_wait_possible(t));
    REQUIRE_LOCK(opts==(SCHED_PREEMPT|SCHED_TAILQ) && !HERE.queue);
    stream_enqueue(id,id);
    runs[id]++;
}

void inter_expire(unsigned epoch)
{
    thread_t t=job_thread(worker_id());
    REQUIRE_LOCK(ticks()>=t->wait_timer->tc_soft_deadline);
    HERE.timer=epoch;
    thread_timer_expire(t,NULL);
    balanced();
}

unsigned inter_signal(unsigned epoch)
{
    unsigned id=worker_id(), mode=(epoch-1)%8;
    kern_return_t kr;
    if (mode==INVERT || mode==RETRY) {
        await_epoch(&gates[id].holding,epoch);
        waitq_lock(&channel);
        RELEASE(&gates[id].owned,epoch);
        await_epoch(&gates[id].reserved,epoch);
        if (mode==INVERT) HERE.pending=epoch;
        // A miss forces the timeout to finish removal after reacquiring.
        event64_t key=event_key(id,epoch-(mode==RETRY));
        kr=waitq_wakeup64_one_locked(&channel,key,THREAD_AWAKENED,WAITQ_UNLOCK);
    } else {
        kr=waitq_wakeup64_one(&channel,event_key(id,epoch),THREAD_AWAKENED,WAITQ_WAKEUP_DEFAULT);
    }
    REQUIRE_LOCK(kr==KERN_SUCCESS || kr==KERN_NOT_WAITING);
    balanced();
    return kr==KERN_SUCCESS;
}

// The peer and the callback have finished. Observe the actual result and
// dequeue only if thread_setrun was called. Never scan another pair's queue.
unsigned inter_result(unsigned epoch,unsigned blocked,unsigned hit)
{
    unsigned id=worker_id();
    thread_t t=job_thread(id);
    REQUIRE_LOCK(t->state==TH_RUN && waitq_wait_possible(t) && !t->at_safe_point);
    REQUIRE_LOCK(!t->wait_timer_active && !t->wait_timer_armed && !t->wait_event);
    REQUIRE_LOCK(t->wait_result==(hit ? THREAD_AWAKENED : THREAD_TIMED_OUT));
    REQUIRE_LOCK(runs[id]==blocked && !!t->__runq.runq==blocked);
    REQUIRE_LOCK(waitq_wakeup64_one(&channel,event_key(id,epoch),THREAD_AWAKENED,WAITQ_WAKEUP_DEFAULT)==KERN_NOT_WAITING);
    if (blocked) {
        REQUIRE_LOCK(stream_pick(id,id+1)==(0x100|(id<<4)|id));
        stream_detach(id,id);
    }
    REQUIRE_LOCK(!t->__runq.runq && HERE.released==HERE.retaken && HERE.retaken==(HERE.reserved==2));
    balanced();
    return hit | (runs[id]<<1) | (HERE.clear<<2) | (HERE.reserved<<3) |
           (HERE.released<<5) | (HERE.retaken<<6) | (canceled[id]<<7);
}
unsigned inter_finish(unsigned n)
{
    REQUIRE_LOCK(circle_queue_empty(&channel.waitq_queue) && fifo.next==fifo.serving);
    for (unsigned id=0;id<n;id+=2) REQUIRE_LOCK(worker_locks[id].next==worker_locks[id].serving);
    return fifo.serving;
}
