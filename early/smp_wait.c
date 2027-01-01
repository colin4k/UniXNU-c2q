// Included in smpwait.c, using the pinned XNU headers. All calls run with
// IRQs masked under the stream ticket. No thread may sleep with it held.
extern void smp_fail(unsigned) __attribute__((noreturn));
extern void *job_thread(unsigned);
void queue_failed(void) { smp_fail(0x7101); }
#define VERIFY(x) do { if (!(x)) smp_fail(0x7200+__LINE__); } while (0)
static struct timer_call timers[16];
static unsigned admissions[16];
static unsigned blocked;
static thread_t target;

static inline uint64_t ticks(void) { return __builtin_arm_rsr64("cntvct_el0"); }
#define mach_absolute_time() ticks()
#define turnstile_waitq_add_thread_priority_queue(...) queue_failed()
#define turnstile_recompute_priority_locked(...) queue_failed()
#define sched_thread_promote_reason(...) queue_failed()
#define sched_thread_unpromote_reason(...) queue_failed()
static void apply_fixed_priority(thread_t t, int pri) { queue_failed(); }

// The scheduler models an already dispatched timer at the shared deadline.
// When the event wins, cancellation loses. The callback MUST still execute.
static bool arm_wait(timer_call_t call,uint64_t deadline)
{
    VERIFY(locked_waiter && locked_waiter->wait_timer==call && !call->tc_soft_deadline);
    call->tc_soft_deadline=deadline;
    return false;
}
static bool late_cancel(timer_call_t call)
{
    VERIFY(locked_waiter==target && target && target->wait_timer==call);
    VERIFY(call->tc_soft_deadline && ticks()>=call->tc_soft_deadline);
    return false;
}
#define timer_call_enter_with_leeway(c,p,d,...) arm_wait(c,d)
#define timer_call_cancel(c) late_cancel(c)

static void balanced(void)
{
    VERIFY(!channel_lock && !locked_waiter && !wait_preempt && !ml_get_interrupts_enabled());
    VERIFY(circle_queue_empty(&channel.waitq_queue)==(blocked==0));
}

// Low 32 bits deliberately identical across threads and generations.
static event64_t key(unsigned id,unsigned generation)
{
    return ((event64_t)(generation*32+id)<<32)|0xc2;
}

void fifo_start(unsigned n)
{
    waitq_init(&channel,WQT_QUEUE,SYNC_POLICY_FIFO);
    for (unsigned id=0;id<2*n;id++) {
        thread_t t=job_thread(id);
        VERIFY(t->thread_magic==THREAD_MAGIC);
        t->state=TH_RUN;
        t->options=THREAD_ABORTSAFE;
        t->started=true;
        t->sched_mode=TH_MODE_FIXED;
        t->wait_timer=&timers[id];
    }
    balanced();
}

void fifo_prepare(unsigned id,unsigned generation,uint64_t deadline)
{
    thread_t t=job_thread(id);
    VERIFY(t==current_thread() && t->state==TH_RUN && !t->__runq.runq);
    VERIFY(waitq_wait_possible(t) && !t->wait_timer_active && !t->wait_timer_armed);
    VERIFY(admissions[id]+1==generation && (!!deadline)==(generation==2));
    event64_t event=key(id,generation);
    VERIFY(waitq_assert_wait64(&channel,event,THREAD_ABORTSAFE,deadline)==THREAD_WAITING);
    ++blocked;
    VERIFY(t->state==(TH_RUN|TH_WAIT) && t->wait_result==THREAD_WAITING);
    VERIFY(waitq_same(t->waitq,&channel) && t->wait_event==event && t->at_safe_point);
    VERIFY(t->wait_timer_armed==!!deadline && t->wait_timer_active==!!deadline);
    VERIFY(t->wait_timer->tc_soft_deadline==deadline);
    if (generation==2) {
        VERIFY(waitq_wakeup64_one(&channel,key(id,1),THREAD_AWAKENED,WAITQ_WAKEUP_DEFAULT)==KERN_NOT_WAITING);
        VERIFY(t->wait_event==event && waitq_same(t->waitq,&channel));
    }
    balanced();
}

// Other CPUs cannot select this event before the context is saved.
void fifo_block(unsigned id)
{
    thread_t t=job_thread(id);
    VERIFY(t!=current_thread() && t->state==(TH_RUN|TH_WAIT) && waitq_same(t->waitq,&channel));
    t->state &= ~TH_RUN;
}

// Record one runnable transition. Hold publication to the run queue until
// both contenders have returned so a late callback cannot touch a new wait.
void thread_setrun(thread_t t,sched_options_t options)
{
    VERIFY(t==target && t==locked_waiter && t->state==TH_RUN && !t->__runq.runq);
    VERIFY(options==(SCHED_PREEMPT|SCHED_TAILQ) && waitq_wait_possible(t));
    VERIFY(blocked && t->wait_event==NO_EVENT64 && !t->at_safe_point);
    --blocked;
    target=NULL;
}

unsigned fifo_try(unsigned id,unsigned generation,unsigned timeout)
{
    thread_t t=job_thread(id);
    VERIFY(!target && t!=current_thread() && !t->__runq.runq);
    bool expect=admissions[id]<generation;
    target=t;
    if (timeout) {
        VERIFY(generation==2 && t->wait_timer_active==1 && t->wait_timer_armed==expect);
        VERIFY(ticks()>=t->wait_timer->tc_soft_deadline);
        thread_timer_expire(t,NULL);
        VERIFY(!t->wait_timer_active);
    } else {
        kern_return_t kr=waitq_wakeup64_one(&channel,key(id,generation),THREAD_AWAKENED,WAITQ_WAKEUP_DEFAULT);
        VERIFY(kr==(expect ? KERN_SUCCESS : KERN_NOT_WAITING));
    }
    VERIFY(expect==(target==NULL) && t->state==TH_RUN && !t->wait_timer_armed);
    target=NULL;
    if (expect) {
        VERIFY(t->wait_result==(timeout ? THREAD_TIMED_OUT : THREAD_AWAKENED));
        ++admissions[id];
    }
    balanced();
    return expect;
}

void fifo_check(unsigned id,unsigned generation,unsigned timeout)
{
    thread_t t=job_thread(id);
    VERIFY(admissions[id]==generation && t->state==TH_RUN && waitq_wait_possible(t));
    VERIFY(!t->wait_timer_active && !t->wait_timer_armed);
    VERIFY(t->wait_result==(timeout ? THREAD_TIMED_OUT : THREAD_AWAKENED));
    balanced();
}
