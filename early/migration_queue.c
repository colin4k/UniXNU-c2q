// Compiled against the pinned XNU headers. One consumer per destination.
// The first N-1 links arrive from distinct peers. A peer also posts the
// destination's own worker last, optionally deferring its link repair.
static struct mpsc_queue_head inbox[8];
static struct mpsc_queue_chain link_node[8];
static struct run_queue ready[8];
static struct processor owner[8];
static struct thread workers[16];

void *job_thread(unsigned id) { return &workers[id]; }

void init_inbox(unsigned cpu)
{
    workers[cpu].thread_magic = THREAD_MAGIC;
    mpsc_queue_init(&inbox[cpu]);
    run_queue_init(&ready[cpu]);
}

void *reserve_job(unsigned cpu, unsigned id)
{
    return __mpsc_queue_append_update_tail(&inbox[cpu], &link_node[id]);
}

int link_job(unsigned cpu, unsigned id, void *prev)
{
    __mpsc_queue_append_update_prev(prev, &link_node[id]);
    return __mpsc_queue_append_was_empty(&inbox[cpu], prev);
}

extern void smp_fail(unsigned line) __attribute__((noreturn));
#define REQUIRE(x) do { if (!(x)) smp_fail(0x4000 + __LINE__); } while (0)

unsigned collect_jobs(unsigned cpu, unsigned count)
{
    struct mpsc_queue_chain *tail;
    struct mpsc_queue_chain *node = mpsc_queue_dequeue_batch(&inbox[cpu], &tail,
        os_atomic_make_dependency((uintptr_t)cpu));
    run_queue_t rq = &ready[cpu];
    unsigned mask = 0;
    REQUIRE(!rq->count && node && tail == &link_node[cpu]);
    while (node) {
        unsigned id = 0;
        while (id < count && node != &link_node[id]) ++id;
        REQUIRE(id < count && !(mask & (1u << id)));
        mask |= 1u << id;
        thread_t t = &workers[id];
        REQUIRE(!t->__runq.runq);
        t->sched_pri = 32 + id;
        thread_set_runq_locked(t, &owner[cpu]);
        run_queue_enqueue(rq, t, SCHED_TAILQ);
        node = mpsc_queue_batch_next(node, tail);
    }
    REQUIRE(rq->count == count && rq->highq == 31 + count);
    REQUIRE(!mpsc_queue_dequeue_batch(&inbox[cpu], &tail, os_atomic_make_dependency((uintptr_t)cpu)));
    return mask;
}

void *next_job(unsigned cpu, unsigned remaining)
{
    run_queue_t rq = &ready[cpu];
    REQUIRE(remaining && rq->count == remaining && rq->highq == 31 + remaining);
    thread_t t = run_queue_peek(rq);
    REQUIRE(t && t->__runq.runq == &owner[cpu]);
    REQUIRE(t == run_queue_dequeue(rq, SCHED_HEADQ) && !t->__runq.runq);
    REQUIRE(rq->count == remaining-1 && (remaining > 1 || !run_queue_peek(rq)));
    return t;
}

// Parallel image only. Each CPU owns its local queue except while remote
// consumers hold the donor's ticket lock. All calls have IRQs masked.
void parallel_init(unsigned cpu)
{
    workers[cpu].thread_magic = workers[8+cpu].thread_magic = THREAD_MAGIC;
    workers[cpu].sched_pri = 24;
    owner[cpu].first_timeslice = TRUE;
    owner[cpu].current_pri = workers[cpu].sched_pri;
    owner[cpu].active_thread = &workers[cpu];
    run_queue_init(&owner[cpu].runq);
}

void parallel_empty(unsigned cpu)
{
    REQUIRE(!owner[cpu].runq.count && !run_queue_peek(&owner[cpu].runq));
    REQUIRE(sched_traditional_processor_csw_check(&owner[cpu]) == AST_NONE);
}

static void push_worker(unsigned cpu, thread_t t)
{
    REQUIRE(!t->__runq.runq);
    thread_set_runq_locked(t, &owner[cpu]);
    run_queue_enqueue(&owner[cpu].runq, t, SCHED_TAILQ);
}

void parallel_seed(unsigned cpu, unsigned count)
{
    parallel_empty(cpu);
    for (unsigned j=0;j<count;j++) {
        thread_t t = &workers[8+j];
        t->sched_pri = 32+j;
        push_worker(cpu,t);
    }
    REQUIRE(owner[cpu].runq.count==count && owner[cpu].runq.highq==31+count);
}

// Steal exactly one runnable context. The donor keeps the final one.
void parallel_pull(unsigned cpu, unsigned donor, unsigned remaining)
{
    run_queue_t rq = &owner[donor].runq;
    REQUIRE(cpu!=donor && remaining>1 && rq->count==remaining);
    REQUIRE(rq->highq==31+remaining && !owner[cpu].runq.count);
    thread_t t = run_queue_dequeue(rq,SCHED_HEADQ);
    REQUIRE(t==&workers[8+remaining-1] && rq->count==remaining-1);
    push_worker(cpu,t);
}

void *parallel_choose(unsigned cpu)
{
    processor_t p = &owner[cpu];
    REQUIRE(p->active_thread==&workers[cpu] && p->runq.count==1);
    REQUIRE(sched_traditional_processor_csw_check(p) & AST_PREEMPT);
    thread_t t = run_queue_dequeue(&p->runq,SCHED_HEADQ);
    REQUIRE(!t->__runq.runq && !p->runq.count && t->sched_pri>p->current_pri);
    p->active_thread = t;
    p->current_pri = t->sched_pri;
    return t;
}

void parallel_restore(unsigned cpu, void *old)
{
    processor_t p = &owner[cpu];
    REQUIRE(p->active_thread==old && !p->runq.count);
    p->active_thread = &workers[cpu];
    p->current_pri = workers[cpu].sched_pri;
}

// Time-slice probe. One equal-priority partner is pinned to each CPU.
// Only slice_offer and slice_balance touch remote queues, under a ticket lock.
void slice_prepare(unsigned cpu, unsigned id)
{
    processor_t p = &owner[cpu];
    REQUIRE(!p->runq.count && p->active_thread==&workers[id]);
    REQUIRE(!p->active_thread->__runq.runq && p->current_pri==24);
    p->first_timeslice = TRUE;
    workers[8+cpu].sched_pri = 24;
    push_worker(cpu,&workers[8+cpu]);
    REQUIRE(sched_traditional_processor_csw_check(p)==AST_NONE);
}

void slice_expire(unsigned cpu, unsigned id)
{
    processor_t p = &owner[cpu];
    REQUIRE(p->first_timeslice && p->active_thread==&workers[id]);
    REQUIRE(p->runq.count==1 && p->runq.highq==p->current_pri);
    p->first_timeslice = FALSE;
    REQUIRE(sched_traditional_processor_csw_check(p) & AST_PREEMPT);
    p->active_thread = run_queue_dequeue(&p->runq,SCHED_HEADQ);
    REQUIRE(p->active_thread==&workers[8+cpu] && !p->runq.count);
}

void slice_offer(unsigned dest, unsigned id)
{
    REQUIRE(workers[id].sched_pri==24);
    push_worker(dest,&workers[id]);
}

// Return source and its queue depth before moving a thread. No move if
// local work is available. Equal depths select the lowest numbered CPU.
unsigned slice_balance(unsigned cpu, unsigned n)
{
    unsigned donor = 0, peak = 0, total = 0;
    for (unsigned i=0;i<n;i++) {
        unsigned depth = owner[i].runq.count;
        total += depth;
        if (depth>peak) {
            donor = i;
            peak = depth;
        }
    }
    REQUIRE(total==n);
    if (owner[cpu].runq.count) return 0;
    REQUIRE(peak>1 && donor!=cpu);
    thread_t t = run_queue_dequeue(&owner[donor].runq,SCHED_HEADQ);
    REQUIRE(owner[donor].runq.count==peak-1);
    push_worker(cpu,t);
    return ((donor+1)<<4)|peak;
}

unsigned slice_take(unsigned cpu, unsigned n)
{
    processor_t p = &owner[cpu];
    REQUIRE(p->active_thread==&workers[8+cpu] && p->runq.count==1);
    thread_t next = run_queue_dequeue(&p->runq,SCHED_HEADQ);
    unsigned id = 0;
    while (id<n && next!=&workers[id]) ++id;
    REQUIRE(id<n && !next->__runq.runq && !p->runq.count);
    p->active_thread = next;
    return id;
}

// Continuous probe. These operations are called under its scheduler lock.
// The caller records the queue actually used, including its pre-pop depth.
void stream_init(unsigned cpu,unsigned n)
{
    for (unsigned id=cpu;id<2*n;id+=n) {
        workers[id].thread_magic = THREAD_MAGIC;
        workers[id].sched_pri = 24;
    }
    run_queue_init(&owner[cpu].runq);
}

void stream_enqueue(unsigned target,unsigned id)
{
    push_worker(target,&workers[id]);
}

unsigned stream_pick(unsigned cpu,unsigned n)
{
    processor_t p = &owner[cpu];
    REQUIRE(!p->active_thread);
    unsigned src=cpu;
    if (!p->runq.count) {
        for (unsigned i=0;i<n;i++)
            if (owner[i].runq.count>owner[src].runq.count) src=i;
    }
    run_queue_t q = &owner[src].runq;
    if (!q->count) return 0;
    unsigned depth = q->count;
    thread_t t = run_queue_dequeue(q,SCHED_HEADQ);
    unsigned id=0;
    while (id<2*n && t!=&workers[id]) ++id;
    REQUIRE(id<2*n && !t->__runq.runq && q->count+1==depth);
    p->active_thread=t;
    p->current_pri=t->sched_pri;
    p->first_timeslice=TRUE;
    REQUIRE(sched_traditional_processor_csw_check(p)==AST_NONE);
    return (depth<<8)|(src<<4)|id;
}

int stream_expire(unsigned cpu,unsigned id)
{
    processor_t p = &owner[cpu];
    REQUIRE(p->active_thread==&workers[id] && p->first_timeslice);
    p->first_timeslice=FALSE;
    int preempt = !!(sched_traditional_processor_csw_check(p)&AST_PREEMPT);
    REQUIRE(preempt==!!p->runq.count);
    return preempt;
}

void stream_detach(unsigned cpu,unsigned id)
{
    REQUIRE(owner[cpu].active_thread==&workers[id] && !workers[id].__runq.runq);
    owner[cpu].active_thread=THREAD_NULL;
}
