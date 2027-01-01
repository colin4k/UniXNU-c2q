// Compiled against the pinned XNU headers. One consumer per destination.
// The first N-1 links arrive from distinct peers. A peer also posts the
// destination's own worker last, optionally deferring its link repair.
static struct mpsc_queue_head inbox[8];
static struct mpsc_queue_chain link_node[8];
static struct run_queue ready[8];
static struct processor owner[8];
static struct thread workers[8];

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
