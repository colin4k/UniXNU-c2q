// IRQs stay masked on the QEMU CPUs. Even CPU k runs worker k, odd CPU
// k+1 sends its events. There is one FIFO but a separate lock per worker.
extern void smp_fail(unsigned) __attribute__((noreturn));
extern void *job_thread(unsigned);
#define REQUIRE_LOCK(x) do { if (!(x)) smp_fail(0x3000+__LINE__); } while (0)
#define ACQUIRE(p) __atomic_load_n(p,__ATOMIC_ACQUIRE)
#define RELEASE(p,v) __atomic_store_n(p,v,__ATOMIC_RELEASE)
static unsigned cpu_id(void) { return __builtin_arm_rsr64("mpidr_el1")&255; }
static unsigned worker_id(void) { return cpu_id() & ~1u; }

struct ticket_lock { unsigned next, serving; } __attribute__((aligned(64)));
static struct ticket_lock fifo, worker_locks[8];
static struct {
    thread_t waiter;
    int preempt;
    unsigned queue, reserved, released, retaken, pending, timer, clear;
} local[8] __attribute__((aligned(64)));
#define HERE local[cpu_id()]
#define locked_waiter HERE.waiter
#define wait_preempt HERE.preempt

// Monotonic per-pair gates force the inverse lock order in two cases.
// No gate is shared between pairs. The other cases skip these gates.
static struct {
    unsigned holding, owned, reserved, queued;
} gates[8];
enum { INVERT=4, RETRY=5 };
static unsigned issue(struct ticket_lock *l)
{
    return __atomic_fetch_add(&l->next,1,__ATOMIC_RELAXED);
}
static void acquire_ticket(struct ticket_lock *l,unsigned ticket)
{
    while (ACQUIRE(&l->serving)!=ticket) __asm__ volatile("yield");
}
static void release_ticket(struct ticket_lock *l)
{
    RELEASE(&l->serving,ACQUIRE(&l->serving)+1);
}
static void await_epoch(unsigned *gate,unsigned epoch)
{
    while (ACQUIRE(gate)<epoch) __asm__ volatile("yield");
}

static void lock_waiter(thread_t t)
{
    unsigned id=worker_id();
    REQUIRE_LOCK(!ml_get_interrupts_enabled() && !locked_waiter && t==job_thread(id));
    unsigned ticket=issue(&worker_locks[id]);
    if (HERE.pending) {
        REQUIRE_LOCK(cpu_id()!=id && HERE.queue && ACQUIRE(&worker_locks[id].serving)!=ticket);
        RELEASE(&gates[id].queued,HERE.pending);
        HERE.pending=0;
    }
    acquire_ticket(&worker_locks[id],ticket);
    locked_waiter=t;
    if (HERE.reserved==2 && HERE.released && !HERE.retaken) {
        REQUIRE_LOCK(HERE.queue);
        HERE.retaken=1;
    }
    if (HERE.timer) {
        unsigned epoch=HERE.timer;
        HERE.timer=0;
        HERE.clear=t->wait_timer_armed;
        if ((epoch-1)%8==INVERT || (epoch-1)%8==RETRY) {
            RELEASE(&gates[id].holding,epoch);
            await_epoch(&gates[id].owned,epoch);
            HERE.pending=epoch;
        }
    }
}
static void unlock_waiter(thread_t t)
{
    REQUIRE_LOCK(locked_waiter==t);
    if (HERE.reserved==2 && !HERE.released) {
        REQUIRE_LOCK(!HERE.queue);
        HERE.released=1;
    }
    locked_waiter=NULL;
    release_ticket(&worker_locks[worker_id()]);
}
static bool local_queue(struct waitq *q);
static struct waitq *local_safeq(waitq_t q) { queue_failed(); }
static void init_ticket(hw_lck_ticket_t *t) { t->lck_valid=1; }
void waitq_lock(waitq_t q)
{
    REQUIRE_LOCK(local_queue(q.wq_q) && waitq_valid(q) && !ml_get_interrupts_enabled());
    REQUIRE_LOCK(!HERE.queue && !locked_waiter);
    acquire_ticket(&fifo,issue(&fifo));
    HERE.queue=1;
}
bool waitq_held(waitq_t q)
{
    REQUIRE_LOCK(local_queue(q.wq_q));
    return HERE.queue;
}
void waitq_unlock(waitq_t q)
{
    REQUIRE_LOCK(waitq_held(q));
    HERE.queue=0;
    release_ticket(&fifo);
}

// XNU calls this while holding the thread lock. Never spin on a busy
// FIFO here. Return the ticket to waitq_pull_thread_locked for later.
bool waitq_lock_reserve(waitq_t q,uint32_t *slot)
{
    REQUIRE_LOCK(local_queue(q.wq_q) && locked_waiter && !HERE.queue && !HERE.reserved);
    *slot=issue(&fifo);
    if (ACQUIRE(&fifo.serving)==*slot) {
        REQUIRE_LOCK(!HERE.pending);
        HERE.queue=1;
        HERE.reserved=1;
        return true;
    }
    HERE.reserved=2;
    if (HERE.pending) {
        unsigned epoch=HERE.pending,id=worker_id();
        HERE.pending=0;
        RELEASE(&gates[id].reserved,epoch);
        if ((epoch-1)%8==INVERT) await_epoch(&gates[id].queued,epoch);
    }
    return false;
}
void waitq_lock_wait(waitq_t q,uint32_t slot)
{
    REQUIRE_LOCK(local_queue(q.wq_q) && HERE.reserved==2 && HERE.released);
    REQUIRE_LOCK(!locked_waiter && !HERE.queue);
    acquire_ticket(&fifo,slot);
    HERE.queue=1;
}
