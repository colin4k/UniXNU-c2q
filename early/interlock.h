// QEMU-only lock-order probe. Even cores run one worker each. Odd cores
// send events from their idle stacks. No scheduler ticket or round barrier.
extern void stream_init(unsigned,unsigned);
extern void inter_init(unsigned);
extern void inter_arm(unsigned,uint64_t);
extern unsigned inter_commit(void);
extern unsigned inter_result(unsigned,unsigned,unsigned);
extern unsigned inter_signal(unsigned);
extern void inter_expire(unsigned);
extern unsigned inter_finish(unsigned);

enum { EARLY, SAVED, LATE, TIMEOUT, INVERT, RETRY, RACE, COMMIT, CASES };
#define TRIALS (2*CASES)
static struct pair {
    uint64_t request, response, deadline;
    unsigned epoch, hit, result[TRIALS];
} pairs[CPU_COUNT/2] __attribute__((aligned(64)));

void receive_sgi(uint64_t iar) { smp_fail(0x7300); }

static void deadline_wait(struct pair *p)
{
    while (REG(cntvct_el0)<p->deadline) __asm__ volatile("yield");
}

static void relay(void *last)
{
    unsigned id=index_cpu();
    struct pair *p=&pairs[id/2];
    volatile uint64_t token=COOKIE(id);
    for (unsigned epoch=1;epoch<=TRIALS;epoch++) {
        identity(id,id,1);
        CHECK(last==cores[id].idle.thread && token==COOKIE(id)+epoch-1);
        unsigned mode=(epoch-1)%CASES;
        p->epoch=epoch;
        p->deadline=(mode>=TIMEOUT && mode<=RACE) ?
            REG(cntvct_el0)+REG(cntfrq_el0)/1000 : 0;
        inter_arm(epoch,p->deadline);
        if (mode==EARLY || mode==COMMIT) STORE(&p->request,epoch);
        if (mode==EARLY) {
            wait_until(&p->response,epoch);
            p->result[epoch-1]=inter_result(epoch,0,p->hit);
        } else {
            last=Switch_context(job_thread(id),0,cores[id].idle.thread);
        }
        CHECK(last==cores[id].idle.thread && token==COOKIE(id)+epoch-1);
        ++token;
        ++cores[id].runs;
    }
    identity(id,id,1);
    p->epoch=TRIALS+1;
    Switch_context(job_thread(id),0,cores[id].idle.thread);
    smp_fail(__LINE__);
}

static void report(void) __attribute__((noreturn));
static void report(void)
{
    word(0x4332514c434b0001ULL); word(CPU_COUNT); word(version); word(REG(cntfrq_el0));
    word(TRIALS); word(inter_finish(CPU_COUNT));
    for (unsigned i=0;i<CPU_COUNT;i++) {
        struct core *c=&cores[i];
        CHECK(LOAD(&c->done));
        word(c->affinity); word(c->entered); word(affinity_info(i));
        word(c->runs); word(c->restored);
    }
    for (unsigned j=0;j<CPU_COUNT/2;j++) {
        struct pair *p=&pairs[j];
        CHECK(LOAD(&p->request)==TRIALS && LOAD(&p->response)==TRIALS);
        for (unsigned k=0;k<TRIALS;k++) word(p->result[k]);
    }
    word(0x4c434b20454e4400ULL);
    stop();
}

static void idle(void *last)
{
    unsigned i=index_cpu();
    struct core *c=&cores[i];
    struct pair *p=&pairs[i/2];
    CHECK(!last);
    identity(i,i,0);
    init_gic(i);
    stream_init(i,CPU_COUNT);
    STORE(&c->online,1);
    if (!i) {
        online_all();
        inter_init(CPU_COUNT);
        STORE(&started,1);
    }
    wait_until(&started,1);
    if (i&1) {
        for (unsigned epoch=1;epoch<=TRIALS;epoch++) {
            wait_until(&p->request,epoch);
            CHECK(p->epoch==epoch);
            deadline_wait(p);
            p->hit=inter_signal(epoch);
            ++c->runs;
            STORE(&p->response,epoch);
        }
    } else {
        for (;;) {
            CHECK(Switch_context(c->idle.thread,0,job_thread(i))==job_thread(i));
            identity(i,i,0);
            ++c->restored;
            unsigned epoch=p->epoch, mode=(epoch-1)%CASES;
            if (epoch==TRIALS+1) break;
            CHECK(epoch && epoch<=TRIALS && mode!=EARLY);
            if (mode==SAVED) {
                STORE(&p->request,epoch);
                wait_until(&p->response,epoch);
            }
            unsigned blocked=inter_commit();
            if (mode==TIMEOUT) {
                deadline_wait(p);
                inter_expire(epoch);
            }
            if (mode>=LATE && mode<=RACE) STORE(&p->request,epoch);
            if (mode>=INVERT && mode<=RACE) {
                deadline_wait(p);
                inter_expire(epoch);
            }
            wait_until(&p->response,epoch);
            p->result[epoch-1]=inter_result(epoch,blocked,p->hit);
        }
    }
    finish(i);
}
