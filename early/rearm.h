// One migrating worker per CPU pair. PPI 27 captures and expires timers;
// SGI 0 carries the remote event and the deferred delivery on the old CPU.
extern void stream_init(unsigned,unsigned);
extern void rearm_init(unsigned);
extern void rearm_register(unsigned,uint64_t);
extern void rearm_block(void);
extern void rearm_event(unsigned);
extern unsigned rearm_metric(unsigned,unsigned);
extern void rearm_transfer(unsigned);
extern uint64_t rearm_next(void);
extern void rearm_expire(unsigned,uint64_t);
extern unsigned rearm_deliver(unsigned);
extern void rearm_take(unsigned);
extern unsigned rearm_finish(unsigned,unsigned);

#define PPI (1u<<27)
#define CYCLES 8
enum { BEFORE_SWITCH, BLOCKED, AFTER_EXPIRY, OVERLAP };
struct trial {
    uint64_t armed[2], deadline[2], fired[2], notified, stale, expired, resumed;
    uint64_t issued[2], ack, complete;
    unsigned old_status, old_token, new_token;
};
static struct trial rounds[CPU_COUNT/2][CYCLES];
static struct { uint64_t arrived; unsigned k, vector; } irq_state[CPU_COUNT];

// The compiler may otherwise reuse the pre-switch MPIDR value.
static unsigned running_cpu(void)
{
    uint64_t mpidr;
    __asm__ volatile("mrs %0,mpidr_el1" : "=r"(mpidr));
    CHECK((mpidr&255)<CPU_COUNT);
    return mpidr&255;
}

static void send_peer(unsigned i,struct trial *r)
{
    unsigned to=i^1;
    CHECK(!LOAD(&r->issued[to&1]));
    STORE(&r->issued[to&1],1);
    __asm__ volatile("dsb ishst\n msr icc_sgi1r_el1,%0\n isb" :: "r"(1ULL<<to) : "memory");
}

static void wait_irq(unsigned i,unsigned k,unsigned vector)
{
    struct trial *r=&rounds[i/2][k];
    irq_state[i].k=k;
    irq_state[i].vector=vector;
    STORE(&irq_state[i].arrived,0);
    if (vector==27) {
        uint64_t next=rearm_next();
        CHECK(next==r->deadline[i&1]);
        WRITE(cntv_cval_el0,next);
        WRITE(cntv_ctl_el0,1);
        SYNC();
    }
    while (!LOAD(&irq_state[i].arrived))
        __asm__ volatile("wfi\n msr daifclr,#2\n isb\n nop\n msr daifset,#2\n isb" ::: "memory");
    identity(i,i,0);
}

// The common vector passes ICC_IAR1_EL1. Both interrupt sources run on
// the idle stack; no lock is held across WFI or a context switch.
void receive_sgi(uint64_t iar)
{
    unsigned i=index_cpu(), side=i&1, k=irq_state[i].k;
    identity(i,i,0);
    CHECK(k<CYCLES && (iar==0 || iar==27) && iar==irq_state[i].vector);
    CHECK(!LOAD(&irq_state[i].arrived));
    struct trial *r=&rounds[i/2][k];
    uint32_t bit=1u<<iar;
    CHECK(MMIO(SGI(i)+0x300)&bit);
    if (iar==27) {
        CHECK(REG(cntv_cval_el0)==r->deadline[side] && (REG(cntv_ctl_el0)&7)==5);
        r->fired[side]=REG(cntvct_el0);
        CHECK(r->fired[side]>=r->deadline[side]);
        WRITE(cntv_ctl_el0,0);
    } else {
        CHECK(LOAD(&r->issued[side])==1);
    }
    SYNC();
    WRITE(icc_eoir1_el1,iar);
    SYNC();
    CHECK(!((MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&bit));
    ++cores[i].arrivals;
    if (iar==27) {
        unsigned g=2*k+1+side;
        rearm_expire(g,r->deadline[side]);
        if (!side) {
            r->old_token=g;
        } else {
            r->new_token=g;
            if (k%4==OVERLAP) send_peer(i,r);
            CHECK(rearm_deliver(g)==1);
            CHECK(!rearm_deliver(g)); // replay after the live callback
            r->expired=REG(cntvct_el0);
        }
    } else if (side) {
        CHECK(r->old_token==2*k+1);
        rearm_event(r->old_token);
        r->notified=REG(cntvct_el0);
    } else {
        r->old_status=rearm_deliver(r->old_token);
        CHECK(r->old_status>=2 && !rearm_deliver(r->old_token));
        r->stale=REG(cntvct_el0);
        STORE(&r->ack,1);
    }
    STORE(&irq_state[i].arrived,1);
}

__attribute__((noinline)) static void rearm_resume(unsigned id,unsigned side,void *last)
{
    unsigned i=running_cpu();
    CHECK(i==id+side && last==cores[i].idle.thread);
    identity(i,id,1);
    ++cores[i].runs;
}

static void relay(void *last)
{
    unsigned id=running_cpu();
    CHECK(!(id&1));
    volatile uint64_t token=COOKIE(id);
    rearm_resume(id,0,last);
    for (unsigned k=0;k<CYCLES;k++) {
        struct trial *r=&rounds[id/2][k];
        for (unsigned side=0;side<2;side++) {
            unsigned i=running_cpu(), g=2*k+1+side;
            CHECK(i==id+side && token==COOKIE(id)+g-1);
            r->armed[side]=REG(cntvct_el0);
            r->deadline[side]=r->armed[side]+(side+1)*(REG(cntfrq_el0)/1000);
            rearm_register(g,r->deadline[side]);
            if (k) CHECK(!rearm_deliver(g-2)); // previous use of this slot
            if (side && k%4==BEFORE_SWITCH) {
                send_peer(i,r);
                wait_until(&r->ack,1);
            }
            ++token;
            last=Switch_context(job_thread(id),0,cores[i].idle.thread);
            rearm_resume(id,side^1,last);
            CHECK(token==COOKIE(id)+g);
        }
        r->resumed=REG(cntvct_el0);
    }
    Switch_context(job_thread(id),0,cores[id].idle.thread);
    smp_fail(__LINE__);
}

static void run_worker(unsigned i,unsigned generation)
{
    unsigned id=i&~1u;
    uint64_t *thread=job_thread(id);
    if (generation) rearm_take(generation);
    thread[ACT_CPUDATAP/8]=(uintptr_t)cores[i].cpu;
    CHECK(Switch_context(cores[i].idle.thread,0,thread)==thread);
    identity(i,i,0);
    ++cores[i].restored;
}

static void report(void) __attribute__((noreturn));
static void report(void)
{
    word(0x4332515241520003ULL); word(CPU_COUNT); word(version); word(REG(cntfrq_el0));
    word(CYCLES); word(rearm_finish(CPU_COUNT,CYCLES));
    for (unsigned i=0;i<CPU_COUNT;i++) {
        struct core *c=&cores[i];
        CHECK(LOAD(&c->done));
        word(c->affinity); word(c->entered); word(affinity_info(i));
        word(c->runs); word(c->restored); word(c->arrivals);
    }
    for (unsigned j=0;j<CPU_COUNT/2;j++) {
        for (unsigned m=0;m<11;m++) word(rearm_metric(2*j,m));
        for (unsigned k=0;k<CYCLES;k++) {
            struct trial *r=&rounds[j][k];
            word(r->old_token); word(r->new_token);
            for (unsigned side=0;side<2;side++) {
                word(r->armed[side]); word(r->deadline[side]); word(r->fired[side]);
            }
            word(r->notified); word(r->stale); word(r->expired); word(r->resumed); word(r->old_status);
        }
    }
    word(0x52415220454e4400ULL);
    stop();
}

static void idle(void *last)
{
    unsigned i=index_cpu();
    CHECK(!last);
    identity(i,i,0);
    init_gic(i);
    WRITE(cntv_ctl_el0,0);
    SYNC();
    MMIO(SGI(i)+0x280)=PPI;
    MMIO(SGI(i)+0x80)|=PPI;
    *(volatile uint8_t *)(SGI(i)+0x400+27)=0x60;
    MMIO(SGI(i)+0x100)=PPI;
    SYNC();
    stream_init(i,CPU_COUNT);
    STORE(&cores[i].online,1);
    if (!i) {
        online_all();
        rearm_init(CPU_COUNT);
        STORE(&started,1);
    }
    wait_until(&started,1);
    if (!(i&1)) run_worker(i,0);
    for (unsigned k=0;k<CYCLES;k++) {
        struct trial *r=&rounds[i/2][k];
        if (!(i&1)) {
            rearm_block();
            wait_irq(i,k,27);
            send_peer(i,r);
            wait_irq(i,k,0);
            wait_until(&r->complete,1);
            run_worker(i,2*k+2);
        } else {
            rearm_transfer(k+1);
            wait_irq(i,k,0);
            run_worker(i,2*k+1);
            rearm_block();
            if (k%4==BLOCKED) {
                send_peer(i,r);
                wait_until(&r->ack,1);
            }
            wait_irq(i,k,27);
            if (k%4==AFTER_EXPIRY) send_peer(i,r);
            STORE(&r->complete,1);
        }
    }
    WRITE(cntv_ctl_el0,0);
    MMIO(SGI(i)+0x180)=PPI;
    SYNC();
    CHECK(!((MMIO(SGI(i)+0x100)|MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&PPI));
    finish(i);
}

// Standalone image runtime for XNU timer_call_setup.
void *memset(void *dst,int value,__SIZE_TYPE__ size)
{
    unsigned char *p=dst;
    while (size--) *p++=(unsigned char)value;
    return dst;
}
