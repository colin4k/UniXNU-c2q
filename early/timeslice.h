// Virtual timer preemption with cross-CPU exception return. QEMU virt only.
#define QUANTA 4
#define PPI (1u<<27)
extern void parallel_init(unsigned);
extern void slice_prepare(unsigned,unsigned);
extern void slice_expire(unsigned,unsigned);
extern void slice_offer(unsigned,unsigned);
extern unsigned slice_balance(unsigned,unsigned);
extern unsigned slice_take(unsigned,unsigned);
extern uint64_t low_compute(uint64_t,uint64_t *,uint64_t,uint64_t);
extern const char timer_enabled[],loop_begin[],loop_end[];

struct sample {
    uint64_t ticks, elapsed, counter;
    unsigned source_job, dest_job, target, offer, pull, transfer, pc;
};
static struct sample logbook[QUANTA][CPU_COUNT];
static struct context partners[CPU_COUNT];
static uint64_t gate[CPU_COUNT], first[QUANTA], issued, served;
static uint64_t release[CPU_COUNT], expected[CPU_COUNT];

static void barrier(unsigned i, unsigned stage)
{
    STORE(&gate[i],stage);
    for (unsigned p=0;p<CPU_COUNT;p++) wait_until(&gate[p],stage);
}

static unsigned acquire(unsigned batch)
{
    uint64_t t = __atomic_fetch_add(&issued,1,__ATOMIC_ACQ_REL);
    CHECK(t/CPU_COUNT==batch);
    wait_until(&served,t);
    CHECK(LOAD(&served)==t);
    return t%CPU_COUNT;
}

static void unlock(unsigned batch, unsigned ticket)
{
    STORE(&served,batch*CPU_COUNT+ticket+1);
}

static uint64_t quantum(unsigned round)
{
    return REG(cntfrq_el0)/((round&1) ? 500 : 1000);
}

static void timer_init(unsigned i)
{
    uintptr_t s = SGI(i);
    WRITE(cntv_ctl_el0,0);
    SYNC();
    MMIO(s+0x180) = PPI;
    MMIO(s+0x280) = PPI;
    MMIO(s+0x80) |= PPI;
    *(volatile uint8_t *)(s+0x400+27) = 0x60;
    MMIO(s+0x100) = PPI;
    SYNC();
    CHECK((MMIO(s+0x100)&PPI) && (MMIO(s+0x80)&PPI));
    CHECK(!((MMIO(s+0x200)|MMIO(s+0x300))&PPI));
}

static void check_partner(unsigned i)
{
    uint64_t *t = job_thread(8+i);
    uintptr_t sp;
    __asm__ volatile("mov %0,sp" : "=r"(sp));
    CHECK(current_thread()==t && cores[i].cpu[CPU_ACTIVE_THREAD/8]==(uintptr_t)t);
    CHECK(t[ACT_CPUDATAP/8]==(uintptr_t)cores[i].cpu && REG(tpidr_el0)==COOKIE(i));
    CHECK(REG(tpidrro_el0)==0x5000+i && REG(contextidr_el1)==0x6000+i);
    CHECK(sp>(uintptr_t)partners[i].stack && sp<=(uintptr_t)(partners[i].stack+512));
    CHECK(partners[i].stack[0]==0xdef000+i && (REG(daif)&128));
}

static unsigned placement(unsigned r, unsigned i)
{
    unsigned hot = LOAD(&first[r])-1;
    CHECK(hot<CPU_COUNT);
    switch (r) {
    case 0: return i; // balanced control
    case 1: return hot;
    case 2: return (hot+i%(CPU_COUNT/2))%CPU_COUNT;
    default: return (i+1)%CPU_COUNT; // migrate even without stealing
    }
}

// A partner starts on a private stack only after Switch_context saved the
// interrupted thread. All offers finish before any balancing decision.
static void partner(void *last)
{
    unsigned i = index_cpu();
    for (unsigned r=0;r<QUANTA;r++) {
        struct sample *s = &logbook[r][i];
        check_partner(i);
        CHECK(s->source_job<CPU_COUNT && last==job_thread(s->source_job));
        barrier(i,4*r+1);
        s->target = placement(r,i);
        s->offer = acquire(2*r);
        slice_offer(s->target,s->source_job);
        unlock(2*r,s->offer);
        barrier(i,4*r+2);
        s->pull = acquire(2*r+1);
        s->transfer = slice_balance(i,CPU_COUNT);
        unlock(2*r+1,s->pull);
        barrier(i,4*r+3);
        unsigned id = slice_take(i,CPU_COUNT);
        s->dest_job = id;
        transition(id,3*r+1);
        uint64_t *t = job_thread(id);
        t[ACT_CPUDATAP/8] = (uintptr_t)cores[i].cpu;
        check_partner(i);
        last = Switch_context(job_thread(8+i),0,t);
    }
    smp_fail(__LINE__);
}

static void setup_partner(unsigned i)
{
    struct context *t = &partners[i];
    uint64_t *thread = job_thread(8+i);
    thread[TH_KSTACKPTR/8] = (uintptr_t)t->saved;
    thread[TH_CTH_SELF/8] = 0x5000+i;
    thread[TH_THREAD_ID/8] = 0x6000+i;
    thread[ACT_CPUDATAP/8] = (uintptr_t)cores[i].cpu;
    t->stack[0] = 0xdef000+i;
    t->saved[SS64_KERNEL_SP/8] = (uintptr_t)(t->stack+512);
    t->saved[SS64_KERNEL_LR/8] = (uintptr_t)partner;
}

static unsigned actual_cpu(void)
{
    uint64_t mpidr;
    __asm__ volatile("mrs %0,mpidr_el1" : "=r"(mpidr));
    CHECK((mpidr&255)<CPU_COUNT);
    return mpidr&255;
}

__attribute__((noinline)) static void resume_frame(unsigned i, unsigned id, unsigned r)
{
    identity(i,id,1);
    CHECK(logbook[r][i].dest_job==id && LOAD(&jobs[id].phase)==3*r+2);
    CHECK(!(REG(cntv_ctl_el0)&1) && !(MMIO(SGI(i)+0x300)&PPI));
}

void receive_timer(uint64_t iar, const volatile uint64_t *frame)
{
    unsigned src = actual_cpu();
    struct core *c = &cores[src];
    unsigned r = c->arrivals;
    CHECK(r<QUANTA && iar==27 && (MMIO(SGI(src)+0x300)&PPI));
    CHECK((REG(cntv_ctl_el0)&7)==5);
    uint64_t compare = REG(cntv_cval_el0), now = REG(cntvct_el0);
    WRITE(cntv_ctl_el0,0);
    SYNC();
    WRITE(icc_eoir1_el1,iar);
    SYNC();
    CHECK(!((MMIO(SGI(src)+0x200)|MMIO(SGI(src)+0x300))&PPI));
    ++c->arrivals;
    ++c->eois;
    uint64_t none = 0;
    __atomic_compare_exchange_n(&first[r],&none,src+1,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
    CHECK(frame[3]<CPU_COUNT);
    unsigned id = frame[3];
    identity(src,id,1);
    CHECK((uintptr_t)frame>(uintptr_t)cores[id].worker.stack);
    CHECK((uintptr_t)(frame+22)<=(uintptr_t)(cores[id].worker.stack+512));
    CHECK(frame[0]==quantum(r) && frame[1]==(uintptr_t)&release[id] && frame[2]==r+1);
    CHECK(now>=compare && compare>=frame[9]+frame[0]);
    CHECK(frame[20]==REG(elr_el1) && frame[21]==REG(spsr_el1));
    CHECK((frame[21]&0xf000008f)==0x60000005 && frame[5]==0xa505 && frame[16]==0xa516);
    CHECK(frame[20]>=(uintptr_t)timer_enabled && frame[20]<(uintptr_t)loop_end);
    unsigned pc = frame[20]==(uintptr_t)timer_enabled ? 9 : (frame[20]-(uintptr_t)loop_begin)/4;
    CHECK(pc<=9 && frame[7]+(pc==1 || pc==2 ? 3 : 0)==3*frame[4]);
    struct sample *s = &logbook[r][src];
    s->source_job = id;
    s->ticks = frame[0];
    s->elapsed = now-frame[9];
    s->counter = frame[4];
    s->pc = pc;
    uint64_t snapshot[22];
    for (unsigned k=0;k<22;k++) snapshot[k]=frame[k];
    transition(id,3*r);
    slice_expire(src,id);
    void *last = Switch_context(job_thread(id),0,job_thread(8+src));

    // The destination CPU's live ELR/SPSR belong to a different exception.
    // The vector epilogue must reload this job's frame before ERET.
    unsigned dest = actual_cpu();
    CHECK(last==job_thread(8+dest));
    resume_frame(dest,id,r);
    for (unsigned k=0;k<22;k++) CHECK(snapshot[k]==frame[k]);
    jobs[id].moves += dest!=src;
    jobs[id].visited |= (1u<<src)|(1u<<dest);
    STORE(&expected[id],frame[4]+(pc==0 || pc>=5));
    STORE(&release[id],r+1);
}

__attribute__((noinline)) static void resumed(unsigned i,unsigned id,unsigned r,uint64_t count)
{
    identity(i,id,1);
    CHECK(count && count==LOAD(&expected[id]) && LOAD(&release[id])==r+1);
    transition(id,3*r+2);
    jobs[id].history = jobs[id].history*257+(count^(i<<8)^r);
    ++cores[i].restored;
}

static void relay(void *last)
{
    unsigned id = actual_cpu();
    CHECK(last==cores[id].idle.thread);
    for (unsigned r=0;r<QUANTA;r++) {
        unsigned i = actual_cpu();
        identity(i,id,1);
        CHECK(LOAD(&release[id])==r);
        slice_prepare(i,id);
        uint64_t count = low_compute(quantum(r),&release[id],r+1,id);
        unsigned dest = actual_cpu();
        resumed(dest,id,r,count);
        barrier(dest,4*r+4);
    }
    Switch_context(job_thread(id),0,cores[actual_cpu()].idle.thread);
    smp_fail(__LINE__);
}

static void report(void) __attribute__((noreturn));
static void report(void)
{
    word(0x4332515449430001ULL); word(CPU_COUNT); word(version); word(REG(cntfrq_el0));
    word(LOAD(&issued)); word(LOAD(&served));
    for (unsigned r=0;r<QUANTA;r++) {
        word(LOAD(&first[r]));
        for (unsigned i=0;i<CPU_COUNT;i++) {
            struct sample *s = &logbook[r][i];
            word(((uint64_t)s->pc<<32)|(s->transfer<<24)|(s->target<<16)|
                 (s->pull<<12)|(s->offer<<8)|(s->dest_job<<4)|s->source_job);
            word(s->ticks); word(s->elapsed); word(s->counter);
        }
    }
    for (unsigned i=0;i<CPU_COUNT;i++) {
        struct core *c = &cores[i];
        CHECK(LOAD(&c->done));
        word(c->affinity); word(c->entered); word(c->arrivals);
        word(c->eois); word(c->restored); word(affinity_info(i));
        word(jobs[i].phase); word(jobs[i].moves); word(jobs[i].visited); word(jobs[i].history);
    }
    word(0x54494320454e4400ULL);
    stop();
}

static void idle(void *last)
{
    unsigned i = actual_cpu();
    CHECK(!last);
    identity(i,i,0);
    init_gic(i);
    timer_init(i);
    parallel_init(i);
    setup_partner(i);
    STORE(&cores[i].online,1);
    if (!i) {
        online_all();
        STORE(&started,1);
    }
    wait_until(&started,1);
    void *prev = Switch_context(cores[i].idle.thread,0,job_thread(i));
    identity(i,i,0);
    CHECK(prev==job_thread(logbook[QUANTA-1][i].dest_job));
    MMIO(SGI(i)+0x180) = PPI;
    SYNC();
    CHECK(!((MMIO(SGI(i)+0x100)|MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&PPI));
    finish(i);
}
