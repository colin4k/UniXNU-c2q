// One low thread per CPU and N movable urgent workers. The distributor
// rotates. Exactly one batch is live, with concurrent execution inside it.
extern void parallel_init(unsigned);
extern void parallel_empty(unsigned);
extern void parallel_seed(unsigned,unsigned);
extern void parallel_pull(unsigned,unsigned,unsigned);
extern void *parallel_choose(unsigned);
extern void parallel_restore(unsigned,void *);
extern uint64_t low_compute(uint64_t *,uint64_t *,uint64_t);
extern const char loop_begin[], loop_end[];

static struct context high[CPU_COUNT];
static struct lane {
    uint64_t ready, ignored, running, computed, release, returned;
    uint64_t expected, order, tickets, pc_mask;
} __attribute__((aligned(64))) lanes[CPU_COUNT];
static uint64_t issued, serving, seeded;

static void notify_mask(unsigned mask)
{
    CHECK(mask && !(mask & (1u<<index_cpu())) && !(mask & ~EVERYONE));
    cores[index_cpu()].sent += __builtin_popcount(mask);
    __asm__ volatile("dsb ishst\n msr icc_sgi1r_el1,%0\n isb" :: "r"((uint64_t)mask) : "memory");
}

static void check_high(unsigned i, unsigned id)
{
    struct context *t = &high[id];
    uint64_t *thread = job_thread(8+id);
    uintptr_t sp;
    __asm__ volatile("mov %0,sp" : "=r"(sp));
    CHECK(current_thread()==thread && cores[i].cpu[CPU_ACTIVE_THREAD/8]==(uintptr_t)thread);
    CHECK(thread[ACT_CPUDATAP/8]==(uintptr_t)cores[i].cpu && REG(tpidr_el0)==COOKIE(i));
    CHECK(REG(tpidrro_el0)==0x3000+id && REG(contextidr_el1)==0x4000+id);
    CHECK(sp>(uintptr_t)t->stack && sp<=(uintptr_t)(t->stack+512));
    CHECK(t->stack[0]==0xdef000+id && (REG(daif)&128));
}

__attribute__((noinline)) static uint64_t compute(uint64_t token, unsigned epoch, unsigned i)
{
    for (unsigned k=0;k<256;k++)
        token = (token ^ ((epoch<<16)|(i<<8)|k))*0x100000001b3ULL;
    return token;
}

// Re-read MPIDR whenever a saved worker resumes on another core.
static void high_entry(void *last)
{
    unsigned id = 0;
    while (id<CPU_COUNT && job_thread(8+id)!=current_thread()) ++id;
    CHECK(id<CPU_COUNT);
    volatile uint64_t token = 0x8100+id;
    for (unsigned epoch=1;epoch<=CPU_COUNT;epoch++) {
        uint64_t affinity;
        __asm__ volatile("mrs %0,mpidr_el1" : "=r"(affinity));
        unsigned i = affinity&255, donor = epoch-1;
        CHECK(i<CPU_COUNT && last==job_thread(i));
        check_high(i,id);
        CHECK(LOAD(&jobs[id].phase)==3*epoch-2 && (epoch==1 || jobs[id].history==token));
        STORE(&lanes[i].running,epoch);
        if (i==epoch%CPU_COUNT) {
            // Require all thieves to be in their workers before interrupting
            // the donor. This also leaves exactly one job on its run queue.
            for (unsigned p=0;p<CPU_COUNT;p++)
                if (p!=donor) wait_until(&lanes[p].running,epoch);
            wait_until(&lanes[donor].ready,epoch);
            notify_mask(1u<<donor);
        }
        for (unsigned p=0;p<CPU_COUNT;p++) wait_until(&lanes[p].running,epoch);
        token = compute(token,epoch,i);
        jobs[id].history = token;
        jobs[id].visited |= 1u<<i;
        STORE(&lanes[i].computed,epoch);
        for (unsigned p=0;p<CPU_COUNT;p++) wait_until(&lanes[p].computed,epoch);
        check_high(i,id);
        transition(id,3*epoch-2);
        last = Switch_context(job_thread(8+id),0,job_thread(i));
    }
    smp_fail(__LINE__);
}

static void init_high(unsigned id)
{
    struct context *t = &high[id];
    uint64_t *thread = job_thread(8+id);
    thread[TH_KSTACKPTR/8] = (uintptr_t)t->saved;
    thread[TH_CTH_SELF/8] = 0x3000+id;
    thread[TH_THREAD_ID/8] = 0x4000+id;
    t->stack[0] = 0xdef000+id;
    t->saved[SS64_KERNEL_SP/8] = (uintptr_t)(t->stack+512);
    t->saved[SS64_KERNEL_LR/8] = (uintptr_t)high_entry;
}

static unsigned pull(unsigned i, unsigned donor)
{
    unsigned first = donor*(CPU_COUNT-1);
    unsigned ticket = __atomic_fetch_add(&issued,1,__ATOMIC_ACQ_REL);
    CHECK(ticket>=first && ticket<first+CPU_COUNT-1);
    // Make all contenders take a ticket before allowing the first dequeue.
    wait_until(&issued,first+CPU_COUNT-1);
    wait_until(&serving,ticket);
    CHECK(LOAD(&serving)==ticket);
    unsigned remaining = CPU_COUNT-(ticket-first);
    parallel_pull(i,donor,remaining);
    STORE(&serving,ticket+1);
    return remaining-1;
}

void receive_sgi(uint64_t iar, const uint64_t *frame)
{
    unsigned i = index_cpu();
    struct lane *l = &lanes[i];
    struct core *c = &cores[i];
    unsigned epoch = LOAD(&l->ready);
    CHECK(epoch && epoch<=CPU_COUNT && LOAD(&l->returned)==epoch-1);
    unsigned donor = epoch-1;
    identity(i,i,1);
    CHECK(iar==0 && (MMIO(SGI(i)+0x300)&1));
    CHECK(frame[20]==REG(elr_el1) && frame[21]==REG(spsr_el1));
    CHECK((frame[21]&0xf000008f)==0x60000005);
    CHECK(frame[20]>=(uintptr_t)loop_begin && frame[20]<(uintptr_t)loop_end);
    unsigned pc = (frame[20]-(uintptr_t)loop_begin)/4;
    CHECK(pc<9 && frame[0]==(uintptr_t)&l->ready && frame[1]==(uintptr_t)&l->release);
    CHECK(frame[2]==epoch && frame[5]==0xa505 && frame[16]==0xa516);
    CHECK(frame[7]+(pc==1 || pc==2 ? 3 : 0)==3*frame[4]);
    l->pc_mask |= 1u<<pc;
    ++c->arrivals;
    SYNC();
    WRITE(icc_eoir1_el1,iar);
    SYNC();
    CHECK(!((MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&1));
    ++c->eois;
    if (i!=donor && LOAD(&l->ignored)<epoch) {
        CHECK(LOAD(&seeded)==epoch-1);
        parallel_empty(i);
        STORE(&l->ignored,epoch);
        return;
    }
    CHECK(LOAD(&seeded)==epoch && LOAD(&l->release)==epoch-1);
    unsigned id = i==donor ? 0 : pull(i,donor);
    uint64_t *next = parallel_choose(i);
    CHECK(next==job_thread(8+id));
    transition(id,3*(epoch-1));
    l->order = l->order*16+id+1;
    if (i!=donor) ++l->tickets;
    next[ACT_CPUDATAP/8] = (uintptr_t)c->cpu;
    // Leave the interrupted low thread's exception frame on its own stack.
    CHECK(Switch_context(job_thread(i),0,next)==next);
    identity(i,i,1);
    parallel_restore(i,next);
    transition(id,3*epoch-1);
    CHECK(LOAD(&l->computed)==epoch && frame[20]==REG(elr_el1));
    ++c->runs;
    // At PC 0 the next ADD has not run. At PCs 5–8 the old release
    // value already forced one more loop iteration before the exit.
    STORE(&l->expected,frame[4]+(pc==0 || pc>=5));
    STORE(&l->release,epoch);
}

__attribute__((noinline)) static void resumed(unsigned i, unsigned epoch, uint64_t result)
{
    identity(i,i,1);
    CHECK(result && result==LOAD(&lanes[i].expected) && LOAD(&lanes[i].release)==epoch);
    CHECK(cores[i].runs==epoch);
    ++cores[i].restored;
}

static void relay(void *last)
{
    unsigned i = index_cpu();
    struct lane *l = &lanes[i];
    CHECK(last==cores[i].idle.thread);
    for (unsigned epoch=1;epoch<=CPU_COUNT;epoch++) {
        identity(i,i,1);
        unsigned donor = epoch-1;
        if (i==donor) {
            for (unsigned p=0;p<CPU_COUNT;p++)
                if (p!=i) wait_until(&lanes[p].ready,epoch);
            unsigned peers = EVERYONE^(1u<<i);
            notify_mask(peers);
            for (unsigned p=0;p<CPU_COUNT;p++)
                if (p!=i) wait_until(&lanes[p].ignored,epoch);
            parallel_seed(i,CPU_COUNT);
            STORE(&seeded,epoch);
            notify_mask(peers);
        }
        uint64_t result = low_compute(&l->ready,&l->release,epoch);
        resumed(i,epoch,result);
        STORE(&l->returned,epoch);
        for (unsigned p=0;p<CPU_COUNT;p++) wait_until(&lanes[p].returned,epoch);
    }
    CHECK(Switch_context(job_thread(i),0,cores[i].idle.thread)==0);
    smp_fail(__LINE__);
}

static void report(void) __attribute__((noreturn));
static void report(void)
{
    word(0x4332515041520001ULL);
    word(CPU_COUNT); word(version); word(REG(cntfrq_el0));
    word(LOAD(&issued)); word(LOAD(&serving));
    for (unsigned i=0;i<CPU_COUNT;i++) {
        struct core *c = &cores[i];
        CHECK(LOAD(&c->done));
        word(c->affinity); word(c->entered); word(c->sent); word(c->arrivals);
        word(c->eois); word(c->runs); word(c->restored); word(lanes[i].tickets);
        word(lanes[i].order); word(lanes[i].pc_mask); word(affinity_info(i));
        word(jobs[i].phase); word(jobs[i].visited); word(jobs[i].history);
    }
    word(0x50415220454e4400ULL);
    stop();
}

static void idle(void *last)
{
    unsigned i = index_cpu();
    CHECK(!last);
    identity(i,i,0);
    init_gic(i);
    parallel_init(i);
    init_high(i);
    STORE(&cores[i].online,1);
    if (!i) {
        online_all();
        STORE(&started,1);
    }
    wait_until(&started,1);
    CHECK(Switch_context(cores[i].idle.thread,0,job_thread(i))==job_thread(i));
    identity(i,i,0);
    finish(i);
}
