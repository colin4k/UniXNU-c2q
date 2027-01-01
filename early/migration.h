// Included by the QEMU-only SMP harness. Calls into migration.elf.o.
extern void *job_thread(unsigned);
extern void init_inbox(unsigned);
extern void *reserve_job(unsigned,unsigned);
extern int link_job(unsigned,unsigned,void *);
extern unsigned collect_jobs(unsigned,unsigned);
extern void *next_job(unsigned,unsigned);

#define EPOCHS (2*CPU_COUNT)
#define EVERYONE ((1u<<CPU_COUNT)-1)
static uint64_t tables[3][512] __attribute__((aligned(4096)));
static void map_shared_ram(unsigned i)
{
    // 39-bit VA, 4 KiB granule. The probe occupies the first 2 MiB of RAM.
    // Only the GIC and PL011 device windows are accessible outside RAM.
    if (!i) {
        tables[0][0] = (uintptr_t)tables[1] | 3;
        tables[0][1] = (uintptr_t)tables[2] | 3;
        tables[1][DIST>>21] = DIST | 0x60000000000401ULL;
        tables[1][0x09000000>>21] = 0x09000000 | 0x60000000000401ULL;
        tables[2][0] = 0x40000705; // Normal WB, inner-shareable, AF
    }
    SYNC();
    WRITE(mair_el1,0xff00);
    WRITE(ttbr0_el1,(uintptr_t)tables);
    WRITE(tcr_el1,(1UL<<23)|(25UL<<16)|0x3519);
    __asm__ volatile("isb\n tlbi vmalle1\n dsb sy\n isb" ::: "memory");
    WRITE(sctlr_el1,REG(sctlr_el1)|0x1005);
    SYNC();
    CHECK((REG(sctlr_el1)&0x1005)==0x1005);
}
static uint64_t started;
#if !defined(PARALLEL) && !defined(TIMESLICE) && !defined(STREAM) && !defined(INTERLOCK) && !defined(REARM) && !defined(HOTPLUG)
struct gate {
    uint64_t entered, reserved, complete, winner, gap;
} __attribute__((aligned(64)));
static struct gate gates[CPU_COUNT];
static uint64_t sealed;
#endif
#if !defined(STREAM) && !defined(INTERLOCK) && !defined(REARM) && !defined(HOTPLUG)
static struct {
    uint64_t phase, history, visited, moves;
} jobs[CPU_COUNT];
#endif

static void wait_until(uint64_t *p, unsigned epoch)
{
    while (LOAD(p)<epoch) __asm__ volatile("yield");
}

#if !defined(STREAM) && !defined(INTERLOCK) && !defined(REARM) && !defined(HOTPLUG)
static void transition(unsigned id, uint64_t old)
{
    CHECK(__atomic_compare_exchange_n(&jobs[id].phase,&old,old+1,0,
                                      __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE));
}

#endif

void check(int ok) { CHECK(ok); }
int ml_get_interrupts_enabled(void) { return !(REG(daif)&128); }

static void identity(unsigned i, unsigned id, unsigned working)
{
    struct core *c = &cores[i];
    struct context *t = working ? &cores[id].worker : &c->idle;
    uint64_t *thread = working ? job_thread(id) : t->thread;
    unsigned tag = 2*id+working;
    uintptr_t sp;
    __asm__ volatile("mov %0,sp" : "=r"(sp));
    CHECK(current_thread() == thread && c->cpu[CPU_ACTIVE_THREAD/8] == (uintptr_t)thread);
    CHECK(thread[ACT_CPUDATAP/8] == (uintptr_t)c->cpu && REG(tpidr_el0) == COOKIE(i));
    CHECK(REG(tpidrro_el0) == 0x1000+tag && REG(contextidr_el1) == 0x2000+tag);
    CHECK(sp > (uintptr_t)t->stack && sp <= (uintptr_t)(t->stack+512));
    CHECK(t->stack[0] == 0xabc000+tag && (REG(daif)&128));
}

#ifdef HOTPLUG
#include "hotplug.h"
#elif defined(REARM)
#include "rearm.h"
#elif defined(INTERLOCK)
#include "interlock.h"
#elif defined(STREAM)
#include "stream.h"
#elif defined(TIMESLICE)
#include "timeslice.h"
#elif defined(PARALLEL)
#include "parallel.h"
#else
void receive_sgi(uint64_t iar)
{
    unsigned i = index_cpu();
    struct core *c = &cores[i];
    identity(i,i,0);
    CHECK(iar==0 && (MMIO(SGI(i)+0x300)&1));
    CHECK(c->arrivals<2 && LOAD(&sealed)==i+1+c->arrivals*CPU_COUNT);
    ++c->arrivals;
    SYNC();
    WRITE(icc_eoir1_el1,iar);
    SYNC();
    CHECK(!((MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&1));
    STORE(&c->eois,c->arrivals);
}

// In lap two the last producer waits for an actual XNU batch_next miss.
void migration_gap(void)
{
    unsigned i = index_cpu();
    CHECK(LOAD(&sealed)==CPU_COUNT+i+1 && !LOAD(&gates[i].gap));
    STORE(&gates[i].gap,1);
}

static void *post(unsigned dest, unsigned id, unsigned epoch)
{
    transition(id,3*(epoch-1)); // suspended -> queued
    return reserve_job(dest,id);
}

static void publish(unsigned i, unsigned dest, unsigned epoch)
{
    void *last = 0;
    void *prev = post(dest,i,epoch);
    STORE(&gates[i].reserved,epoch);
    if (i == (dest+1)%CPU_COUNT) {
        for (unsigned p=0;p<CPU_COUNT;p++)
            if (p!=dest) wait_until(&gates[p].reserved,epoch);
        last = post(dest,dest,epoch);
        if (epoch<=CPU_COUNT) CHECK(!link_job(dest,dest,last));
        STORE(&sealed,epoch);
    }
    wait_until(&sealed,epoch);
    int wake = link_job(dest,i,prev);
    // Do not signal until all first-wave links are visible.
    STORE(&gates[i].complete,epoch);
    if (wake) {
        for (unsigned p=0;p<CPU_COUNT;p++)
            if (p!=dest) wait_until(&gates[p].complete,epoch);
        ++cores[i].sent;
        STORE(&gates[dest].winner,i+1);
        __asm__ volatile("dsb ishst\n msr icc_sgi1r_el1,%0\n isb" :: "r"(1ULL<<dest) : "memory");
    }
    if (last && epoch>CPU_COUNT) {
        wait_until(&gates[dest].gap,1);
        CHECK(!link_job(dest,dest,last));
    }
}

// Each entry here, including the second lap, runs on the original stack.
__attribute__((noinline)) static void resume_job(unsigned i, unsigned id, unsigned step)
{
    identity(i,id,1);
    CHECK(i==step%CPU_COUNT && LOAD(&jobs[id].phase)==3*step+2);
}

static void relay(void *last)
{
    unsigned id = 0;
    while (id<CPU_COUNT && current_thread()!=job_thread(id)) ++id;
    CHECK(id<CPU_COUNT);
    volatile uint64_t token = 0xc200+id;
    unsigned previous = CPU_COUNT;
    for (unsigned step=0;step<EPOCHS;step++) {
        uint64_t affinity;
        __asm__ volatile("mrs %0,mpidr_el1" : "=r"(affinity));
        unsigned i = affinity&255;
        CHECK(i<CPU_COUNT && i!=previous && last==cores[i].idle.thread);
        resume_job(i,id,step);
        CHECK(!step || jobs[id].history==token);
        token = (token ^ (256*(step+1)+i))*0x100000001b3ULL;
        jobs[id].history = token;
        jobs[id].visited |= 1u<<i;
        jobs[id].moves += step!=0;
        previous = i;
        ++cores[i].runs;
        last = Switch_context(job_thread(id),0,cores[i].idle.thread);
    }
    smp_fail(__LINE__);
}

static void consume(unsigned i, unsigned epoch)
{
    struct core *c = &cores[i];
    unsigned lap = (epoch-1)/CPU_COUNT;
    while (LOAD(&c->eois)==lap)
        __asm__ volatile("wfi\n msr daifclr,#2\n isb\n nop\n msr daifset,#2\n isb" ::: "memory");
    CHECK(LOAD(&c->eois)==lap+1 && c->arrivals==lap+1);
    unsigned sender = LOAD(&gates[i].winner);
    CHECK(sender && sender<=CPU_COUNT && sender!=i+1);
    c->from_mask = (c->from_mask<<4)|sender;
    CHECK(collect_jobs(i,CPU_COUNT)==EVERYONE && LOAD(&gates[i].gap)==lap);
    for (unsigned n=CPU_COUNT;n;n--) {
        unsigned id = n-1;
        uint64_t *t = next_job(i,n);
        CHECK(t==job_thread(id));
        transition(id,3*(epoch-1)+1); // queued -> running
        t[ACT_CPUDATAP/8] = (uintptr_t)c->cpu;
        CHECK(Switch_context(c->idle.thread,0,t)==t);
        identity(i,i,0);
        ++c->restored;
        CHECK(c->runs==c->restored);
        transition(id,3*(epoch-1)+2); // publish only after the stack was saved
        c->history = c->history*16+n;
    }
}

static void report(void) __attribute__((noreturn));
static void report(void)
{
    word(0x4332514d49470001ULL);
    word(CPU_COUNT);
    word(version);
    word(REG(cntfrq_el0));
    for (unsigned i=0;i<CPU_COUNT;i++) {
        struct core *c = &cores[i];
        CHECK(LOAD(&c->done));
        word(c->affinity); word(c->entered); word(c->from_mask); word(c->sent);
        word(c->arrivals); word(c->eois); word(c->runs); word(c->restored);
        word(c->history); word(gates[i].gap); word(affinity_info(i));
        word(jobs[i].phase); word(jobs[i].history); word(jobs[i].visited); word(jobs[i].moves);
    }
    word(0x4d494720454e4400ULL);
    stop();
}

static void idle(void *last)
{
    unsigned i = index_cpu();
    CHECK(!last);
    identity(i,i,0);
    init_gic(i);
    init_inbox(i);
    STORE(&cores[i].online,1);
    if (!i) {
        online_all();
        STORE(&started,1);
    }
    wait_until(&started,1);
    for (unsigned epoch=1;epoch<=EPOCHS;epoch++) {
        unsigned dest = (epoch-1)%CPU_COUNT;
        STORE(&gates[i].entered,epoch);
        for (unsigned p=0;p<CPU_COUNT;p++) wait_until(&gates[p].entered,epoch);
        if (i==dest) consume(i,epoch);
        else publish(i,dest,epoch);
    }
    STORE(&gates[i].entered,EPOCHS+1);
    for (unsigned p=0;p<CPU_COUNT;p++) wait_until(&gates[p].entered,EPOCHS+1);
    finish(i);
}

#endif

// Fatal XNU diagnostics have no console service in this bare-metal image.
void Assert(const char *file, int line, const char *expr) { smp_fail(0x5000+line); }
void panic(const char *fmt, ...) { smp_fail(0x6000); }
void __queue_element_linkage_invalid(void *element) { smp_fail(0x6001); }
