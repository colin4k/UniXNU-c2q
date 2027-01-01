// Small single-cluster QEMU virt probe. No phone MMIO or production boot path.
#ifndef QEMU_VIRT_ONLY
#error QEMU only
#endif
#include <stdint.h>
#include "smp_layout.h"

#define ROUNDS 8
#define REG(name) __builtin_arm_rsr64(#name)
#define WRITE(name,value) __builtin_arm_wsr64(#name,(uint64_t)(value))
#define SYNC() __asm__ volatile("dsb sy\n isb" ::: "memory")
#define CHECK(condition) do { if (!(condition)) smp_fail(__LINE__); } while (0)
#define LOAD(p) __atomic_load_n(p,__ATOMIC_ACQUIRE)
#define STORE(p,v) __atomic_store_n(p,v,__ATOMIC_RELEASE)
#define MMIO(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define DIST 0x08000000UL
#define REDIST(i) (0x080a0000UL + (i)*0x20000UL)
#define SGI(i) (REDIST(i)+0x10000)
#define COOKIE(i) (0xc200UL+(i))

// Sparse storage only for the fields touched by the pinned XNU routines.
struct context {
    uint64_t thread[192], saved[24];
    uint64_t stack[512];
} __attribute__((aligned(64)));
struct core {
    struct context idle, worker;
    uint64_t cpu[192];
    uint64_t entered, cookie, affinity, typer, online, done;
    uint64_t from_mask, sent, arrivals, eois, runs, restored;
    uint64_t inbox, sequence, digest, history;
} __attribute__((aligned(64)));
static struct core cores[CPU_COUNT];
static uint64_t use_smc, version;
extern void secondary(void);
extern uint64_t psci_call(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
extern void machine_load_context(void *) __attribute__((noreturn));
extern void *Switch_context(void *,void *,void *);
extern void *current_thread(void);

static unsigned index_cpu(void) { return REG(mpidr_el1) & 255; }
static void uart(char c)
{
    while (MMIO(0x09000018) & 32) {}
    MMIO(0x09000000) = c;
}
static void word(uint64_t v)
{
    for (int n=60;n>=0;n-=4) uart("0123456789abcdef"[(v>>n)&15]);
    uart('\n');
}
static void stop(void) __attribute__((noreturn));
static void stop(void)
{
    psci_call(0x84000008,0,0,0,use_smc);
    for (;;) __asm__ volatile("wfe");
}
__attribute__((noreturn)) void smp_fail(unsigned line)
{
    word(0xbad0000000000000ULL | ((uint64_t)index_cpu()<<32) | line);
    stop();
}

static uint64_t affinity_info(unsigned i)
{
    return psci_call(0xc4000004,i,0,0,use_smc);
}

static void init_gic(unsigned i)
{
    uintptr_t r = REDIST(i), s = SGI(i);
    WRITE(icc_sre_el1,1);
    SYNC();
    uint64_t typer = *(volatile uint64_t *)(r+8);
    cores[i].typer = typer>>32;
    CHECK((typer>>32) == i);
    MMIO(r+0x14) &= ~2u;
    while (MMIO(r+0x14) & 4) {}
    MMIO(s+0x180) = 1;
    MMIO(s+0x280) = 1;
    MMIO(s+0x80) |= 1;
    *(volatile uint8_t *)(s+0x400) = 0x60;
    if (!i) MMIO(DIST) = 0x12;
    SYNC();
    WRITE(icc_pmr_el1,255);
    WRITE(icc_ctlr_el1,0);
    WRITE(icc_igrpen1_el1,1);
    MMIO(s+0x100) = 1;
    SYNC();
    CHECK((MMIO(s+0x80)&1) && (MMIO(s+0x100)&1));
    CHECK(!((MMIO(s+0x200)|MMIO(s+0x300))&1));
}

static void online_all(void)
{
    version = (uint32_t)psci_call(0x84000000,0,0,0,use_smc);
    CHECK(version >= 2 && version < 0x80000000);
    for (unsigned i=1;i<CPU_COUNT;i++) {
        CHECK(affinity_info(i) == 1);
        SYNC();
        CHECK(!psci_call(0xc4000003,i,(uintptr_t)secondary,COOKIE(i),use_smc));
        while (!LOAD(&cores[i].online)) __asm__ volatile("yield");
        CHECK(affinity_info(i) == 0);
    }
}

static void finish(unsigned i) __attribute__((noreturn));
#ifdef MIGRATE
#include "migration.h"
#else
static void identity(unsigned i, unsigned worker)
{
    struct core *c = &cores[i];
    struct context *t = worker ? &c->worker : &c->idle;
    uintptr_t sp;
    __asm__ volatile("mov %0,sp" : "=r"(sp));
    CHECK(current_thread() == t->thread && c->cpu[CPU_ACTIVE_THREAD/8] == (uintptr_t)t->thread);
    CHECK(t->thread[ACT_CPUDATAP/8] == (uintptr_t)c->cpu);
    CHECK(REG(tpidr_el0) == COOKIE(i) && REG(tpidrro_el0) == 0x1000+2*i+worker);
    CHECK(REG(contextidr_el1) == 0x2000+2*i+worker);
    CHECK(sp > (uintptr_t)t->stack && sp <= (uintptr_t)(t->stack+512));
    CHECK(t->stack[0] == (0xabc000+2*i+worker) && (REG(daif)&128));
}

// Each CPU takes SGI 0 on the idle stack. The worker runs after ERET.
void receive_sgi(uint64_t iar)
{
    unsigned i = index_cpu();
    struct core *c = &cores[i];
    identity(i,0);
    CHECK(iar == 0 && (MMIO(SGI(i)+0x300)&1));
    unsigned round = c->runs;
    CHECK(round < ROUNDS && c->arrivals == round && c->eois == round);
    unsigned source = (i + ((round&1) ? 1 : CPU_COUNT-1)) % CPU_COUNT;
    CHECK(LOAD(&c->sequence) == (((round+1)<<16)|(source<<8)|i));
    c->from_mask |= 1u<<source;
    ++c->arrivals;
    SYNC();
    WRITE(icc_eoir1_el1,iar);
    SYNC();
    CHECK(!((MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&1));
    STORE(&c->eois,round+1);
}

static void send_sgi(unsigned i, unsigned round, uint64_t value)
{
    unsigned to = (i + ((round&1) ? CPU_COUNT-1 : 1)) % CPU_COUNT;
    struct core *target = &cores[to];
    CHECK(i != to && LOAD(&target->online) && LOAD(&target->eois) == round);
    STORE(&target->inbox,value);
    STORE(&target->sequence,((round+1)<<16)|(i<<8)|to);
    ++cores[i].sent;
    // Only Aff0 varies on this checked virt configuration.
    __asm__ volatile("dsb ishst\n msr icc_sgi1r_el1,%0\n isb" :: "r"(1ULL<<to) : "memory");
}

static void relay(void *last)
{
    unsigned i = index_cpu();
    struct core *c = &cores[i];
    for (;;) {
        identity(i,1);
        CHECK(last == c->idle.thread && c->runs < ROUNDS && LOAD(&c->eois) == c->runs+1);
        uint64_t input = LOAD(&c->inbox);
        c->digest = (input ^ (0x100*(c->runs+1)+i)) * 0x100000001b3ULL;
        // Fold every round into the serial record, including the first seven.
        c->history = c->history*257 + c->digest;
        ++c->runs;
        last = Switch_context(c->worker.thread,0,c->idle.thread);
    }
}

static void report(void) __attribute__((noreturn));
static void report(void)
{
    word(0x433251534d500001ULL);
    word(CPU_COUNT);
    word(version);
    word(REG(cntfrq_el0));
    for (unsigned i=0;i<CPU_COUNT;i++) {
        struct core *c = &cores[i];
        CHECK(LOAD(&c->done));
        word(c->affinity);
        word(c->entered);
        word(c->cookie);
        word(c->typer);
        word(c->from_mask);
        word(c->sent);
        word(c->arrivals);
        word(c->eois);
        word(c->runs);
        word(c->restored);
        word(c->history);
        word(affinity_info(i));
    }
    word(0x534d5020454e4400ULL);
    stop();
}

static void idle(void *last)
{
    unsigned i = index_cpu();
    struct core *c = &cores[i];
    CHECK(!last);
    identity(i,0);
    init_gic(i);
    STORE(&c->online,1);
    if (!i) online_all();
    for (unsigned round=0;round<ROUNDS;round++) {
        if (!i) send_sgi(i,round,0xc2a00000+round);
        // A pending IRQ wakes WFI even while masked. Unmask after WFI to
        // avoid losing a wakeup between the counter check and the wait.
        while (LOAD(&c->eois) == round)
            __asm__ volatile("wfi\n msr daifclr,#2\n isb\n nop\n msr daifset,#2\n isb" ::: "memory");
        identity(i,0);
        CHECK(LOAD(&c->eois) == round+1 && c->arrivals == round+1);
        CHECK(Switch_context(c->idle.thread,0,c->worker.thread) == c->worker.thread);
        identity(i,0);
        CHECK(c->runs == round+1);
        ++c->restored;
        if (i) send_sgi(i,round,c->digest);
    }
    finish(i);
}
#endif

static void finish(unsigned i)
{
    struct core *c = &cores[i];
    MMIO(SGI(i)+0x180) = 1;
    SYNC();
    CHECK(!((MMIO(SGI(i)+0x100)|MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&1));
    STORE(&c->done,1);
    if (i) {
        psci_call(0x84000002,0,0,0,use_smc);
        smp_fail(__LINE__);
    }
    for (unsigned n=1;n<CPU_COUNT;n++) {
        while (affinity_info(n) != 1) __asm__ volatile("yield");
    }
    report();
}

void install_cpu(uint64_t cookie, uint64_t entered)
{
    unsigned i = index_cpu();
#ifdef MIGRATE
    map_shared_ram(i);
#endif
    if (!i) STORE(&use_smc,entered == 8);
    CHECK(entered == (LOAD(&use_smc) ? 8 : 4));
    CHECK(i < CPU_COUNT && REG(CurrentEL) == 4);
#ifdef HOTPLUG
    check_boot_cookie(i,cookie);
#else
    CHECK(cookie==COOKIE(i));
#endif
    struct core *c = &cores[i];
    c->entered = entered>>2;
    c->cookie = cookie;
    c->affinity = REG(mpidr_el1) & 0xff00ffffffULL;
    CHECK(c->affinity == i && !LOAD(&c->online));
    c->cpu[CPU_TPIDR_EL0/8] = COOKIE(i);
    for (unsigned w=0;w<2;w++) {
        struct context *t = w ? &c->worker : &c->idle;
        uint64_t *thread = t->thread;
#ifdef MIGRATE
        if (w) thread = job_thread(i);
#endif
        thread[TH_KSTACKPTR/8] = (uintptr_t)t->saved;
        thread[TH_CTH_SELF/8] = 0x1000+2*i+w;
        thread[TH_THREAD_ID/8] = 0x2000+2*i+w;
        thread[ACT_CPUDATAP/8] = (uintptr_t)c->cpu;
        t->stack[0] = 0xabc000+2*i+w;
        t->saved[SS64_KERNEL_SP/8] = (uintptr_t)(t->stack+512);
        t->saved[SS64_KERNEL_LR/8] = (uintptr_t)(w ? relay : idle);
    }
    machine_load_context(c->idle.thread);
}
