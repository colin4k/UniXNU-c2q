// A bounded workload on independent dispatch loops. No rendezvous after
// startup. Only idle stacks may publish a thread whose context was saved.
#define NT (2*CPU_COUNT)
#define STEPS 3
#define PPI (1u<<27)
#define NOW() REG(cntvct_el0)
extern void stream_init(unsigned,unsigned);
extern void stream_enqueue(unsigned,unsigned);
extern unsigned stream_pick(unsigned,unsigned);
extern int stream_expire(unsigned,unsigned);
extern void stream_detach(unsigned,unsigned);
extern uint64_t low_compute(uint64_t,uint64_t *,uint64_t,uint64_t);
extern const char timer_enabled[],loop_begin[],loop_end[];

enum { ARRIVE=1, PICK, TICK, YIELD_CPU, RESUME, SLEEP, WAKE, DONE,
       PARK, NOTIFY, SIGNAL, ARM, FIRE, BURST };
enum { NEW, READY, ACTIVE, ASLEEP, FINISHED };
struct task {
    uint64_t release, result, due, history;
    unsigned state, step;
};
static struct task task[NT];
static struct context extra[CPU_COUNT];
static struct {
    uint64_t irq;
    unsigned running, reason;
} lane[CPU_COUNT];
static struct { uint64_t time, data; } journal[2048];
static unsigned length, active, done, parked, notified, alarm_cpu;
static uint64_t issued, served, next_arrival, alarm_time, unit;

// All shared scheduler state and journal writes are serialized. Never
// hold this ticket while sleeping, switching stacks or unmasking IRQs.
static void lock(void)
{
    uint64_t ticket = __atomic_fetch_add(&issued,1,__ATOMIC_RELAXED);
    wait_until(&served,ticket);
    CHECK(LOAD(&served)==ticket && (REG(daif)&128));
}
static void unlock(void) { STORE(&served,LOAD(&served)+1); }

static uint64_t event(unsigned type,unsigned cpu,unsigned id,uint64_t arg)
{
    CHECK(length<2048 && arg<(1ULL<<40));
    uint64_t now = NOW();
    journal[length].data = ((uint64_t)type<<56)|((uint64_t)cpu<<48)|((uint64_t)id<<40)|arg;
    journal[length++].time = now;
    return now;
}

static unsigned here(void)
{
    uint64_t mpidr;
    __asm__ volatile("mrs %0,mpidr_el1" : "=r"(mpidr));
    CHECK((mpidr&255)<CPU_COUNT);
    return mpidr&255;
}

static void check_running(unsigned i,unsigned id)
{
    CHECK(id<NT && lane[i].running==id+1 && task[id].state==ACTIVE);
    if (id<CPU_COUNT) {
        identity(i,id,1);
        return;
    }
    struct context *t = &extra[id-CPU_COUNT];
    uint64_t *thread = job_thread(id);
    uintptr_t sp;
    __asm__ volatile("mov %0,sp" : "=r"(sp));
    CHECK(current_thread()==thread && cores[i].cpu[CPU_ACTIVE_THREAD/8]==(uintptr_t)thread);
    CHECK(thread[ACT_CPUDATAP/8]==(uintptr_t)cores[i].cpu && REG(tpidr_el0)==COOKIE(i));
    CHECK(REG(tpidrro_el0)==0x7000+id && REG(contextidr_el1)==0x8000+id);
    CHECK(sp>(uintptr_t)t->stack && sp<=(uintptr_t)(t->stack+512));
    CHECK(t->stack[0]==0xdea000+id && (REG(daif)&128));
}

static void notify(unsigned i)
{
    if (!parked) return;
    unsigned targets = parked;
    CHECK(!(targets&notified) && !(targets&(1u<<i)));
    notified |= targets;
    parked = 0;
    event(NOTIFY,i,0,targets);
    __asm__ volatile("dsb ishst\n msr icc_sgi1r_el1,%0\n isb" :: "r"((uint64_t)targets) : "memory");
}

static void enqueue(unsigned i,unsigned id,unsigned target,unsigned why)
{
    CHECK(task[id].state==(why==ARRIVE ? NEW : why==WAKE ? ASLEEP : ACTIVE));
    task[id].state=READY;
    stream_enqueue(target,id);
    event(why,i,id,target);
}

#ifdef SMPWAIT
#include "smp_wait.h"
#endif

static void due(unsigned i)
{
    uint64_t now = NOW();
    int added = 0;
    if (next_arrival && now>=next_arrival) {
        for (unsigned id=CPU_COUNT+1;id<NT;id++)
            enqueue(i,id,CPU_COUNT-1,ARRIVE);
        next_arrival=0;
        added=1;
    }
    for (unsigned id=0;id<NT;id++) {
#ifdef SMPWAIT
        if (task[id].state==ASLEEP) added |= contend(i,id,now);
#else
        if (task[id].state==ASLEEP && now>=task[id].due) {
            enqueue(i,id,(id+task[id].step)%CPU_COUNT,WAKE);
            added=1;
        }
#endif
    }
    if (added) notify(i);
}

static uint64_t earliest(void)
{
    uint64_t deadline=next_arrival;
    for (unsigned id=0;id<NT;id++) {
        if (task[id].state!=ASLEEP) continue;
#ifdef SMPWAIT
        uint64_t d=pending_deadline(id);
#else
        uint64_t d=task[id].due;
#endif
        if (d && (!deadline || d<deadline)) deadline=d;
    }
#ifndef SMPWAIT
    CHECK(deadline);
#endif
    return deadline;
}

// A CPU commits to exactly one interrupt source while holding the lock.
// A pending interrupt wakes WFI even if delivery is still masked.
static void wait_idle(unsigned i)
{
    uint64_t deadline=started && !active && !alarm_cpu ? earliest() : 0;
    if (deadline) {
        alarm_cpu=i+1;
        alarm_time=deadline;
        event(ARM,i,0,0);
        WRITE(cntv_cval_el0,alarm_time);
        WRITE(cntv_ctl_el0,1);
        SYNC();
    } else {
        CHECK(!((parked|notified)&(1u<<i)));
        parked |= 1u<<i;
        event(PARK,i,0,0);
    }
    STORE(&lane[i].irq,0);
    unlock();
    while (!LOAD(&lane[i].irq))
        __asm__ volatile("wfi\n msr daifclr,#2\n isb\n nop\n msr daifset,#2\n isb" ::: "memory");
}

static void stop_running(unsigned i,unsigned id,unsigned reason)
{
    CHECK(!lane[i].reason);
    lane[i].reason=reason;
    void *prev=Switch_context(job_thread(id),0,cores[i].idle.thread);
    unsigned dest=here();
    CHECK(prev==cores[dest].idle.thread);
    check_running(dest,id);
}

void stream_irq(uint64_t iar,const volatile uint64_t *frame)
{
    unsigned i=here();
    CHECK(iar==0 || iar==27);
    uint32_t bit=1u<<iar;
    CHECK(MMIO(SGI(i)+0x300)&bit);
    uint64_t compare=0;
    if (iar==27) {
        compare=REG(cntv_cval_el0);
        CHECK((REG(cntv_ctl_el0)&7)==5 && NOW()>=compare);
        WRITE(cntv_ctl_el0,0);
    }
    SYNC();
    WRITE(icc_eoir1_el1,iar);
    SYNC();
    CHECK(!((MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&bit));
    ++cores[i].arrivals;
    if (!lane[i].running) {
        identity(i,i,0);
        lock();
        if (iar==27) {
            CHECK(alarm_cpu==i+1 && compare==alarm_time);
            alarm_cpu=0;
            event(FIRE,i,0,0);
            due(i);
        } else {
            CHECK(notified&(1u<<i));
            notified &= ~(1u<<i);
            event(SIGNAL,i,0,0);
        }
        unlock();
        STORE(&lane[i].irq,1);
        return;
    }
    unsigned id=lane[i].running-1;
    check_running(i,id);
    struct task *t=&task[id];
    CHECK(iar==27 && frame[0]==unit && compare>=frame[9]+unit);
    CHECK(frame[1]==(uintptr_t)&t->release && frame[2]==t->step+1 && frame[3]==id);
    CHECK(frame[20]==REG(elr_el1) && frame[21]==REG(spsr_el1));
    CHECK((frame[21]&0xf000008f)==0x60000005 && frame[5]==0xa505 && frame[16]==0xa516);
    CHECK(frame[20]>=(uintptr_t)timer_enabled && frame[20]<(uintptr_t)loop_end);
    unsigned pc=frame[20]==(uintptr_t)timer_enabled ? 9 : (frame[20]-(uintptr_t)loop_begin)/4;
    CHECK(pc<=9 && frame[7]+(pc==1 || pc==2 ? 3 : 0)==3*frame[4]);
    uint64_t saved[22];
    for (unsigned k=0;k<22;k++) saved[k]=frame[k];
    lock();
    if (task[1].state==NEW) {
        CHECK(!i && !id && !t->step);
        next_arrival=event(BURST,i,id,0)+2*unit;
        for (unsigned j=1;j<=CPU_COUNT;j++) enqueue(i,j,0,ARRIVE);
        notify(i);
    } else due(i);
    int preempt=stream_expire(i,id);
    event(TICK,i,id,(frame[4]<<5)|(pc<<1)|preempt);
    unlock();
    if (preempt) stop_running(i,id,YIELD_CPU);
    unsigned dest=here();
    check_running(dest,id);
    for (unsigned k=0;k<22;k++) CHECK(saved[k]==frame[k]);
    STORE(&t->result,frame[4]+(pc==0 || pc>=5));
    STORE(&t->release,t->step+1);
}

__attribute__((noinline)) static void returned(unsigned i,unsigned id,uint64_t count)
{
    struct task *t=&task[id];
    check_running(i,id);
    CHECK(count && count==LOAD(&t->result) && LOAD(&t->release)==t->step+1);
    t->history=t->history*257+(count^(i<<8)^id^t->step);
    lock();
    event(RESUME,i,id,count);
    unlock();
}

static void relay(void *last)
{
    unsigned id=0;
    while (id<NT && job_thread(id)!=current_thread()) ++id;
    CHECK(id<NT && last==cores[here()].idle.thread);
    volatile uint64_t cookie=0xc2b000+id;
    for (unsigned step=0;step<STEPS;step++) {
        check_running(here(),id);
        CHECK(cookie==0xc2b000+id && task[id].step==step);
        uint64_t count=low_compute(unit,&task[id].release,step+1,id);
        unsigned dest=here();
        returned(dest,id,count);
#ifdef SMPWAIT
        if (step+1<STEPS) prepare_wait(dest,id);
#endif
        stop_running(dest,id,step+1==STEPS ? DONE : SLEEP);
    }
    smp_fail(__LINE__);
}

static void retire(unsigned i,unsigned id)
{
    struct task *t=&task[id];
    unsigned why=lane[i].reason;
    CHECK(lane[i].running==id+1 && active && t->state==ACTIVE);
    lane[i].running=lane[i].reason=0;
    --active;
    stream_detach(i,id);
    if (why==YIELD_CPU) {
        enqueue(i,id,i,why);
        notify(i);
    } else if (why==SLEEP) {
        CHECK(++t->step<STEPS);
        t->state=ASLEEP;
#ifdef SMPWAIT
        commit_wait(i,id);
#else
        uint64_t delay=unit*(2+(id+t->step)%5);
        t->due=event(SLEEP,i,id,delay)+delay;
#endif
    } else {
        CHECK(why==DONE && ++t->step==STEPS);
        t->state=FINISHED;
        event(DONE,i,id,t->history);
        if (++done==NT) notify(i);
    }
}

static void report(void) __attribute__((noreturn));
static void report(void)
{
    CHECK(!active && !alarm_cpu && !parked && !notified && done==NT);
#ifdef SMPWAIT
    word(0x433251464c4f0002ULL);
#else
    word(0x433251464c4f0001ULL);
#endif
    word(CPU_COUNT); word(version); word(REG(cntfrq_el0));
    word(length);
    for (unsigned k=0;k<length;k++) {
        word(journal[k].time);
        word(journal[k].data);
    }
    for (unsigned i=0;i<CPU_COUNT;i++) {
        CHECK(LOAD(&cores[i].done));
        word(cores[i].entered); word(cores[i].arrivals); word(affinity_info(i));
    }
    word(0x464c4f20454e4400ULL);
    stop();
}

static void idle(void *last)
{
    unsigned i=here(), id=CPU_COUNT+i;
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
    uint64_t *thread=job_thread(id);
    struct context *t=&extra[i];
    thread[TH_KSTACKPTR/8]=(uintptr_t)t->saved;
    thread[TH_CTH_SELF/8]=0x7000+id;
    thread[TH_THREAD_ID/8]=0x8000+id;
    t->stack[0]=0xdea000+id;
    t->saved[SS64_KERNEL_SP/8]=(uintptr_t)(t->stack+512);
    t->saved[SS64_KERNEL_LR/8]=(uintptr_t)relay;
    STORE(&cores[i].online,1);
    if (!i) {
        online_all();
        unit=REG(cntfrq_el0)/1000;
        for (;;) {
            lock();
            if (parked==EVERYONE-1) break;
            unlock();
        }
#ifdef SMPWAIT
        fifo_start(CPU_COUNT);
#endif
        started=1;
        enqueue(0,0,0,ARRIVE);
        unlock();
    }
    for (;;) {
        lock();
        if (done==NT) {
            unlock();
            break;
        }
        if (!started) { wait_idle(i); continue; }
        due(i);
        unsigned pick=stream_pick(i,CPU_COUNT);
        if (!pick) { wait_idle(i); continue; }
        id=pick&15;
        CHECK(task[id].state==READY && !lane[i].running);
        task[id].state=ACTIVE;
        lane[i].running=id+1;
        ++active;
        event(PICK,i,id,pick>>4);
        uint64_t *next=job_thread(id);
        next[ACT_CPUDATAP/8]=(uintptr_t)cores[i].cpu;
        unlock();
        CHECK(Switch_context(cores[i].idle.thread,0,next)==next);
        identity(i,i,0);
        lock();
        retire(i,id);
        unlock();
    }
    MMIO(SGI(i)+0x180)=PPI;
    SYNC();
    CHECK(!((MMIO(SGI(i)+0x100)|MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&PPI));
    finish(i);
}
