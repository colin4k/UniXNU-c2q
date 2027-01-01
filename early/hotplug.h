// QEMU virt only. Serial, shared-deadline and overlapping shutdowns.
extern uint64_t hp_live_begin(unsigned,unsigned);
extern void hp_live_depart(void);
extern void hp_live_scan(void);
extern void hp_live_report(void);
extern void hp_batch_begin(unsigned);
extern void hp_batch_check(unsigned,uint64_t);
extern unsigned hp_tickets(unsigned);
extern uint64_t hp_deliveries(void);
extern void hp_init(void);
extern void hp_handoff(unsigned);
extern void hp_handoff_report(void);
extern void hp_depart(unsigned,uint64_t);
extern uint64_t hp_dispatch(unsigned);
extern unsigned hp_rejoin(unsigned,uint64_t);
extern unsigned hp_check_local(void);

#define HP_SERIAL 2
#define HP_CYCLES 4
static uint64_t batch_start, deliveries[HP_CYCLES-HP_SERIAL];
static unsigned arrivals[HP_CYCLES-HP_SERIAL];
#define PPI (1u<<27)
#define HP_COOKIE(i,g) (COOKIE(i)+((uint64_t)(g)<<16))
struct hp_record {
    uint64_t start,due,notified,sgi,ppi,drained,off,on,cookie,joined,local_due,local_irq;
    uint64_t order,fires,offline,online,tickets;
};
static struct hp_record overlap;
static uint64_t signaled[CPU_COUNT];
static struct hp_record history[CPU_COUNT][HP_CYCLES];
static struct {
    uint64_t request,ack,leaving,ready;
    uint64_t generation;
} state[CPU_COUNT];
static struct {
    uint64_t received,next;
    unsigned source,vector;
    struct hp_record *record;
} hp_irq[CPU_COUNT];

static void check_boot_cookie(unsigned i,uint64_t cookie)
{
    unsigned g=LOAD(&state[i].generation);
    CHECK(g<=HP_CYCLES && cookie==HP_COOKIE(i,g));
    if (g) {
        CHECK(i && LOAD(&state[i].leaving)==g);
        history[i][g-1].cookie=cookie;
    }
}
static void relay(void *last) { (void)last; smp_fail(__LINE__); }
static void mask_irqs(unsigned i)
{
    WRITE(cntv_ctl_el0,0);
    MMIO(SGI(i)+0x180)=PPI|1;
    SYNC();
    CHECK(!((MMIO(SGI(i)+0x100)|MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&(PPI|1)));
}
void hp_word(uint64_t value) { word(value); }
void hp_live_signal(unsigned i)
{
    CHECK(i==index_cpu() && !LOAD(&signaled[i]));
    STORE(&signaled[i],1);
    __asm__ volatile("dsb ishst\n msr icc_sgi1r_el1,%0\n isb" :: "r"(1ULL) : "memory");
}
void notify_boot(unsigned i)
{
    unsigned g=LOAD(&state[i].generation)+1;
    CHECK(i==index_cpu() && g<=HP_CYCLES);
    history[i][g-1].notified=REG(cntvct_el0);
    STORE(&state[i].ack,g);
    __asm__ volatile("dsb ishst\n msr icc_sgi1r_el1,%0\n isb" :: "r"(1ULL) : "memory");
}
void receive_sgi(uint64_t iar)
{
    unsigned i=index_cpu(), src=hp_irq[i].source;
    struct hp_record *r=hp_irq[i].record;
    identity(i,i,0);
    CHECK(src && src<CPU_COUNT && (iar==0 || iar==27) && iar==hp_irq[i].vector);
    CHECK(!LOAD(&hp_irq[i].received) && (MMIO(SGI(i)+0x300)&(1u<<iar)));
    if (!iar) {
        CHECK(!i);
        if (r==&overlap) {
            for (unsigned j=1;j<CPU_COUNT;j++) CHECK(LOAD(&signaled[j]));
        } else CHECK(LOAD(&state[src].ack)==LOAD(&state[src].request));
        r->sgi=REG(cntvct_el0);
    } else {
        uint64_t due=i?r->local_due:r->due;
        CHECK(REG(cntv_cval_el0)==due && (REG(cntv_ctl_el0)&7)==5);
        uint64_t now=REG(cntvct_el0);
        CHECK(now>=due);
        if (i) r->local_irq=now;
        else r->ppi=now;
        WRITE(cntv_ctl_el0,0);
    }
    SYNC();
    WRITE(icc_eoir1_el1,iar);
    SYNC();
    CHECK(!((MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&(1u<<iar)));
    hp_irq[i].next=hp_dispatch(src);
    ++cores[i].arrivals;
    STORE(&hp_irq[i].received,1);
}
static uint64_t service_irq(unsigned src,struct hp_record *r,unsigned vector)
{
    unsigned i=index_cpu();
    hp_irq[i].source=src;
    hp_irq[i].vector=vector;
    hp_irq[i].record=r;
    STORE(&hp_irq[i].received,0);
    if (vector==27) {
        WRITE(cntv_cval_el0,i?r->local_due:r->due);
        WRITE(cntv_ctl_el0,1);
        SYNC();
    }
    while (!LOAD(&hp_irq[i].received))
        __asm__ volatile("wfi\n msr daifclr,#2\n isb\n nop\n msr daifset,#2\n isb" ::: "memory");
    identity(i,i,0);
    return hp_irq[i].next;
}
static void offline_cpu(unsigned i,unsigned g) __attribute__((noreturn));
static void offline_cpu(unsigned i,unsigned g)
{
    struct hp_record *r=&history[i][g-1];
    mask_irqs(i);
    r->start=g<=HP_SERIAL ? REG(cntvct_el0) : batch_start;
    r->due=r->start;
    if (g==2) r->due+=REG(cntfrq_el0)/100;
    if (g==4) r->due+=REG(cntfrq_el0)/50;
    hp_depart(g,r->due);
    if (g>HP_SERIAL) r->tickets=hp_tickets(i);
    STORE(&cores[i].online,0);
    STORE(&state[i].leaving,g);
    SYNC();
    psci_call(0x84000002,0,0,0,use_smc);
    smp_fail(__LINE__);
}
static __attribute__((noinline)) void power_on(unsigned i,unsigned g)
{
    STORE(&state[i].generation,g);
    history[i][g-1].on=REG(cntvct_el0);
    SYNC();
    CHECK(!psci_call(0xc4000003,i,(uintptr_t)secondary,HP_COOKIE(i,g),use_smc));
}
static void check_off(unsigned i,unsigned g)
{
    struct hp_record *r=&history[i][g-1];
    wait_until(&state[i].leaving,g);
    do { r->offline=affinity_info(i); } while (!r->offline);
    CHECK(r->offline==1 && !LOAD(&cores[i].online));
    r->off=REG(cntvct_el0);
}
static void check_on(unsigned i,unsigned g)
{
    struct hp_record *r=&history[i][g-1];
    wait_until(&state[i].ready,g);
    r->online=affinity_info(i);
    CHECK(!r->online && LOAD(&cores[i].online) && r->cookie==HP_COOKIE(i,g));
}
static __attribute__((noinline)) void restart_cpu(unsigned i,unsigned g)
{
    struct hp_record *r=&history[i][g-1];
    CHECK(LOAD(&cores[i].online) && affinity_info(i)==0);
    STORE(&state[i].request,g);
    if (i==1) hp_handoff(g);
    uint64_t next=service_irq(i,r,0);
    if (next!=UINT64_MAX) {
        CHECK(next==r->due && g==2);
        CHECK(service_irq(i,r,27)==UINT64_MAX);
    }
    r->drained=REG(cntvct_el0);
    check_off(i,g);
    power_on(i,g);
    check_on(i,g);
}
static __attribute__((noinline)) void restart_batch(unsigned g)
{
    struct hp_record *leader=&history[1][g-1];
    for (unsigned i=1;i<CPU_COUNT;i++) CHECK(LOAD(&cores[i].online) && affinity_info(i)==0);
    hp_batch_begin(CPU_COUNT-1);
    batch_start=REG(cntvct_el0);
    for (unsigned i=1;i<CPU_COUNT;i++) STORE(&state[i].request,g);
    for (unsigned i=1;i<CPU_COUNT;i++) {
        check_off(i,g);
        CHECK(LOAD(&state[i].ack)==g);
    }
    // GICv3 has one pending SGI 0 for all notifications while IRQs are masked.
    hp_batch_check(g,leader->due);
    CHECK(MMIO(SGI(0)+0x200)&1);
    uint64_t next=service_irq(1,leader,0);
    if (next!=UINT64_MAX) {
        CHECK(next==leader->due && g==4);
        CHECK(service_irq(1,leader,27)==UINT64_MAX);
    }
    leader->drained=REG(cntvct_el0);
    deliveries[g-HP_SERIAL-1]=hp_deliveries();
    for (unsigned i=1;i<CPU_COUNT;i++) {
        struct hp_record *r=&history[i][g-1];
        r->sgi=leader->sgi;
        r->ppi=leader->ppi;
        r->drained=leader->drained;
        power_on(i,g);
    }
    for (unsigned i=1;i<CPU_COUNT;i++) check_on(i,g);
}
static __attribute__((noinline)) void hp_arrive(unsigned i,unsigned g)
{
    unsigned *mask=&arrivals[g-HP_SERIAL-1];
    CHECK(!(__atomic_fetch_or(mask,1u<<i,__ATOMIC_ACQ_REL)&(1u<<i)));
    while (LOAD(mask)!=(1u<<CPU_COUNT)-2) __asm__ volatile("yield");
}
static void resume_cpu(unsigned i,unsigned g)
{
    struct hp_record *r=&history[i][g-1];
    if (g>HP_SERIAL) hp_arrive(i,g);
    r->joined=REG(cntvct_el0);
    r->local_due=r->joined+REG(cntfrq_el0)/1000;
    r->order=hp_rejoin(g,r->local_due);
    CHECK(service_irq(i,r,27)==UINT64_MAX);
    r->fires=hp_check_local();
    STORE(&cores[i].online,1);
    STORE(&state[i].ready,g);
}
static void report(void) __attribute__((noreturn));
static void report(void)
{
    word(0x43325148504c0004ULL); word(CPU_COUNT); word(version); word(REG(cntfrq_el0));
    word(HP_CYCLES);
    for (unsigned i=0;i<CPU_COUNT;i++) {
        CHECK(LOAD(&cores[i].done));
        word(cores[i].affinity); word(cores[i].entered); word(affinity_info(i)); word(cores[i].arrivals);
    }
    for (unsigned i=1;i<CPU_COUNT;i++) {
        for (unsigned k=0;k<HP_CYCLES;k++) {
            struct hp_record *r=&history[i][k];
            word(r->start); word(r->due); word(r->notified); word(r->sgi); word(r->ppi); word(r->drained);
            word(r->off); word(r->on); word(r->cookie); word(r->joined); word(r->local_due); word(r->local_irq);
            word(r->order); word(r->fires); word(r->offline); word(r->online);
            if (k>=HP_SERIAL) word(r->tickets);
        }
    }
    for (unsigned k=0;k<HP_CYCLES-HP_SERIAL;k++) word(deliveries[k]);
    hp_live_report();
    word(overlap.sgi); word(overlap.ppi); word(overlap.drained);
    hp_handoff_report();
    word(0x48504c20454e4400ULL);
    stop();
}
static void idle(void *last)
{
    unsigned i=index_cpu(), g=LOAD(&state[i].generation);
    CHECK(!last);
    identity(i,i,0);
    CHECK(!(REG(cntv_ctl_el0)&1));
    if (g) CHECK(!((MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&(PPI|1)));
    init_gic(i);
    CHECK(!((MMIO(SGI(i)+0x200)|MMIO(SGI(i)+0x300))&PPI));
    MMIO(SGI(i)+0x80)|=PPI;
    *(volatile uint8_t *)(SGI(i)+0x400+27)=0x60;
    MMIO(SGI(i)+0x100)=PPI;
    SYNC();
    if (!g) {
        hp_init();
        STORE(&cores[i].online,1);
    } else resume_cpu(i,g);
    if (!i) {
        online_all();
        for (unsigned epoch=1;epoch<=HP_SERIAL;epoch++)
            for (unsigned n=1;n<CPU_COUNT;n++) restart_cpu(n,epoch);
        for (unsigned g=HP_SERIAL+1;g<=HP_CYCLES;g++) restart_batch(g);
        // Use the two HVC profiles to hold the scan or the pending SGI
        // through the last deadline. SMC has no artificial delay.
        unsigned hold_scan=!use_smc && REG(cntfrq_el0)==19200000;
        overlap.due=hp_live_begin(CPU_COUNT-1,hold_scan);
        STORE(&started,1);
        hp_live_scan();
        CHECK(MMIO(SGI(0)+0x200)&1);
        if (!use_smc && !hold_scan) {
            while (REG(cntvct_el0)<overlap.due) __asm__ volatile("yield");
        }
        uint64_t next=service_irq(1,&overlap,0);
        if (next!=UINT64_MAX) {
            CHECK(next==overlap.due && service_irq(1,&overlap,27)==UINT64_MAX);
        }
        overlap.drained=REG(cntvct_el0);
    } else if (g<HP_CYCLES) {
        wait_until(&state[i].request,g+1);
        offline_cpu(i,g+1);
    } else wait_until(&started,1);
    mask_irqs(i);
    if (i) {
        hp_live_depart();
        STORE(&cores[i].online,0);
    }
    finish(i);
}
void *memset(void *dst,int value,__SIZE_TYPE__ size)
{
    unsigned char *p=dst;
    while (size--) *p++=(unsigned char)value;
    return dst;
}
