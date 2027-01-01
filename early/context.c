// Appended only to the single-CPU switch experiment. These objects use the
// pinned XNU layouts. The harness supplies the scheduling events.
struct stack_area {
    uint64_t bottom[2];
    unsigned char stack[5120] __attribute__((aligned(16)));
    union {
        arm_kernel_context_t context;
        struct thread_kernel_state saved;
    };
};
struct slot {
    struct thread thread;
    struct stack_area *area;
};
static struct stack_area static_areas[3];
_Static_assert(sizeof(struct stack_area) > PROBE_PAGE &&
               sizeof(struct stack_area) <= 2*PROBE_PAGE, "two-page stack allocation");
enum scenario { CTX_PAIR, CTX_IRQ_PAIR, CTX_WAKING, CTX_FIFO, CTX_PRIORITY, CTX_SLICE, CTX_WAKE, CTX_EQUAL,
                CTX_EVENT, CTX_ONE, CTX_IDLE, CTX_CANCEL, CTX_LATE,
                CTX_TIE_EVENT, CTX_TIE_TIMEOUT, CTX_POOL, CTX_PAGES, CTX_HEAP, CTX_VMSTACK,
                CTX_RESIDENT, CTX_RESLOW, CTX_RESSTACK, CTX_PMAP, CTX_PVALIAS, CTX_PMAPSTACK,
                CTX_VMBOOT, CTX_ZONE, CTX_MAP, CTX_FAULT, CTX_HASH, CTX_REFAULT, CTX_KTASK, CTX_KTASKVM,
                CTX_KTHREAD, CTX_KTHREADVM, CTX_KREAP, CTX_NATIVE, CTX_RETRY, CTX_IPC, CTX_RIGHTS, CTX_MSG, CTX_FULL, CTX_SHORT, CTX_DIRECT, CTX_REQUEUE, CTX_SEND, CTX_SEND_SHORT,
                CTX_RCV_EARLY, CTX_RCV_LATE, CTX_RCV_TIE_WIN, CTX_RCV_TIE_LOSE,
                CTX_SND_EARLY, CTX_SND_LATE, CTX_SND_TIE_WIN, CTX_SND_TIE_LOSE };
_Static_assert(CTX_FAULT-CTX_VMBOOT == VM_FAULT_SETUP, "VM stage dispatch");
static enum scenario scenario;
enum { IPC_VARIANTS = CTX_SND_TIE_LOSE - CTX_RCV_EARLY + 1, DUAL_VARIANTS = 6 };
static bool ipc_irq;
enum chain_case { NO_CHAIN, CHAIN_NORMAL, CHAIN_REKEY, CHAIN_LEAF, CHAIN_MIDDLE,
                  CHAIN_MASKED, CHAIN_INHERIT, CHAIN_DROP, CHAIN_RESTORE, CHAIN_URGENT };
static enum chain_case chain_mode;
static bool contention(void) { return chain_mode >= CHAIN_MASKED; }
static bool arrival_irq(void) { return ipc_irq && contention(); }
static void arrival_exit(void);
static thread_t contention_pick(thread_t, ast_t);
static unsigned extra_switches;
static bool suspended_receiver;
static unsigned dual_high, pair_timeout, pair_resumes, pair_boosts, pair_restores;
static bool two_senders(void) { return dual_high || chain_mode; }
static void chain_report(uint64_t *);
static unsigned dual_first(void) { return pair_timeout ? 3-pair_timeout : dual_high; }
static void dual_report(void);
static unsigned ipc_irqs, ipc_eois;
static void port_irq_complete(const uint64_t *);
void port_timer_irq(uint64_t, const uint64_t *);
static struct slot slots[4];
static unsigned nthreads;
static thread_t previous;
#define READY_QUEUE (test_proc.runq)
static unsigned queue_levels;
extern void taskboot_call(uintptr_t,uint64_t *,uintptr_t,uintptr_t);
extern void ipc_call(unsigned,bool,unsigned,bool,port_callback_t,struct port_clock *);
static bool timed_ipc(void) { return scenario >= CTX_RCV_EARLY && scenario <= CTX_SND_TIE_LOSE; }
static bool port_expires(void)
{
    return scenario == CTX_RCV_LATE || scenario == CTX_SND_LATE ||
           scenario == CTX_RCV_TIE_LOSE || scenario == CTX_SND_TIE_LOSE;
}
static void check_ipc_timers(void);
static bool sending_ipc(void) { return scenario == CTX_SEND || scenario == CTX_SEND_SHORT || scenario >= CTX_SND_EARLY; }
static bool blocking_ipc(void) { return timed_ipc() || sending_ipc() || scenario == CTX_DIRECT || scenario == CTX_REQUEUE; }
static int port_wait_state(void) { return sending_ipc() ? TH_WAIT : (TH_WAIT|TH_UNINT); }
static bool ipc_case(void) { return scenario >= CTX_IPC && scenario <= CTX_SND_TIE_LOSE; }
static void *worker_base;
static bool kernel_workers(void) { return scenario >= CTX_KTHREAD && scenario <= CTX_SND_TIE_LOSE; }
static int dynamic_stack(void) { return scenario == CTX_VMSTACK || scenario == CTX_RESSTACK || scenario == CTX_PMAPSTACK || kernel_workers(); }
static int pool_case(void) { return scenario == CTX_POOL || dynamic_stack(); }
static int resident_only(void) { return scenario == CTX_RESIDENT || scenario == CTX_RESLOW; }
static int traditional_check(void) { return scenario == CTX_WAKE || scenario == CTX_EQUAL; }
static int wait_case(void) { return scenario >= CTX_EVENT && scenario <= CTX_TIE_TIMEOUT; }
static int deadline_case(void) { return scenario >= CTX_CANCEL && scenario <= CTX_TIE_TIMEOUT; }
static int idle_case(void) { return scenario == CTX_IDLE || deadline_case(); }
static thread_t pool_dispatch(thread_t);
static void pool_report(void);
static thread_t deadline_dispatch(thread_t);
static void deadline_irq(uint64_t, const uint64_t *);
static void deadline_report(void);
static unsigned cancellations, expirations;
static thread_t wait_dispatch(thread_t);
static void idle_timer(unsigned);
static void wait_report(void);
static unsigned blocked, awakened, removed;
static uint64_t dispatches = 1; // one-based thread IDs, starting at A

static cpu_data_t *local_cpu;
static unsigned active, visits[3], switches, preemptions, owners, returns, finished;
static uint64_t rate;
// Keep the worker lifecycle independent of extra visits to the CPU competitor.
static unsigned pair_step(void) { return (switches-extra_switches)%9; }

static unsigned reasons, deferred;
extern thread_t Switch_context(thread_t, thread_continue_t, thread_t);
volatile uint64_t ctx_stop;
extern void ctx_entry(void);
extern char after_wait_c[];
extern char spin_a[], spin_a_end[], spin_b[], spin_b_end[], spin_c[], spin_c_end[];

#define REG(name) __builtin_arm_rsr64(#name)
#define GUARD 0x5abeaf771ee10000ULL
#define MARK(i,n) (0xABC0000000000000ULL | ((uint64_t)((i)+1)<<48) | ((uint64_t)(n)<<8))
_Static_assert(sizeof(arm_kernel_context_t)==192, "kernel context size");
_Static_assert(__builtin_offsetof(struct stack_area,context)==__builtin_offsetof(struct stack_area,stack)+5120,
               "stack must end at context");

static void identity(void)
{
    thread_t t = &slots[active].thread;
    check(current_thread() == t && getCpuDatap() == local_cpu);
    check(test_proc.current_pri == t->sched_pri);
    check(local_cpu->cpu_active_thread == t && test_proc.active_thread == t);
    check(t->last_processor == &test_proc && REG(TPIDR_EL0) == 0x5240);
    check(REG(TPIDRRO_EL0) == t->machine.cthread_self && REG(CONTEXTIDR_EL1) == t->thread_id);
    check(!ml_get_interrupts_enabled());
    for (unsigned i=0;i<nthreads;i++)
        check(slots[i].area->bottom[0] == GUARD+i && slots[i].area->bottom[1] == ~(GUARD+i));
}

// Validate the XNU bitmap against the runnable set, independently of list order.
static void audit_ready(void)
{
    int count = 0, high = NOPRI, urgent = 0;
    bitmap_t bits[BITMAP_LEN(NRQS)] = {0};
    for (unsigned i=0;i<nthreads;i++) {
        thread_t t = &slots[i].thread;
        if (i == active || t->state == TH_WAIT || (blocking_ipc() && t->state == (TH_WAIT|TH_UNINT)) || t->state == TH_IDLE || (t->state & TH_TERMINATE)) {
            thread_assert_runq_null(t);
            continue;
        }
        check(t->state == TH_RUN && t->__runq.runq == &test_proc);
        count++;
        if (t->sched_pri > high) high = t->sched_pri;
        urgent += (t->sched_pri >= BASEPRI_FOREGROUND && t->sched_pri < MINPRI_KERNEL) ||
                  t->sched_pri >= BASEPRI_PREEMPT;
        bitmap_set(bits,t->sched_pri);
    }
    check(READY_QUEUE.count == count && READY_QUEUE.highq == high && READY_QUEUE.urgency == urgent);
    for (unsigned i=0;i<BITMAP_LEN(NRQS);i++) check(bits[i] == READY_QUEUE.bitmap[i]);
    thread_t head = run_queue_peek(&READY_QUEUE);
    check(count ? (head && head->sched_pri == high) : !head);
}

static void make_ready(thread_t t)
{
    check(t->state == TH_RUN && (unsigned)t->sched_pri < NRQS);
    int higher = t->sched_pri > READY_QUEUE.highq;
    thread_assert_runq_null(t);
    check(sched_traditional_processor_enqueue(&test_proc,t,SCHED_TAILQ) == higher);
}

static void initialize_slot(unsigned i, unsigned generation)
{
    struct slot *s = &slots[i];
    if (dynamic_stack() && i) {
        check(!s->area);
        s->area = probe_alloc(sizeof(*s->area));
        check(s->area != NULL);
        const volatile unsigned char *bytes = (const volatile unsigned char *)s->area;
        for (unsigned j=0;j<sizeof(*s->area);j++) check(!bytes[j]);
    } else {
        s->area = &static_areas[i];
    }
    arm_kernel_context_t *k = &s->area->context;
    s->area->bottom[0] = GUARD+i;
    s->area->bottom[1] = ~(GUARD+i);
    if (kernel_workers() && i) {
        kthread_call(WORKER_CREATE,&s->thread,i,(uintptr_t)s->area->stack);
        check(s->thread.machine.kstackptr == (void *)k && k->ss.sp == (uintptr_t)k);
        check(k->ss.lr == (uintptr_t)ctx_entry && !k->ss.pc_was_in_userspace);
    } else if (pool_case() && i) {
        init_thread_from_template(&s->thread);
        check(s->thread.state == (TH_WAIT | TH_UNINT) && s->thread.wait_result == THREAD_WAITING);
        check(s->thread.thread_magic == THREAD_MAGIC && !s->thread.kernel_stack);
        machine_stack_attach(&s->thread,(vm_offset_t)s->area->stack);
        check(s->thread.machine.kstackptr == (void *)k && k->ss.sp == (uintptr_t)k);
        check(k->ss.lr == (uintptr_t)ctx_entry && !k->ss.pc_was_in_userspace);
        s->thread.started = true;
        s->thread.wait_result = THREAD_AWAKENED;
    } else {
        s->thread.machine.kstackptr = k;
        s->thread.kernel_stack = (uintptr_t)s->area->stack;
    }
    s->thread.machine.CpuDatap = local_cpu;
    s->thread.machine.cthread_self = 0xc201+i+generation*16;
    if (!kernel_workers() || !i) {
        s->thread.thread_id = 0xa1+i+generation*16;
        s->thread.state = TH_RUN;
        s->thread.thread_magic = THREAD_MAGIC;
        // C crosses the 64-bit bitmap boundary. B enters the queue before C.
        const int priorities[] = {31,20,70};
        s->thread.sched_pri = scenario == CTX_PRIORITY ? priorities[i] : BASEPRI_DEFAULT;
    }
    if (two_senders() && !i) {
        s->thread.sched_mode = TH_MODE_FIXED;
        s->thread.base_pri = s->thread.sched_pri = 10;
        priority_queue_init(&s->thread.base_inheritor_queue);
    }
    if (traditional_check()) {
        s->thread.sched_pri = i == 2 ? 20 : 47;
        if (scenario == CTX_WAKE && i == 1) {
            s->thread.sched_pri = 70;
            s->thread.state = TH_WAIT;
        }
    }
    if (wait_case()) {
        s->thread.started = true;
        s->thread.options = THREAD_ABORTSAFE;
        if (idle_case() && i == 2) {
            s->thread.state = TH_IDLE;
            test_proc.idle_thread = &s->thread;
        }
    }
    s->thread.last_processor = &test_proc;
    for (unsigned j=0;j<10;j++) k->ss.x[j] = MARK(i,visits[i])+j;
    k->ss.fp = MARK(i,visits[i])+10;
    k->ss.lr = (uintptr_t)ctx_entry;
    k->ss.sp = (uintptr_t)k;
    for (unsigned j=0;j<8;j++) k->ns.d[j] = MARK(i,visits[i])+11+j;
    k->ns.fpcr = (i+1)<<22;
    if (i && !kernel_workers() && s->thread.state == TH_RUN) make_ready(&s->thread);
}

thread_t ctx_init(uint64_t hz, unsigned which)
{
    rate = hz;
    unsigned base = CTX_SND_TIE_LOSE + IPC_VARIANTS + 1;
    unsigned chain_base = base + DUAL_VARIANTS;
    const unsigned competitors = CHAIN_URGENT-CHAIN_MASKED+1;
    bool interrupt_arrival = which >= chain_base+CHAIN_URGENT;
    check(which < chain_base+CHAIN_URGENT+competitors);
    if (interrupt_arrival) which -= competitors;
    if (which >= chain_base) {
        chain_mode = which-chain_base+1;
        pair_timeout = chain_mode == CHAIN_LEAF ? 1 : chain_mode == CHAIN_MIDDLE ? 2 : 0;
        ipc_irq = interrupt_arrival || pair_timeout != 0;
        scenario = CTX_SEND;
    } else if (which >= base) {
        unsigned sender = 1 + (which-base)%2;
        pair_timeout = which >= base+2 ? sender : 0;
        dual_high = which >= base+4 ? 3-sender : sender;
        ipc_irq = pair_timeout != 0;
        scenario = CTX_SEND;
    } else {
        ipc_irq = which > CTX_SND_TIE_LOSE;
        scenario = ipc_irq ? which - IPC_VARIANTS : which;
    }
    native_pmap = scenario >= CTX_PMAP;
    if (scenario == CTX_RESSTACK || native_pmap) {
        resident_frames = true;
        resident_call(RES_BOOT,0);
    }
    if (scenario >= CTX_PAGES && !resident_only()) probe_init();
    nthreads = scenario >= CTX_POOL ? 1 : scenario >= CTX_FIFO ? 3 : 2;
    if (wait_case()) waitq_init(&channel,WQT_QUEUE,SYNC_POLICY_FIFO);
    preempt_pri_init();
    run_queue_init(&READY_QUEUE);
    check(!run_queue_peek(&READY_QUEUE) && READY_QUEUE.highq == NOPRI);
    local_cpu = getCpuDatap();
    local_cpu->cpu_pending_ast = AST_NONE;
    local_cpu->cpu_tpidr_el0 = 0x5240;
    for (unsigned i=0;i<nthreads;i++) {
        initialize_slot(i,0);
    }
    test_proc.active_thread = &slots[0].thread;
    test_proc.current_pri = test_proc.active_thread->sched_pri;
    test_proc.first_timeslice = true;
    audit_ready();
    return test_proc.active_thread;
}

// Called on first entry and immediately after Switch_context returns.
// Change every marker after checking it to catch a stale initial context.
void ctx_sample(thread_t last, uint64_t *regs, unsigned depth)
{
    identity();
    struct slot *s = &slots[active];
    check(last == previous);
    if (last == &slots[3].thread) {
        check(contention() && !active && pair_step() == 6 && last->state == TH_WAIT);
    } else if (kernel_workers() && last && last != &slots[0].thread) {
        unsigned index = last == &slots[1].thread ? 1 : 2;
        check(last == &slots[index].thread);
        if (two_senders() && pair_step() >= 2 && pair_step() <= 6) {
            check(last->active && last->state == TH_WAIT);
        } else if (!two_senders() && blocking_ipc() && switches%5 == 2) {
            check(index == 1 && last->state == port_wait_state() && last->active);
        } else {
            kthread_call(WORKER_OFF_CORE,last,index,0);
        }
    }
    if (kernel_workers() && active) {
        bool resumed = two_senders() ? pair_step() >= 7 : blocking_ipc() && switches%5 == 4;
        if (resumed) {
            check(active == (two_senders() ? pair_step()-6 : 2));
            check(current_thread()->active && current_thread()->state == TH_RUN);
        } else {
            kthread_call(WORKER_RUNNING,current_thread(),active,0);
        }
    }
    if (dynamic_stack() && active) probe_stack(s->area,(uintptr_t)regs);
    check((uintptr_t)regs+160+depth == (uintptr_t)&s->area->context);
    if (depth) {
        // An AST can suspend this thread inside the C call chain.
        check(s->area->context.ss.sp >= (uintptr_t)s->area->stack && !(s->area->context.ss.sp & 15));
        check(s->area->context.ss.sp < (uintptr_t)regs+160);
    } else {
        check(s->area->context.ss.sp == (uintptr_t)regs+160);
    }
    check(!s->area->context.ss.pc_was_in_userspace);
    uint64_t tag = MARK(active,visits[active]);
    for (unsigned j=0;j<19;j++) {
        check(regs[j] == tag+j);
        regs[j] += 256;
    }
    check(regs[19] == (uint64_t)(active+1)<<22);
    visits[active]++;
}

// Inject events only. No step assigns the next thread.
static void wake(unsigned index)
{
    thread_t t = &slots[index].thread;
    check(index != active && t->state == TH_WAIT);
    t->state = TH_RUN;
    make_ready(t);
    ++awakened;
}

static void priority_event(thread_t old)
{
    switch (switches) {
    case 3: wake(2); break;
    case 4: wake(0); break;
    case 5: {
        thread_t b = &slots[1].thread;
        check(b->__runq.runq == &test_proc && b->sched_pri == 20);
        run_queue_remove(&READY_QUEUE,b);
        check(!READY_QUEUE.count && READY_QUEUE.highq == NOPRI && !run_queue_peek(&READY_QUEUE));
        ++removed;
        b->sched_pri = 71;
        make_ready(b);
        break;
    }
    }
    if (switches == 1 || switches == 2 || switches == 4 || switches == 6) {
        old->state = TH_WAIT;
        ++blocked;
    }
}

unsigned ctx_complete(void)
{
    if (scenario >= CTX_PAGES && !dynamic_stack()) return true;
    if (two_senders()) return switches-extra_switches == 72;
    if (pool_case()) return switches == (blocking_ipc() ? 40 : 24);
    if (wait_case()) return switches == (scenario == CTX_EVENT ? 4 : 5);
    return switches == (scenario == CTX_PRIORITY ? 7 : scenario == CTX_FIFO ? 60 : 64);
}

static thread_t publish_switch(thread_t old, thread_t next, unsigned from_irq)
{
    previous = old;
    switches++;
    preemptions += from_irq;
    unsigned i = 0;
    while (i < nthreads && next != &slots[i].thread) ++i;
    check(i < nthreads);
    if (contention() && (i == 3 || (active == 3 && suspended_receiver))) {
        ++extra_switches;
        check(pair_step() == (suspended_receiver ? 3 : 5));
        check(i == 3 ? active == (suspended_receiver ? 0 : 1) : i == 0);
    } else if (two_senders()) {
        unsigned first = chain_mode ? 2 : dual_first();
        const unsigned order[] = {0,1,2,0,first,3-first,0,1,2};
        check(i == order[pair_step()]);
    } else if (blocking_ipc()) {
        static const unsigned order[] = {0,1,2,1,2};
        check(i == order[switches%5]);
    } else if (scenario != CTX_PRIORITY && !traditional_check() && !wait_case()) check(i == switches % nthreads);
    active = i;
    test_proc.active_thread = next;
    test_proc.current_pri = next->sched_pri;
    test_proc.first_timeslice = true;
    // The FIFO trace wraps modulo 2^64. The check above covers every pick.
    dispatches = dispatches*10 + active+1;
    audit_ready();
    return next;
}

thread_t ctx_next(unsigned from_irq)
{
    identity();
    audit_ready();
    thread_t old = current_thread();
    check(!ctx_complete());
    check(old->state == ((active == 2 && idle_case()) ? TH_IDLE : TH_RUN));
    if (scenario == CTX_PRIORITY) priority_event(old);
    thread_t next;
    if (pool_case()) {
        check(!from_irq);
        next = pool_dispatch(old);
    } else if (wait_case()) {
        check(!from_irq);
        next = deadline_case() ? deadline_dispatch(old) : wait_dispatch(old);
    } else if (traditional_check()) {
        if (!from_irq) {
            check(active == 1 && ctx_stop);
            old->state = TH_WAIT;
        }
        thread_t head = run_queue_peek(&READY_QUEUE);
        check(head && head->state == TH_RUN);
        check(!from_irq || !test_proc.first_timeslice);
        next = sched_traditional_choose_thread(&test_proc,from_irq ? old->sched_pri : NOPRI,
                                               from_irq ? AST_PREEMPT | AST_URGENT | AST_QUANTUM : AST_NONE);
        check(next == head);
        if (old->state == TH_RUN) make_ready(old);
    } else {
        if (old->state == TH_RUN) make_ready(old);
        thread_t head = run_queue_peek(&READY_QUEUE);
        check(head && head != old && head->state == TH_RUN);
        next = run_queue_dequeue(&READY_QUEUE,SCHED_HEADQ);
        check(next == head);
    }
    return publish_switch(old,next,from_irq);
}

unsigned ctx_count(void) { return switches; }

// Six periodic quantum expirations. timer_intr resynchronizes the hardware
// after the callback sets the next absolute deadline in the processor slot.
static void slice_expired(void *arg, void *cookie)
{
    check(arg == &test_proc && !cookie && !ml_get_interrupts_enabled());
    check(mach_absolute_time() >= run_deadline && callbacks < 6);
    running_timer_clear(&test_proc,RUNNING_TIMER_QUANTUM);
    if (++callbacks < 6) {
        run_deadline += rate/500;
        test_proc.running_timers[RUNNING_TIMER_QUANTUM].tc_pqlink.deadline = run_deadline;
    }
    ast_on(AST_PREEMPT | AST_URGENT | AST_QUANTUM);
}

void ctx_arm(void)
{
    identity();
    if (idle_case()) {
        check(active == 2 && switches == 2 && !READY_QUEUE.count);
        if (deadline_case()) return;
        queue_start(rate,0);
        return;
    }
    check(!active && !switches);
    if (scenario != CTX_SLICE) {
        queue_start(rate,2);
        return;
    }
    local_cpu->cpu_stat.timer_cnt = 0;
    local_cpu->cpu_int_state = NULL;
    local_cpu->cpu_idle_pop = local_cpu->idle_timer_deadline = 0;
    local_cpu->rtcPop = EndOfAllTime;
    local_cpu->rtclock_timer.has_expired = FALSE;
    for (int i=0;i<RUNNING_TIMER_MAX;i++)
        test_proc.running_timers[i].tc_pqlink.deadline = EndOfAllTime;
    struct timer_call *run = &test_proc.running_timers[RUNNING_TIMER_QUANTUM];
    run_deadline = mach_absolute_time() + rate/500;
    run->tc_pqlink.deadline = run_deadline;
    run->tc_func = slice_expired;
    run->tc_param0 = &test_proc;
    test_proc.running_timers_active = true;
    timer_set_deadline(EndOfAllTime);
    check(local_cpu->rtcPop == run_deadline);
}

// Observe the traditional scheduler at 2, 4 and 8 ms. Only the middle
// callback ends a quantum. Neither of the other two may force a switch.
static void ctx_timer_event(unsigned event)
{
    if (scenario == CTX_IDLE) {
        idle_timer(event);
        return;
    }
    if (!traditional_check()) {
        if (event == 4) ast_on(AST_PREEMPT | AST_URGENT | AST_QUANTUM);
        if (event == 2) ast_on(AST_PREEMPT | AST_URGENT);
        return;
    }
    check(test_proc.current_pri == current_thread()->sched_pri && test_proc.first_timeslice);
    if (event == 4) {
        if (scenario == CTX_WAKE) wake(1);
        test_proc.first_timeslice = false;
    }
    audit_ready();
    queue_levels = (queue_levels << 8) | READY_QUEUE.highq;
    ast_t request = sched_traditional_processor_csw_check(&test_proc);
    if (event == 4) {
        check(request == (AST_PREEMPT | AST_URGENT));
        ast_on(request | AST_QUANTUM);
    } else {
        check(request == AST_NONE);
        // Ask the independent chooser with the same strict priority cutoff.
        check(!sched_traditional_choose_thread(&test_proc,test_proc.current_pri+1,AST_NONE));
        audit_ready();
    }
}

static void scratch(const uint64_t *frame)
{
    check(frame[1] == (uintptr_t)&ctx_stop && frame[2] > 0);
    for (unsigned i=3;i<=18;i++) check(frame[i] == (active+1)*256+i);
    check(frame[19] == (active+1)*256+30);
    check((frame[21] & 0xf0000000) == (active+1)*0x10000000UL);
}

void ctx_interrupt(uint64_t id, const uint64_t *frame)
{
    identity();
    if (ipc_irq) {
        port_timer_irq(id,frame);
        return;
    }
    scratch(frame);
    check((uintptr_t)frame+176 == (uintptr_t)&slots[active].area->context);
    check((frame[21] & 0x8f)==5); // EL1h, IRQ unmasked in interrupted code
    check(frame[20] >= (uintptr_t)(active == 2 ? spin_c : active ? spin_b : spin_a));
    check(frame[20] < (uintptr_t)(active == 2 ? spin_c_end : active ? spin_b_end : spin_a_end));
    owners = owners*10 + active+1;
    if (scenario == CTX_SLICE) {
        check(id == 27 && local_cpu->rtcPop == run_deadline);
        rtclock_intr(0);
        check(callbacks == preemptions+1 && local_cpu->cpu_stat.timer_cnt == callbacks);
        results[24] = (results[24]<<8) | id;
        if (callbacks == 6) {
            check(running_timers_deadline(&test_proc) == EndOfAllTime);
            ctx_stop = 1;
        } else {
            check(local_cpu->rtcPop == run_deadline && mach_absolute_time() < run_deadline);
        }
        return;
    }
    if (deadline_case()) {
        deadline_irq(id,frame);
        return;
    }
    queue_dispatch(id);
    if (scenario == CTX_IDLE) {
        check(active == 2 && ast_peek(AST_PREEMPTION) == AST_NONE);
        check(frame[20] == (uintptr_t)after_wait_c && frame[2] == results[15]);
        if (results[15] == 2) {
            check(sequence == 312 && awakened == 2 && results[21] == EndOfAllTime);
            ctx_stop = 1;
        } else {
            check(results[15] == 1 && sequence == 31 && !awakened);
        }
        return;
    }
    if (results[15]==1) {
        check(!active && sequence==31);
        check(ast_peek(AST_PREEMPTION) == AST_NONE);
        if (scenario == CTX_WAKING) {
            current_thread()->state = TH_WAIT | TH_WAKING;
            ast_on(AST_PREEMPT | AST_URGENT);
        }
        return;
    }
    if (results[15]==2) {
        check(!active && sequence==314 && local_cpu->rtcPop == final_deadline);
    } else {
        check(active && sequence==3142 && results[15]==3);
        ctx_stop = 1;
    }
}

// Test boundary for the scheduler. Run the real switch from within the
// suspended AST call chain. Use the same queue as for voluntary yields.
wait_result_t thread_block_reason(thread_continue_t cont, void *param, ast_t reason)
{
    thread_t old = current_thread();
    check(!cont && !param && old->state == TH_RUN && ast_peek(AST_PREEMPTION)==AST_NONE);
    thread_t next;
    if (contention()) {
        next = contention_pick(old,reason);
    } else {
        check(reason == (AST_URGENT | AST_PREEMPT | (active && scenario != CTX_SLICE ? 0 : AST_QUANTUM)));
        reasons = (reasons << 4) | reason;
        next = ctx_next(1);
    }
    thread_t last = Switch_context(old, NULL, next);
    check(last == previous && current_thread() == old);
    return THREAD_AWAKENED;
}

thread_t ctx_irq_exit(void)
{
    if (arrival_irq()) {
        // A is inside a nested C call, not the assembly register sampler.
        // Validate its live IRQ frame separately before restoring it.
        arrival_exit();
        return NULL;
    }
    unsigned before = switches;
    unsigned first = scenario != CTX_SLICE && results[15] == 1;
    ast_taken_kernel();
    identity();
    if (first && scenario == CTX_WAKING) {
        check(!switches && ast_peek(AST_PREEMPTION)==AST_PREEMPT);
        ast_off(AST_PREEMPT);
        current_thread()->state = TH_RUN;
        ++deferred;
    }
    check(ast_peek(AST_PREEMPTION)==AST_NONE);
    return switches == before ? NULL : previous;
}

unsigned ctx_returned(const uint64_t *frame)
{
    identity();
    if (ipc_irq) {
        port_irq_complete(frame);
        return 0;
    }
    scratch(frame);
    check((uintptr_t)frame+176 == (uintptr_t)&slots[active].area->context);
    returns++;
    return !ctx_stop;
}

// Unwind each suspended IRQ and require progress after ERET in every loop.
unsigned ctx_completed(const uint64_t *frame)
{
    identity();
    scratch(frame);
    check(frame[0] == 1 && ctx_stop);
    if (deadline_case()) {
        check(active == 2 && READY_QUEUE.count == 1);
        return 0;
    }
    if (scenario == CTX_IDLE) {
        check(active == 2 && returns == 2 && owners == 33);
        return 0;
    }
    check(active == (traditional_check() ? 1-finished : finished));
    finished++;
    return traditional_check() && !active;
}

enum { DEMAND_SLOT = 16 };
#define DEMAND_VA (PROBE_VA+DEMAND_SLOT*PROBE_PAGE)
static uintptr_t demand_pa;
static unsigned serviced;
static uint64_t native_report[4];
static bool internal_case(void) { return scenario == CTX_NATIVE || scenario == CTX_RETRY; }
static bool worker_fault(void) { return scenario == CTX_KTHREADVM || internal_case(); }

static bool refault_case(void)
{
    return scenario == CTX_REFAULT || scenario == CTX_KTASKVM || worker_fault();
}

extern uint64_t probe_demand_load(uintptr_t);

// Pass the low alias to vmboot so resident_call runs in the worker environment.
static uintptr_t fault_take_frame(void)
{
    check(serviced == 1 && !demand_pa);
    demand_pa = take_frame();
    check(frame_available_for_use(demand_pa));
    __builtin_memset((void *)demand_pa,0xa5,PROBE_PAGE);
    return demand_pa;
}

// Called from the synchronous vector, only at the deliberate faulting LDR.
void resolve_probe_load(uintptr_t addr)
{
    check(addr == DEMAND_VA && !leaves[DEMAND_SLOT]);
    check((scenario == CTX_FAULT && !serviced) || (refault_case() && serviced < 2));
    if (worker_fault()) {
        check(active == serviced+1);
        kthread_call(WORKER_FAULT,current_thread(),active,addr);
    }
    ++serviced;
    ++abort_count;
    if (internal_case()) {
        native_report[0] = serviced == 1 ? (uintptr_t)fault_take_frame : 0;
        native_report[1] = scenario == CTX_RETRY;
        vmboot_call(addr,native_report,VM_INTERNAL);
        check(demand_pa && frame_available_for_use(demand_pa));
    } else {
        if (serviced == 1) fault_take_frame();
        uint64_t input[] = {serviced == 1 ? demand_pa : 0};
        vmboot_call(addr,input,VM_FAULT_RESOLVE);
    }
    probe_translation(addr,demand_pa,false);
    mapped |= 1u << ((demand_pa-PROBE_PA)/PROBE_PAGE);
    ++installs;
}

static void first_demand_load(void)
{
    probe_fault(DEMAND_VA,false,7);
    check(probe_demand_load(DEMAND_VA) == 0 && serviced == 1);
    volatile uint64_t *page = (void *)DEMAND_VA;
    for (unsigned i=0;i<PROBE_PAGE/8;i++) check(!page[i]);
    *(volatile uint64_t *)demand_pa = 0x1234;
    check(probe_demand_load(DEMAND_VA) == 0x1234 && serviced == 1);
    if (refault_case()) check(probe_unmap(DEMAND_SLOT) == demand_pa);
}

static void finish_demand_load(uint64_t *report)
{
    volatile uint64_t *page = (void *)DEMAND_VA;
    if (refault_case()) {
        check(serviced == 1 && !leaves[DEMAND_SLOT]);
        check(probe_demand_load(DEMAND_VA) == 0x1234 && serviced == 2);
        check((leaves[DEMAND_SLOT] & PROBE_MASK) == demand_pa);
    }
    report[0] = serviced;
    report[2] = probe_write_fault(DEMAND_VA);
    check(report[2] == (64|15) && page[0] == 0x1234);
    ++abort_count;
    check(probe_unmap(DEMAND_SLOT) == demand_pa);
    vmboot_call(DEMAND_VA,report,VM_FAULT_RELEASE);
    check(put_frame(demand_pa));
    report[3] = installs;
}

static void check_demand_load(uint64_t *report)
{
    first_demand_load();
    finish_demand_load(report);
}

void ctx_report(void)
{
    identity();
    audit_ready();
    check(!active && visits[0]+visits[1]+visits[2]+pair_resumes+extra_switches == switches+1);
    if (scenario == CTX_PRIORITY) {
        check(slots[1].thread.state == TH_WAIT && slots[2].thread.state == TH_WAIT);
    }
    if (scenario == CTX_IRQ_PAIR || scenario == CTX_WAKING || traditional_check()) {
        check(results[15]==3 && results[16]==4 && results[17]==3142);
        check(results[21]==EndOfAllTime && results[22]==0x7fffffff);
    }
    results[10] = rate;
    if (chain_mode) {
        results[11] = CTX_SND_TIE_LOSE + IPC_VARIANTS + DUAL_VARIANTS + chain_mode;
        if (arrival_irq()) results[11] += CHAIN_URGENT-CHAIN_MASKED+1;
    } else if (dual_high) {
        unsigned variant = !pair_timeout ? dual_high :
            pair_timeout + (pair_timeout == dual_high ? 2 : 4);
        results[11] = CTX_SND_TIE_LOSE + IPC_VARIANTS + variant;
    } else {
        results[11] = scenario + (ipc_irq ? IPC_VARIANTS : 0);
    }
    results[12] = switches;
    results[13] = preemptions;
    results[14] = visits[0];
    results[15] = visits[1];
    if (resident_only()) {
        resident_call(RES_BOOT,scenario == CTX_RESLOW ? 4 : 0);
        resident_call(RES_EXHAUST,(uintptr_t)results);
        return;
    }
    if (scenario >= CTX_PAGES) {
        if (scenario == CTX_PAGES) probe_pages();
        if (scenario == CTX_HEAP) probe_heap();
        if (scenario >= CTX_VMBOOT && !kernel_workers()) {
            uint64_t evidence[4] = {DEMAND_VA};
            bool task_case = scenario == CTX_KTASK || scenario == CTX_KTASKVM;
            unsigned region_pages = task_case ? 8 : 4;
            void *base = probe_alloc(region_pages*PROBE_PAGE);
            check(base != NULL);
            if (task_case) {
                vmboot_call((uintptr_t)base,evidence,VM_TASK_SETUP);
                taskboot_call((uintptr_t)base,evidence,refault_case() ? DEMAND_VA : 0,0);
                if (refault_case()) {
                    check(evidence[0] == 1 && evidence[1] == 2);
                    check_demand_load(evidence);
                    taskboot_call(0,NULL,0,0);
                }
            } else if (scenario == CTX_HASH) {
                uint64_t io[HASH_PAGES], pages[HASH_PAGES];
                for (unsigned i=0;i<HASH_PAGES;i++) {
                    io[i] = pages[i] = take_frame();
                    check(frame_available_for_use(pages[i]));
                }
                vmboot_call((uintptr_t)base,io,VM_HASH_CHECK);
                for (unsigned i=0;i<4;i++) evidence[i] = io[i];
                for (unsigned i=0;i<HASH_PAGES;i++) check(put_frame(pages[i]));
            } else if (scenario == CTX_FAULT || scenario == CTX_REFAULT) {
                vmboot_call((uintptr_t)base,evidence,VM_FAULT_SETUP);
                check_demand_load(evidence);
            } else {
                vmboot_call((uintptr_t)base,evidence,(enum vm_stage)(scenario-CTX_VMBOOT));
            }
            check(probe_free(base) && installs == region_pages+serviced && removals == installs && guard_checks == 4);
            probe_finish();
            for (unsigned i=18;i<=21;i++) results[i] = evidence[i-18];
            return;
        }
        if (scenario == CTX_PMAP) probe_permissions();
        if (scenario == CTX_PVALIAS) probe_aliases();
        if (dynamic_stack()) {
            pool_report();
            results[18] = probe_samples;
        }
        uint64_t worker_report[4];
        if (kernel_workers()) {
            kthread_call(WORKER_DONE,NULL,0,(uintptr_t)worker_report);
            if (blocking_ipc()) {
                if (two_senders()) dual_report();
                else check(probe_samples == 32 && blocked == 8 && awakened == 24 && !serviced);
                check(!wait_port && !in_port_lock && !channel_lock && !wait_preempt && !locked_waiter);
            } else {
                check(probe_samples == 16 && awakened == 16 && serviced == (refault_case() ? 2 : 0));
            }
            if (timed_ipc()) check_ipc_timers();
            taskboot_call(0,ipc_case() ? worker_report : NULL,0,0);
            check(probe_free(worker_base) && guard_checks == 68 && installs == 40+serviced);
        }
        probe_finish();
        if (kernel_workers()) {
            for (unsigned i=0;i<4;i++) results[18+i] = internal_case() ? native_report[i] : worker_report[i];
            if (chain_mode) chain_report(worker_report);
            else if (dual_high) {
                check(worker_report[0] == dual_first() && worker_report[2] == pair_boosts);
            } else if (ipc_irq) results[20] = ipc_eois;
        }
        return;
    }
    if (scenario == CTX_POOL) {
        pool_report();
        return;
    }
    if (wait_case()) {
        if (deadline_case()) deadline_report();
        else wait_report();
        return;
    }
    if (traditional_check()) {
        check(READY_QUEUE.count == 1 && READY_QUEUE.highq == 20 && !visits[2]);
        check(slots[1].thread.state == TH_WAIT);
        results[16] = returns;
        results[17] = finished;
        results[18] = owners;
        results[19] = dispatches;
        results[20] = queue_levels;
        results[21] = reasons;
        results[22] = awakened;
        return;
    }
    if (nthreads == 3) {
        results[16] = visits[2];
        results[17] = dispatches;
        results[18] = READY_QUEUE.count;
        results[19] = scenario == CTX_SLICE ? owners : blocked;
        results[20] = scenario == CTX_SLICE ? returns : awakened;
        results[21] = scenario == CTX_SLICE ? reasons : removed;
        results[22] = scenario == CTX_SLICE ? finished : READY_QUEUE.highq+1;
        return;
    }
    results[16] = returns;
    results[17] = finished;
    results[18] = owners;
    results[19] = sequence;
    results[20] = callbacks;
    results[21] = reasons;
    results[22] = deferred;
}
