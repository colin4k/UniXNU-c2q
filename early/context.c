// Appended only to the single-CPU switch experiment. These objects use the
// pinned XNU layouts. There is no kernel allocator or scheduler in this ELF.
struct slot {
    struct thread thread;
    uint64_t bottom[2];
    unsigned char stack[6144] __attribute__((aligned(16)));
    arm_kernel_context_t context;
};
static struct slot slots[2];
static cpu_data_t *local_cpu;
static unsigned active, visits[2], switches, preemptions, owners, returns, finished;
static uint64_t rate;
static int timed;
static unsigned reasons, deferred;
extern thread_t Switch_context(thread_t, thread_continue_t, thread_t);
volatile uint64_t ctx_stop;
extern void ctx_entry(void);
extern char spin_a[], spin_a_end[], spin_b[], spin_b_end[];

#define REG(name) __builtin_arm_rsr64(#name)
#define GUARD 0x5abeaf771ee10000ULL
#define MARK(i,n) (0xABC0000000000000ULL | ((uint64_t)((i)+1)<<48) | ((uint64_t)(n)<<8))
_Static_assert(sizeof(arm_kernel_context_t)==192, "kernel context size");
_Static_assert(__builtin_offsetof(struct slot,context)==__builtin_offsetof(struct slot,stack)+6144,
               "stack must end at context");

static void identity(void)
{
    thread_t t = &slots[active].thread;
    check(current_thread() == t && getCpuDatap() == local_cpu);
    check(local_cpu->cpu_active_thread == t && test_proc.active_thread == t);
    check(t->last_processor == &test_proc && REG(TPIDR_EL0) == 0x5240);
    check(REG(TPIDRRO_EL0) == t->machine.cthread_self && REG(CONTEXTIDR_EL1) == t->thread_id);
    check(!ml_get_interrupts_enabled());
    for (unsigned i=0;i<2;i++)
        check(slots[i].bottom[0] == GUARD+i && slots[i].bottom[1] == ~(GUARD+i));
}

thread_t ctx_init(uint64_t hz, int irq)
{
    rate = hz;
    timed = irq;
    local_cpu = getCpuDatap();
    local_cpu->cpu_pending_ast = AST_NONE;
    local_cpu->cpu_tpidr_el0 = 0x5240;
    for (unsigned i=0;i<2;i++) {
        struct slot *s = &slots[i];
        arm_kernel_context_t *k = &s->context;
        s->bottom[0] = GUARD+i;
        s->bottom[1] = ~(GUARD+i);
        s->thread.machine.CpuDatap = local_cpu;
        s->thread.machine.kstackptr = k;
        s->thread.machine.cthread_self = 0xc201+i;
        s->thread.kernel_stack = (uintptr_t)s->stack;
        s->thread.thread_id = 0xa1+i;
        s->thread.state = TH_RUN;
        s->thread.last_processor = &test_proc;
        for (unsigned j=0;j<10;j++) k->ss.x[j] = MARK(i,0)+j;
        k->ss.fp = MARK(i,0)+10;
        k->ss.lr = (uintptr_t)ctx_entry;
        k->ss.sp = (uintptr_t)k;
        for (unsigned j=0;j<8;j++) k->ns.d[j] = MARK(i,0)+11+j;
        k->ns.fpcr = (i+1)<<22;
    }
    test_proc.active_thread = &slots[0].thread;
    return test_proc.active_thread;
}

// Called on first entry and immediately after Switch_context returns.
// Change every marker after checking it to catch a stale initial context.
void ctx_sample(thread_t last, uint64_t *regs, unsigned depth)
{
    identity();
    struct slot *s = &slots[active];
    check(last == (switches ? &slots[1-active].thread : NULL));
    check((uintptr_t)regs+160+depth == (uintptr_t)&s->context);
    if (depth) {
        // An AST can suspend this thread inside the C call chain.
        check(s->context.ss.sp >= (uintptr_t)s->stack && !(s->context.ss.sp & 15));
        check(s->context.ss.sp < (uintptr_t)regs+160);
    } else {
        check(s->context.ss.sp == (uintptr_t)regs+160);
    }
    check(!s->context.ss.pc_was_in_userspace);
    uint64_t tag = MARK(active,visits[active]);
    for (unsigned j=0;j<19;j++) {
        check(regs[j] == tag+j);
        regs[j] += 256;
    }
    check(regs[19] == (uint64_t)(active+1)<<22);
    visits[active]++;
}

thread_t ctx_next(unsigned from_irq)
{
    identity();
    check(switches < (timed ? 4 : 64));
    switches++;
    preemptions += from_irq;
    active ^= 1;
    test_proc.active_thread = &slots[active].thread;
    return test_proc.active_thread;
}

unsigned ctx_count(void) { return switches; }

void ctx_arm(void)
{
    identity();
    check(!active && !switches);
    queue_start(rate,2);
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
    scratch(frame);
    check((uintptr_t)frame+176 == (uintptr_t)&slots[active].context);
    check((frame[21] & 0x8f)==5); // EL1h, IRQ unmasked in interrupted code
    check(frame[20] >= (uintptr_t)(active ? spin_b : spin_a));
    check(frame[20] < (uintptr_t)(active ? spin_b_end : spin_a_end));
    owners = owners*10 + active+1;
    queue_dispatch(id);
    if (results[15]==1) {
        check(!active && sequence==31);
        check(ast_peek(AST_PREEMPTION) == AST_NONE);
        if (timed==2) {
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
// suspended AST call chain. Only this two-thread selection policy is local.
wait_result_t thread_block_reason(thread_continue_t cont, void *param, ast_t reason)
{
    thread_t old = current_thread();
    check(!cont && !param && old->state == TH_RUN && ast_peek(AST_PREEMPTION)==AST_NONE);
    check(reason == (AST_URGENT | AST_PREEMPT | (active ? 0 : AST_QUANTUM)));
    reasons = (reasons << 4) | reason;
    thread_t next = ctx_next(1);
    thread_t last = Switch_context(old, NULL, next);
    check(last == next && current_thread() == old);
    return THREAD_AWAKENED;
}

thread_t ctx_irq_exit(void)
{
    unsigned first = results[15] == 1;
    ast_taken_kernel();
    identity();
    if (first && timed==2) {
        check(!switches && ast_peek(AST_PREEMPTION)==AST_PREEMPT);
        ast_off(AST_PREEMPT);
        current_thread()->state = TH_RUN;
        ++deferred;
    }
    check(ast_peek(AST_PREEMPTION)==AST_NONE);
    return first ? NULL : &slots[1-active].thread;
}

void ctx_returned(const uint64_t *frame)
{
    identity();
    scratch(frame);
    check((uintptr_t)frame+176 == (uintptr_t)&slots[active].context);
    returns++;
}

// Both loops must make forward progress after ERET. A resumes first,
// then explicitly hands control back to B to unwind its suspended IRQ.
void ctx_completed(const uint64_t *frame)
{
    identity();
    scratch(frame);
    check(frame[0] == 1 && ctx_stop && finished == active);
    finished++;
}

void ctx_report(void)
{
    identity();
    check(!active && visits[0] == visits[1]+1);
    if (timed) {
        check(results[15]==3 && results[16]==4 && results[17]==3142);
        check(results[21]==EndOfAllTime && results[22]==0x7fffffff);
    }
    results[10] = rate;
    results[11] = timed;
    results[12] = switches;
    results[13] = preemptions;
    results[14] = visits[0];
    results[15] = visits[1];
    results[16] = returns;
    results[17] = finished;
    results[18] = owners;
    results[19] = sequence;
    results[20] = callbacks;
    results[21] = reasons;
    results[22] = deferred;
}
