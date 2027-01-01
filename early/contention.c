// A runs the receiver. B and C are blocked on the two full ports. D has
// no IPC rights and uses a spare static stack while both workers use VM stacks.
static unsigned competitor_runs, early_runs, decision_pris;
static ast_t decision_ast;

static thread_t contention_pick(thread_t old, ast_t reason)
{
    check(!active && old == &slots[0].thread && !suspended_receiver);
    check(reason == decision_ast && (reason & AST_PREEMPT));
    thread_t next = sched_traditional_choose_thread(&test_proc,old->sched_pri,reason);
    check(next == &slots[3].thread && !READY_QUEUE.count);
    make_ready(old);
    suspended_receiver = true;
    return publish_switch(old,next,1);
}

// Entered by Switch_context on D's own stack, once per round. D yields
// permanently after one unit of work, so the negative control cannot starve A.
__attribute__((noreturn)) static void competitor_entry(thread_t last)
{
    identity();
    audit_ready();
    thread_t d = current_thread();
    uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
    check(active == 3 && d == &slots[3].thread && last == previous);
    check(fp >= d->kernel_stack && fp < (uintptr_t)&slots[3].area->context);
    thread_t b = &slots[1].thread, c = &slots[2].thread;
    check(b->state == TH_WAIT && c->state == TH_WAIT && READY_QUEUE.count == 1);
    if (suspended_receiver) {
        check(last == &slots[0].thread && pair_step() == 3);
        check(waitq_valid(b->waitq) && waitq_valid(c->waitq) && !waitq_same(b->waitq,c->waitq));
        check(pair_resumes == competitor_runs*2);
        ++early_runs;
    } else {
        check(last == b && pair_step() == 5 && pair_resumes == (competitor_runs+1)*2);
        check(waitq_is_null(b->waitq) && waitq_is_null(c->waitq));
    }
    ++competitor_runs;
    d->state = TH_WAIT;
    thread_t next = sched_traditional_choose_thread(&test_proc,NOPRI,AST_NONE);
    check(next == &slots[0].thread);
    Switch_context(d,NULL,publish_switch(d,next,0));
    queue_failed();
}

static unsigned arrivals, work_returns, irq_picks;
static uint64_t arrival_at, short_left;

static ast_t enqueue_competitor(void)
{
    thread_t d = &slots[3].thread;
    check(!active && !READY_QUEUE.count && d->state == TH_WAIT);
    d->state = TH_RUN;
    make_ready(d);
    audit_ready();
    unsigned pri = current_thread()->sched_pri;
    unsigned pair = 100*pri + d->sched_pri;
    ast_t request = sched_traditional_processor_csw_check(&test_proc);
    if (!competitor_runs) {
        decision_pris = pair;
        decision_ast = request;
    }
    check(decision_pris == pair && request == decision_ast);
    if (request) {
        check(d->sched_pri > pri && (request & AST_PREEMPT));
        ast_on(request);
    }
    return request;
}

// The signal comes from the XNU timer queue. Do not switch with a timer
// lock held or before the assembly IRQ epilogue has acknowledged PPI 27.
static void arrival_fire(void *arg, void *cookie)
{
    check(arg == &signal_call && !cookie && !queue_lock && !call_lock);
    check(!signal_call.tc_queue && local_cpu->rtclock_timer.has_expired);
    check(irq_frame && ppi_state(0x300) && mach_absolute_time() >= arrival_at);
    check(++arrivals == ipc_irqs && arrivals == work_returns+1);
    enqueue_competitor();
}

static void arrival_exit(void)
{
    check(irq_frame && !ppi_state(0x300) && !ppi_state(0x200));
    check(arrivals == ipc_irqs && ast_peek(AST_PREEMPTION) == decision_ast);
    unsigned before = switches;
    ast_taken_kernel();
    identity();
    if (decision_ast & AST_URGENT) {
        check(suspended_receiver && switches == before+2 && !ast_peek(AST_PREEMPTION));
        ++irq_picks;
    } else {
        check(before == switches && !suspended_receiver && ast_peek(AST_PREEMPTION) == decision_ast);
    }
}

static void arrival_return(uint64_t sum)
{
    check(!ml_get_interrupts_enabled() && sum == 0x60000);
    check(!irq_frame && ipc_eois == work_returns+1 && ipc_eois == arrivals);
    check(local_cpu->cpu_stat.timer_cnt == arrivals && !local_cpu->rtclock_timer.queue.count);
    check(!signal_call.tc_queue && local_cpu->rtclock_timer.deadline == EndOfAllTime);
    check(!(__builtin_arm_rsr64("cntv_ctl_el0") & 1));
    // A later interrupt must allow the same receiver loop to do more work.
    if (!(work_returns & 1)) short_left = interrupted_left;
    else check(interrupted_left < short_left);
    ++work_returns;
}

static void interrupt_arrival(void)
{
    if (!work_returns) init_timer_queue();
    check(!signal_call.tc_queue && !local_cpu->rtclock_timer.queue.count);
    timer_call_setup(&signal_call,arrival_fire,&signal_call);
    arrival_at = mach_absolute_time() + (1+(work_returns & 1))*(rate/1000);
    check(!timer_call_enter_with_leeway(&signal_call,NULL,arrival_at,0,0,false));
    check(local_cpu->rtcPop == arrival_at && mach_absolute_time() < arrival_at);
    arrival_return(receiver_work());
}

static void contend(void)
{
    identity();
    balanced();
    check(!active && nthreads == 3 && !READY_QUEUE.count && !suspended_receiver);
    check(test_proc.first_timeslice && ast_peek(AST_PREEMPTION) == AST_NONE);
    struct slot *slot = &slots[3];
    thread_t d = &slot->thread;
    slot->area = &static_areas[1];
    check(slots[1].area != slot->area && slots[2].area != slot->area);
    __builtin_memset(slot->area,0,sizeof(*slot->area));
    slot->area->bottom[0] = GUARD+3;
    slot->area->bottom[1] = ~(GUARD+3);
    arm_kernel_context_t *k = &slot->area->context;
    d->kernel_stack = (uintptr_t)slot->area->stack;
    d->machine.kstackptr = k;
    k->ss.sp = (uintptr_t)k;
    k->ss.lr = (uintptr_t)competitor_entry;
    d->machine.CpuDatap = local_cpu;
    d->machine.cthread_self = 0xd001+competitor_runs;
    d->last_processor = &test_proc;
    d->thread_id = 0xd1+competitor_runs;
    d->thread_magic = THREAD_MAGIC;
    d->state = TH_WAIT;
    d->sched_mode = TH_MODE_FIXED;
    d->base_pri = d->sched_pri = chain_mode == CHAIN_URGENT ? BASEPRI_FOREGROUND : 20;
    ++nthreads;
    unsigned before = switches;
    if (arrival_irq()) {
        audit_ready();
        interrupt_arrival();
    } else if (enqueue_competitor()) {
        ast_taken_kernel();
    }
    ast_t request = decision_ast;
    if (request != AST_NONE) {
        if (!(request & AST_URGENT)) {
            // Kernel AST processing leaves normal preemption pending. Our
            // explicit scheduling boundary consumes it and invokes the switch.
            check(before == switches && !suspended_receiver);
            check(ast_consume(AST_PREEMPTION) == AST_PREEMPT);
            thread_block_reason(NULL,NULL,request);
        }
        check(suspended_receiver && switches == before+2 && previous == d);
        suspended_receiver = false;
    } else {
        unsigned pri = current_thread()->sched_pri;
        check(d->sched_pri < pri);
        check(!sched_traditional_choose_thread(&test_proc,pri,AST_NONE));
        check(run_queue_peek(&READY_QUEUE) == d && before == switches);
    }
    check(ast_peek(AST_PREEMPTION) == AST_NONE && pair_step() == 3);
    identity();
    audit_ready();
}

static void contention_finish(void)
{
    check(nthreads == 4 && slots[3].thread.state == TH_WAIT && !READY_QUEUE.count);
    check(competitor_runs*2 == pair_resumes && !suspended_receiver);
    thread_assert_runq_null(&slots[3].thread);
    --nthreads;
    __builtin_memset(&slots[3],0,sizeof(slots[3]));
}

static void contention_report(void)
{
    check(competitor_runs == 8 && early_runs == preemptions && extra_switches == 8+early_runs);
    check(early_runs == (decision_ast ? 8 : 0) && !suspended_receiver);
    results[18] = decision_pris;
    results[19] = decision_ast;
    results[20] = early_runs;
    if (arrival_irq()) {
        check(arrivals == 8 && work_returns == 8 && ipc_eois == 8 && ipc_irqs == 8);
        check(irq_picks == (chain_mode == CHAIN_URGENT ? 8 : 0));
        results[20] = ((uint64_t)ipc_irqs<<32) | (arrivals<<24) | (ipc_eois<<16) |
                      (work_returns<<8) | irq_picks;
    }
}
