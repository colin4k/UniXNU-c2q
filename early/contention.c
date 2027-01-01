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
    d->state = TH_RUN;
    d->sched_mode = TH_MODE_FIXED;
    d->base_pri = d->sched_pri = chain_mode == CHAIN_URGENT ? BASEPRI_FOREGROUND : 20;
    ++nthreads;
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
    unsigned before = switches;
    if (request != AST_NONE) {
        check(d->sched_pri > pri && (request & AST_PREEMPT));
        ast_on(request);
        ast_taken_kernel();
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
}
