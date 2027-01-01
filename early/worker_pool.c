// The pool is bounded by the two non-boot slots. Only XNU's inline bitmap
// path is used. Kernel-worker cases additionally create a parent task.
vm_offset_t kernel_stack_size = sizeof(static_areas[0].stack) + sizeof(struct thread_kernel_state);
static struct zone_page_metadata pool_meta;
static struct zone_stats pool_stats;
static unsigned created, reclaimed, exhausted, rejected;

static bool spawn_worker(void)
{
    if (!pool_meta.zm_bitmap) {
        ++exhausted;
        return false;
    }
    unsigned idx = zone_meta_find_and_clear_bit(NULL,&pool_stats,&pool_meta,Z_NOWAIT);
    check(idx < 2 && !zone_meta_is_free(&pool_meta,idx));
    unsigned i = idx+1;
    check(i == nthreads && !slots[i].thread.kernel_stack);
    ++nthreads;
    initialize_slot(i,++created);
    return true;
}

// Reap only after Switch_context has returned to A's stack.
static void reap_workers(void)
{
    check(!active && nthreads == 3 && !READY_QUEUE.count);
    if (kernel_workers()) kthread_call(WORKER_DRAIN,NULL,0,scenario == CTX_KREAP);
    for (unsigned i=1;i<=2;i++) {
        struct slot *s = &slots[i];
        thread_t t = &s->thread;
        check(t != current_thread());
        check(t->state == (kernel_workers() ? (TH_WAIT | TH_UNINT | TH_TERMINATE | TH_TERMINATE2) : TH_TERMINATE));
        check(waitq_wait_possible(t) && !t->wait_timer_active && !t->wait_timer_armed);
        thread_assert_runq_null(t);
        if (!kernel_workers()) check(machine_stack_detach(t) == (vm_offset_t)s->area->stack);
        check(!t->kernel_stack && !t->machine.kstackptr);
        if (kernel_workers()) kthread_call(WORKER_REAP,t,i,0);
        if (dynamic_stack()) check(probe_free(s->area));
        else __builtin_memset(s->area,0,sizeof(*s->area));
        __builtin_memset(s,0,sizeof(*s));
        check(zone_meta_mark_free(&pool_meta,i-1));
        ++reclaimed;
        check(!zone_meta_mark_free(&pool_meta,i-1));
        ++rejected;
    }
    check(pool_meta.zm_bitmap == 3 && created == reclaimed);
    nthreads = 1;
    previous = NULL;
}

static thread_t pool_dispatch(thread_t old)
{
    if (two_senders() && pair_step() && pair_step() < 7) {
        if (chain_mode) chain_dispatch(old);
        else dual_dispatch(old);
    } else if (!active) {
        if (!switches) {
            if (kernel_workers()) {
                uint64_t evidence[4] = {DEMAND_VA};
                worker_base = probe_alloc(8*PROBE_PAGE);
                check(worker_base != NULL);
                vmboot_call((uintptr_t)worker_base,evidence,VM_TASK_SETUP);
                taskboot_call((uintptr_t)worker_base,evidence,refault_case() ? DEMAND_VA : 0,
                              DEMAND_VA+PROBE_PAGE);
                check(evidence[0] == 1 && evidence[1] == 2);
            }
            pool_meta.zm_inline_bitmap = 1;
            pool_meta.zm_chunk_len = 1;
            pool_stats.zs_alloc_rr = 1;
            zone_meta_bits_init_inline(&pool_meta,2);
        } else {
            reap_workers();
        }
        check(spawn_worker() && spawn_worker() && !spawn_worker());
        make_ready(old);
    } else {
        if (two_senders()) {
            check(pair_step() == active+6);
        } else if (blocking_ipc()) {
            if (switches%5 != 4) {
                if (timed_ipc()) {
                    if (active == 1) start_ipc_wait();
                    else service_ipc_timers();
                } else {
                    ipc_call(active,true,sending_ipc() ? MACH_PORT_QLIMIT_DEFAULT : 0,
                             scenario == CTX_REQUEUE || scenario == CTX_SEND_SHORT,port_event,NULL);
                }
                identity();
                if (active == 2) {
                    check(switches%5 == 2 && run_queue_peek(&READY_QUEUE) == &slots[1].thread);
                    make_ready(old);
                    return sched_traditional_choose_thread(&test_proc,NOPRI,AST_NONE);
                }
            }
        } else if (ipc_case()) {
            unsigned count = scenario == CTX_MSG ? 2 : scenario == CTX_FULL ? 5 : scenario == CTX_SHORT ? 3 : 0;
            ipc_call(active,scenario != CTX_IPC,count,scenario == CTX_SHORT,NULL,NULL);
            identity();
        }
        // Leave the object resident across B -> C, with its PTE absent.
        if (worker_fault() && switches <= 2) {
            check(active == switches);
            if (active == 1) {
                first_demand_load();
            } else {
                uint64_t evidence[4] = {0};
                finish_demand_load(evidence);
                check(evidence[0] == 2 && evidence[1] == 1);
            }
            identity();
        }
        if (kernel_workers()) {
            kthread_call(WORKER_EXIT,old,active,0);
            queue_failed();
        } else {
            retire(old);
        }
    }
    thread_t next = sched_traditional_choose_thread(&test_proc,NOPRI,AST_NONE);
    check(next && next != old && next->state == TH_RUN);
    return next;
}

// Leave the terminal call chain on the old stack. The successor calls
// dispatch_exit via ctx_sample, after Switch_context has installed its stack.
__attribute__((noreturn)) void worker_handoff(thread_t old)
{
    check(kernel_workers() && active && current_thread() == old);
    thread_t next = sched_traditional_choose_thread(&test_proc,NOPRI,AST_NONE);
    check(next && next != old && next->state == TH_RUN);
    ++retired;
    Switch_context(old,NULL,publish_switch(old,next,0));
    queue_failed();
}

static void pool_report(void)
{
    reap_workers();
    identity();
    check(retired == created && nthreads == 1 && !READY_QUEUE.count);
    check(created == 16 && reclaimed == 16 && visits[2] == (blocking_ipc() ? 16 : 8));
    results[16] = visits[2];
    results[17] = created;
    results[18] = retired;
    results[19] = reclaimed;
    results[20] = exhausted;
    results[21] = rejected;
    results[22] = pool_meta.zm_bitmap;
}
