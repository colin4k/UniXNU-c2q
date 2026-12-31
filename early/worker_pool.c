// The pool is bounded by the two non-boot slots. Only XNU's inline bitmap
// path is used. No zone map, page wiring, task, IPC or BSD initialization.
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
    for (unsigned i=1;i<=2;i++) {
        struct slot *s = &slots[i];
        thread_t t = &s->thread;
        check(t != current_thread() && t->state == TH_TERMINATE);
        check(waitq_wait_possible(t) && !t->wait_timer_active && !t->wait_timer_armed);
        thread_assert_runq_null(t);
        check(machine_stack_detach(t) == (vm_offset_t)s->area->stack);
        check(!t->kernel_stack && !t->machine.kstackptr);
        if (scenario == CTX_VMSTACK) check(probe_free(s->area));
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
    if (!active) {
        if (!switches) {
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
        retire(old);
    }
    thread_t next = sched_traditional_choose_thread(&test_proc,NOPRI,AST_NONE);
    check(next && next != old && next->state == TH_RUN);
    return next;
}

static void pool_report(void)
{
    reap_workers();
    identity();
    check(retired == created && nthreads == 1 && !READY_QUEUE.count);
    check(created == 16 && reclaimed == 16 && visits[2] == 8);
    results[16] = visits[2];
    results[17] = created;
    results[18] = retired;
    results[19] = reclaimed;
    results[20] = exhausted;
    results[21] = rejected;
    results[22] = pool_meta.zm_bitmap;
}
