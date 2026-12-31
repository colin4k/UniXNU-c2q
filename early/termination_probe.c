// A consumes a batch only after B and C have both switched off their stacks.
// Delayed releases reverse the order so FIFO cannot pass by slot number alone.
static unsigned term_calls, free_calls, peak_terminated, rollup, rounds;
static bool delayed;
#define EXIT_WAIT (TH_WAIT | TH_UNINT | TH_TERMINATE)
#define OFF_CORE (EXIT_WAIT | TH_TERMINATE2)

static void verify_queue(mpsc_daemon_queue_t q, unsigned bit, bool pending)
{
    verify(!locks && !preempt && !exit_locks);
    verify(!!(wakes & bit) == pending);
    verify(os_atomic_load(&q->mpd_state,relaxed) == (pending ? MPSC_QUEUE_STATE_WAKEUP : 0));
    verify((os_atomic_load(&q->mpd_queue.mpqh_tail,relaxed) != &q->mpd_queue.mpqh_head) == pending);
    verify((os_atomic_load(&q->mpd_queue.mpqh_head.mpqc_next,relaxed) != NULL) == pending);
}

static void consume_exit(mpsc_queue_chain_t e, mpsc_daemon_queue_t q)
{
    bool destroy = q == &thread_deallocate_queue;
    unsigned i = destroy ? 1-(free_calls%2) : term_calls%2;
    slot = &workers[i];
    thread_t t = slot->thread;
    verify(t && e == &t->mpsc_links && t != current_thread() && t->state == OFF_CORE);
    verify(!slot->freed && slot->ipc == 2 && !t->active && t->kernel_stack == slot->stack);
    verify(os_atomic_load(&e->mpqc_next,relaxed) == MPSC_QUEUE_NOTQUEUED_MARKER);
    if (destroy) {
        verify(delayed && !os_ref_get_count_raw(&t->ref_count));
        verify(terminated_threads_count == i+1 && queue_last(&terminated_threads) == (queue_entry_t)t);
        thread_deallocate_queue_invoke(e,q);
        verify(terminated_threads_count == i);
        ++free_calls;
    } else {
        verify(os_ref_get_count_raw(&t->ref_count) == (delayed ? 2 : 1));
        verify(threads_count == 2-i && queue_first(&threads) == (queue_entry_t)t);
        rollup += t->thread_id;
        thread_terminate_queue_invoke(e,q);
        verify(kernel_task->syscalls_mach == rollup);
        verify(threads_count == 1-i && kernel_task->thread_count == 1-i);
        ++term_calls;
    }
    if (destroy || !delayed) {
        verify(slot->freed == 1 && slot->ipc == 3 && !slot->ro.tro_owner);
        verify(!t->kernel_stack && !t->machine.kstackptr && !t->thread_magic);
        verify(!os_ref_get_count_raw(&t->ref_count));
    } else {
        verify(!slot->freed && os_ref_get_count_raw(&t->ref_count) == 1);
        verify(terminated_threads_count == i+1 && queue_last(&terminated_threads) == (queue_entry_t)t);
    }
    slot = NULL;
}

static void init_exit_queues(void)
{
    queue_init(&terminated_threads);
    mpsc_queue_init(&thread_terminate_queue.mpd_queue);
    mpsc_queue_init(&thread_deallocate_queue.mpd_queue);
    thread_terminate_queue.mpd_invoke = consume_exit;
    thread_deallocate_queue.mpd_invoke = consume_exit;
}

static void exit_worker(thread_t t, unsigned index)
{
    verify(t == current_thread() && t == slot->thread && t->state == TH_RUN && t->active);
    verify(!t->wait_timer_armed && !t->wait_timer_active && !t->depress_timer_active);
    verify(kernel_task->active_thread_count == 3-index && t->thread_id == 100+rounds*2+index);
    // Synthetic per-thread counter with a distinct value for each generation.
    t->syscalls_mach = t->thread_id;
    verify(!(*ast_pending() & AST_APC) && !thread_ast_get(t));
    (void)thread_terminate(t);
    queue_failed();
}

// thread_terminate_self must never return to the terminating worker. This
// replaces the general thread_block path only for its terminal continuation.
static void block_exiting(thread_continue_t continuation)
{
    thread_t t = current_thread();
    verify(t == slot->thread && !t->active && continuation == (thread_continue_t)thread_terminate_continue);
    verify(!thread_ast_get(t) && (*ast_pending() & AST_APC) && !(t->sched_flags & TH_SFLAG_ABORTED_MASK));
    ast_off(AST_APC);
    verify(t->state == (TH_RUN | EXIT_WAIT) && t->wait_result == THREAD_WAITING);
    verify(!t->reserved_stack && t->kernel_stack == slot->stack && slot->ipc == 2);
    verify(kernel_task->active_thread_count == (slot == &workers[0]) && !exit_locks && !locks);
    slot = NULL;
    worker_handoff(t);
}

static void switch_out_worker(thread_t t, unsigned index)
{
    verify(t == slot->thread && t != current_thread() && t->state == (TH_RUN | EXIT_WAIT));
    verify_queue(&thread_terminate_queue,1,index == 2);
    thread_lock(t);
    dispatch_exit(t);
    verify_queue(&thread_terminate_queue,1,true);
    verify(t->state == OFF_CORE && t->kernel_stack == slot->stack);
}

static void drain_exit_queues(bool defer)
{
    task_t task = kernel_task;
    delayed = defer;
    verify(!slot && !task->active_thread_count && task->thread_count == 2 && threads_count == 2);
    verify(!terminated_threads_count && queue_empty(&terminated_threads));
    verify_queue(&thread_terminate_queue,1,true);
    verify_queue(&thread_deallocate_queue,2,false);
    for (unsigned i=0;i<2;i++) {
        thread_t t = workers[i].thread;
        verify(t && t != current_thread() && t->state == OFF_CORE);
        verify(os_ref_get_count_raw(&t->ref_count) == 2);
        if (!delayed) thread_deallocate(t); // drop the creator reference
    }
    wakes &= ~1u;
    _mpsc_daemon_queue_drain(&thread_terminate_queue,NULL);
    verify_queue(&thread_terminate_queue,1,false);
    verify(!threads_count && !task->thread_count && queue_empty(&threads) && queue_empty(&task->threads));
    verify(term_calls == 2*(rounds+1));
    if (delayed) {
        verify(terminated_threads_count == 2 && ledger_refs == 2);
        verify(os_atomic_load(&task->ref_count.ref_count,relaxed) == 4);
        peak_terminated = terminated_threads_count;
        for (unsigned n=2;n;n--) {
            struct worker_storage *w = &workers[n-1];
            thread_t t = w->thread;
            verify(t->kernel_stack == w->stack && get_threadtask(t) == task && t->map == task->map);
            thread_deallocate_safe(t);
            verify(!os_ref_get_count_raw(&t->ref_count) && !w->freed && t->kernel_stack == w->stack);
            verify_queue(&thread_deallocate_queue,2,true);
        }
        verify(terminated_threads_count == 2 && ledger_refs == 2);
        wakes &= ~2u;
        _mpsc_daemon_queue_drain(&thread_deallocate_queue,NULL);
        verify(free_calls == term_calls);
    }
    verify_queue(&thread_deallocate_queue,2,false);
    verify(!wakes && !terminated_threads_count && queue_empty(&terminated_threads));
    verify(!ledger_refs && os_atomic_load(&task->ref_count.ref_count,relaxed) == 2);
    ++rounds;
}
