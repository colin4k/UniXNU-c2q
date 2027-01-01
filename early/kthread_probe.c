// B requests a priority above the kernel ceiling. C inherits the task default.
// A stays outside the task and is the only thread allowed to reclaim a stack.
static unsigned started, sampled, reaped, refused, peak_refs, clamped;

static void audit_links(unsigned count)
{
    task_t p = kernel_task;
    verify(!locks && p && p->active && !p->halting && p->map == kernel_map);
    verify(threads_count == count && p->thread_count == count && ledger_refs == count);
    unsigned active_count = 0;
    unsigned refs = os_atomic_load(&p->ref_count.ref_count,relaxed);
    verify(refs == 2+count);
    if (refs > peak_refs) peak_refs = refs;
    queue_entry_t a = queue_first(&p->threads), b = queue_first(&threads);
    queue_entry_t prev_a = &p->threads, prev_b = &threads;
    unsigned seen = 0;
    for (unsigned i=0;i<2;i++) {
        thread_t t = workers[i].thread;
        if (!t) continue;
        verify(a == (queue_entry_t)t && b == a);
        if (t->active) ++active_count;
        else verify(t->state == OFF_CORE);
        verify(get_threadtask(t) == p && t->map == p->map && t->t_ledger == p->ledger);
        verify(t->thread_io_stats == &workers[i].io && t->t_tro == &workers[i].ro);
        verify(t->t_tro->tro_proc == task_get_proc_raw(p) && workers[i].ipc == (t->active ? 1 : 2));
        verify(os_atomic_load(&t->ref_count,relaxed) == 2);
        verify(t->task_priority == BASEPRI_KERNEL && t->max_priority == MAXPRI_KERNEL);
        verify(t->sched_mode == TH_MODE_FIXED && t->base_pri == (i ? BASEPRI_KERNEL : MAXPRI_KERNEL));
        verify(t->importance == t->base_pri-t->task_priority && t->sched_pri == t->base_pri);
        bool waiting = t->active && (t->state & TH_WAIT);
        if (waiting) {
            verify(!i && t->waitq.wq_q);
            if (t->state == TH_WAIT) verify(waitq_type(t->waitq) == WQT_TURNSTILE);
            else verify(t->state == (TH_WAIT|TH_UNINT) && waitq_type(t->waitq) == WQT_PORT);
        }
        verify(t->started && t->wait_result == (t->active && !waiting ? THREAD_AWAKENED : THREAD_WAITING));
        verify(t->task_threads.prev == prev_a && t->threads.prev == prev_b);
        prev_a = prev_b = (queue_entry_t)t;
        ++seen;
        a = t->task_threads.next;
        b = t->threads.next;
    }
    verify(os_atomic_load(&p->active_thread_count,relaxed) == active_count);
    verify(seen == count && a == &p->threads && b == &threads);
    verify(queue_last(&p->threads) == prev_a && queue_last(&threads) == prev_b);
}

// ctx_entry supplies the actual assembly continuation in this experiment.
static void continuation(void *parameter, wait_result_t result) { queue_failed(); }

void kthread_dispatch(enum worker_event event, thread_t t, unsigned index, uintptr_t arg)
{
    verify((__builtin_arm_rsr64("daif") & 0x80) && !locks);
    if (event == WORKER_DRAIN) {
        drain_exit_queues(arg != 0);
        return;
    }
    if (event == WORKER_DONE) {
        audit_links(0);
        verify(started == 16 && sampled == started && reaped == started && refused == 1);
        verify(peak_refs == 4 && clamped == 8 && thread_unique_id == 116);
        verify(rounds == 8 && term_calls == 16 && rollup == 1736);
        volatile uint64_t *out = (void *)arg;
        if (delayed) {
            out[0] = term_calls;
            out[1] = free_calls;
            out[2] = peak_terminated;
            out[3] = rollup;
            return;
        }
        verify(!free_calls && !peak_terminated);
        out[0] = sampled;
        out[1] = reaped;
        out[2] = peak_refs;
        out[3] = clamped;
        return;
    }
    verify(t && index >= 1 && index <= 2);
    slot = &workers[index-1];
    if (event == WORKER_CREATE) {
        verify(!slot->thread && t != current_thread() && arg && !t->kernel_stack);
        if (!started) {
            queue_init(&threads);
            init_exit_queues();
        }
        audit_links(index-1);
        slot->thread = t;
        slot->stack = arg;
        thread_t result = NULL;
        if (!started) {
            kernel_task->halting = true;
            verify(kernel_thread_start(continuation,slot,&result) == KERN_FAILURE);
            kernel_task->halting = false;
            verify(!result && slot->ipc == 3 && !slot->ro.tro_owner && !t->kernel_stack);
            slot->thread = NULL;
            audit_links(0);
            ++refused;
            slot->thread = t;
            slot->ipc = 0;
        }
        kern_return_t kr = index == 1 ?
            kernel_thread_start_priority(continuation,slot,MAXPRI_KERNEL+1,&result) :
            kernel_thread_start(continuation,slot,&result);
        verify(kr == KERN_SUCCESS && t == result && t->kernel_stack == arg);
        // Kernel threads can only terminate themselves.
        verify(thread_terminate(t) == KERN_FAILURE && t->active && !thread_ast_get(t));
        verify(t->reserved_stack == (index == 1 ? arg : 0));
        verify(t->continuation == continuation && t->parameter == slot && t->state == TH_RUN);
        ++started;
        verify(t->thread_id == 100+started);
        audit_links(index);
        if (t->base_pri == MAXPRI_KERNEL) ++clamped;
    } else if (event == WORKER_RUNNING) {
        verify(t == current_thread() && t == slot->thread && t->state == TH_RUN);
        verify(t->thread_id == 101+sampled && t->kernel_stack == slot->stack);
        verify(t->map->min_offset <= slot->stack && slot->stack < t->map->max_offset);
        audit_links(2);
        ++sampled;
    } else if (event == WORKER_FAULT) {
        verify(t == current_thread() && t == slot->thread && get_threadtask(t) == kernel_task);
        verify(t->map == kernel_task->map && t->map->hdr.nentries == 1);
        verify(arg >= t->map->min_offset && arg < t->map->max_offset);
        verify(t->thread_id == 100+index && sampled == index);
    } else if (event == WORKER_EXIT) {
        exit_worker(t,index);
    } else if (event == WORKER_OFF_CORE) {
        switch_out_worker(t,index);
    } else {
        verify(event == WORKER_REAP && t == slot->thread && t != current_thread());
        verify(slot->freed == 1 && !t->kernel_stack && t->thread_id == 101+reaped);
        __builtin_memset(slot,0,sizeof(*slot));
        ++reaped;
        if (index == 2) audit_links(0);
    }
    slot = NULL;
}
