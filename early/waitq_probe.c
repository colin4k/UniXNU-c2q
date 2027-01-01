// FIFO waiters A and B share a queue. The events deliberately alias in 32 bits.
#define EVENT_A 0x100000041ULL
#define EVENT_B 0x200000041ULL
#define EVENT_MISS 0x300000041ULL
static unsigned wake_order, misses, retired, idle_runs;
static void balanced(void)
{
    check(!channel_lock && !wait_preempt && !locked_waiter && !ml_get_interrupts_enabled());
}

// Boundary between the XNU wakeup flush and this single-CPU run queue.
// XNU has already detached the thread, cleared its event and set TH_WAKING.
void thread_setrun(thread_t t, sched_options_t options)
{
    check(locked_waiter == t && options == (SCHED_PREEMPT | SCHED_TAILQ));
    check(t->state == TH_RUN && waitq_wait_possible(t));
    make_ready(t);
    ++awakened;
}

void thread_go(thread_t t, wait_result_t result, bool handoff)
{
    check(!channel_lock && locked_waiter == t && !handoff && t != current_thread());
    if (kernel_workers()) {
        check(t->thread_magic == THREAD_MAGIC);
        if (t->started) {
            check(blocking_ipc() && (t == &slots[1].thread || (two_senders() && t == &slots[2].thread)));
            if (result == THREAD_TIMED_OUT) {
                check(!in_port_lock && !wait_preempt);
                if (two_senders()) check(pair_timeout && t == &slots[pair_timeout].thread);
                else check(timed_ipc() && port_expires());
                check(!t->wait_timer_armed && t->wait_timer_active == 1);
                check(mach_absolute_time() >= t->wait_timer->tc_soft_deadline);
                ++expirations;
            } else {
                check(result == THREAD_AWAKENED && in_port_lock && wait_preempt);
                if (timed_ipc()) {
                    check(!port_expires() && t->wait_timer_armed && t->wait_timer_active == 1);
                    check(t->wait_timer->tc_queue != NULL);
                    ++cancellations;
                }
            }
            check(t->state == (port_wait_state()|TH_WAKING) && waitq_is_null(t->waitq));
            check(!!(t->sched_flags & TH_SFLAG_WAITQ_PROMOTED) == (sending_ipc() && result == THREAD_AWAKENED));
        } else {
            check(result == THREAD_AWAKENED && t->state == (TH_WAIT|TH_UNINT));
        }
        check(t->wait_result == THREAD_WAITING && t->kernel_stack);
        xnu_thread_go(t,result,handoff);
        check(t->state == TH_RUN && t->wait_result == result);
        return;
    }
    if (result == THREAD_TIMED_OUT) {
        check(deadline_case() && !wait_preempt && !t->wait_timer_armed && t->wait_timer_active == 1);
        ++expirations;
    } else {
        check(wait_preempt && result == THREAD_AWAKENED);
        if (deadline_case()) {
            check(t->wait_timer_armed && t->wait_timer_active == 1 && t->wait_timer->tc_queue);
            ++cancellations;
        }
    }
    check(t->state == (TH_WAIT | TH_WAKING) && t->wait_result == THREAD_WAITING);
    check(waitq_is_null(t->waitq) && t->wait_event == NO_EVENT64 && !t->at_safe_point);
    check(!waitq_wait_possible(t));
    check(t == &slots[0].thread || t == &slots[1].thread);
    wake_order = wake_order*10 + (t == &slots[0].thread ? 1 : 2);
    xnu_thread_go(t,result,handoff);
    check(t->wait_result == result && !t->wait_timer_armed);
}

static void sleep_until(thread_t t, event64_t event, uint64_t deadline)
{
    check(t == current_thread() && waitq_wait_possible(t));
    check(waitq_assert_wait64(&channel,event,THREAD_ABORTSAFE,deadline) == THREAD_WAITING);
    balanced();
    check(t->state == (TH_RUN | TH_WAIT) && t->wait_result == THREAD_WAITING);
    check(t->at_safe_point && !waitq_wait_possible(t));
    check(waitq_same(t->waitq,&channel) && t->wait_event == event);
    t->state &= ~TH_RUN; // local block boundary, no scheduler stack allocation
    ++blocked;
}

static void signal_event(event64_t event, bool all, unsigned count)
{
    unsigned before = awakened;
    kern_return_t status = all ?
        waitq_wakeup64_all(&channel,event,THREAD_AWAKENED,WAITQ_WAKEUP_DEFAULT) :
        waitq_wakeup64_one(&channel,event,THREAD_AWAKENED,WAITQ_WAKEUP_DEFAULT);
    balanced();
    check(status == (count ? KERN_SUCCESS : KERN_NOT_WAITING));
    check(awakened == before+count);
    if (!count) ++misses;
    check(circle_queue_empty(&channel.waitq_queue) == (blocked == awakened));
}

static void retire(thread_t old)
{
    check(old->state == TH_RUN && waitq_wait_possible(old));
    thread_assert_runq_null(old);
    old->state = TH_TERMINATE;
    ++retired;
}

static thread_t wait_dispatch(thread_t old)
{
    if (switches < 2) {
        check(active == switches);
        sleep_until(old,scenario == CTX_EVENT && active == 1 ? EVENT_B : EVENT_A,0);
    } else if (switches == 2) {
        check(active == 2);
        if (scenario == CTX_IDLE) {
            check(old->state == TH_IDLE && awakened == 2 && returns == 2);
        } else {
            signal_event(EVENT_MISS,false,0);
            signal_event(scenario == CTX_EVENT ? EVENT_B : EVENT_A,false,1);
            check(wake_order == (scenario == CTX_EVENT ? 2 : 1));
            retire(old);
        }
    } else if (switches == 3) {
        check(old->wait_result == THREAD_AWAKENED);
        if (scenario != CTX_IDLE) signal_event(EVENT_A,false,1);
        signal_event(EVENT_A,false,0); // no duplicate run-queue entries
        if (scenario == CTX_EVENT) retire(old);
        else make_ready(old);
    } else {
        check(switches == 4 && active == 1 && old->wait_result == THREAD_AWAKENED);
        retire(old);
    }
    if (!READY_QUEUE.count) {
        check(scenario == CTX_IDLE && switches == 1 && !idle_runs);
        check(test_proc.idle_thread == &slots[2].thread);
        ++idle_runs;
        return test_proc.idle_thread;
    }
    thread_t head = run_queue_peek(&READY_QUEUE);
    thread_t next = sched_traditional_choose_thread(&test_proc,NOPRI,AST_NONE);
    check(next && next == head && next != old && next->state == TH_RUN);
    return next;
}

static void idle_timer(unsigned event)
{
    check(active == 2 && current_thread()->state == TH_IDLE && !READY_QUEUE.count);
    if (event == 1) {
        signal_event(EVENT_MISS,false,0);
        check(!READY_QUEUE.count);
    } else {
        check(event == 2 && misses == 1);
        signal_event(EVENT_A,true,2);
        check(READY_QUEUE.count == 2);
    }
}

static void wait_report(void)
{
    balanced();
    check(!READY_QUEUE.count && circle_queue_empty(&channel.waitq_queue));
    check(current_thread()->wait_result == THREAD_AWAKENED && waitq_wait_possible(current_thread()));
    check(slots[1].thread.state == TH_TERMINATE);
    check(slots[2].thread.state == (scenario == CTX_IDLE ? TH_IDLE : TH_TERMINATE));
    results[16] = visits[2];
    results[17] = dispatches;
    results[18] = blocked;
    results[19] = wake_order;
    results[20] = misses;
    results[21] = retired;
    results[22] = idle_runs;
}
