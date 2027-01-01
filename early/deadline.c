// Two successive waits by A reuse the same timer. B retires, C is the idle
// thread. Every callback is dispatched by the XNU timer queue at EL1.
static struct timer_call alarm_call, signal_call;
static uint64_t signal_at;
static unsigned outcomes, deliveries, signals, irq_deadlines;

static bool event_wins(void)
{
    return scenario == CTX_CANCEL || scenario == CTX_TIE_EVENT;
}

static void event_fire(void *arg, void *cookie)
{
    check(arg == &signal_call && !cookie && !queue_lock && !call_lock);
    check(!signals && !signal_call.tc_queue && mach_absolute_time() >= signal_at);
    ++signals;
    signal_event(EVENT_A,false,event_wins());
}

static void schedule_signal(void)
{
    timer_call_setup(&signal_call,event_fire,&signal_call);
    check(!timer_call_enter_with_leeway(&signal_call,NULL,signal_at,0,0,false));
}

static void check_disarmed(thread_t t)
{
    check(!t->wait_timer_active && !t->wait_timer_armed && !alarm_call.tc_queue);
    check(t->wait_timer == &alarm_call && waitq_wait_possible(t));
}

static void timed_sleep(thread_t t, event64_t event, uint64_t deadline)
{
    check_disarmed(t);
    check(mach_absolute_time() < deadline);
    sleep_until(t,event,deadline);
    check(t->wait_timer_armed && t->wait_timer_active == 1);
    check(alarm_call.tc_queue == &local_cpu->rtclock_timer.queue.head);
    check(alarm_call.tc_soft_deadline == deadline && alarm_call.tc_pqlink.deadline == deadline);
}

static void init_timer_queue(void)
{
    rtclock_timer_t *rt = &local_cpu->rtclock_timer;
    local_cpu->cpu_running = true;
    local_cpu->cpu_stat.timer_cnt = 0;
    local_cpu->cpu_int_state = NULL;
    local_cpu->cpu_idle_pop = local_cpu->idle_timer_deadline = 0;
    local_cpu->rtcPop = rt->deadline = EndOfAllTime;
    rt->has_expired = FALSE;
    queue_init(&rt->queue.head);
    priority_queue_init(&rt->queue.mpq_pqhead);
    rt->queue.count = 0;
    rt->queue.earliest_soft_deadline = EndOfAllTime;
    timer_scan_limit_abs = rate;
}

static void start_deadlines(thread_t t)
{
    init_timer_queue();
    rtclock_timer_t *rt = &local_cpu->rtclock_timer;
    t->wait_timer = &alarm_call;
    timer_call_setup(&alarm_call,thread_timer_expire,t);
    origin = mach_absolute_time();
    uint64_t tick = rate/500;
    signal_at = origin + tick*(scenario == CTX_CANCEL ? 1 : scenario == CTX_LATE ? 3 : 2);
    if (scenario == CTX_TIE_TIMEOUT) schedule_signal();
    timed_sleep(t,EVENT_A,origin+2*tick);
    if (scenario != CTX_TIE_TIMEOUT) schedule_signal();
    check(rt->queue.count == 2);
    // In this two-entry heap equal deadlines put the last insertion at the root.
    timer_call_t head = priority_queue_min(&rt->queue.mpq_pqhead,struct timer_call,tc_pqlink);
    check(head == (event_wins() ? &signal_call : &alarm_call));
    check(local_cpu->rtcPop == head->tc_pqlink.deadline);
}

static thread_t deadline_dispatch(thread_t old)
{
    switch (switches) {
    case 0:
        start_deadlines(old);
        break;
    case 1:
        check(active == 1);
        retire(old);
        break;
    case 3:
        check(!active && awakened == 1);
        check(old->wait_result == (event_wins() ? THREAD_AWAKENED : THREAD_TIMED_OUT));
        timed_sleep(old,EVENT_B,origin+rate/125);
        break;
    default:
        check(active == 2 && (switches == 2 || switches == 4) && ctx_stop);
        check_disarmed(&slots[0].thread);
        ctx_stop = 0;
        break;
    }
    if (!READY_QUEUE.count) {
        check((switches == 1 || switches == 3) && !ctx_stop);
        ++idle_runs;
        return test_proc.idle_thread;
    }
    thread_t next = sched_traditional_choose_thread(&test_proc,NOPRI,AST_NONE);
    check(next == &slots[switches == 0 ? 1 : 0].thread);
    return next;
}

static void deadline_irq(uint64_t id, const uint64_t *frame)
{
    check(id == 27 && active == 2 && !READY_QUEUE.count && !ctx_stop);
    check(frame[20] == (uintptr_t)after_wait_c && mach_absolute_time() >= local_cpu->rtcPop);
    uint64_t ms = rate/1000;
    uint64_t offset = local_cpu->rtcPop-origin;
    check(offset && offset <= 8*ms && offset % ms == 0);
    check(mach_absolute_time()-local_cpu->rtcPop < ms);
    irq_deadlines = 10*irq_deadlines + offset/ms;
    unsigned before = awakened;
    rtclock_intr(0);
    balanced();
    check(!queue_lock && !call_lock && !test_proc.timer_call_ttd);
    check(local_cpu->cpu_stat.timer_cnt == ++deliveries && deliveries <= 3);
    results[24] = (results[24]<<8) | id;
    check(awakened == before+READY_QUEUE.count && READY_QUEUE.count <= 1);
    if (READY_QUEUE.count) {
        thread_t a = &slots[0].thread;
        check_disarmed(a);
        check(run_queue_peek(&READY_QUEUE) == a);
        outcomes = 10*outcomes + (a->wait_result == THREAD_AWAKENED ? 1 : 2);
        ctx_stop = 1;
    } else {
        // A late notification for the old event must not disturb the new wait.
        check(scenario == CTX_LATE && awakened == 1 && misses == 1);
        check(slots[0].thread.wait_event == EVENT_B && slots[0].thread.wait_timer_armed);
    }
}

static void deadline_report(void)
{
    balanced();
    thread_t t = current_thread();
    check_disarmed(t);
    check(t->wait_result == THREAD_TIMED_OUT && blocked == 2 && awakened == 2);
    check(!READY_QUEUE.count && circle_queue_empty(&channel.waitq_queue));
    check(idle_runs == 2 && retired == 1 && returns == deliveries && signals == 1);
    check(!signal_call.tc_queue && !local_cpu->rtclock_timer.queue.count);
    check(local_cpu->rtclock_timer.deadline == EndOfAllTime);
    check(!timer_call_cancel(&alarm_call) && !timer_call_cancel(&signal_call));
    results[16] = visits[2];
    results[17] = dispatches;
    results[18] = outcomes;
    results[19] = cancellations;
    results[20] = expirations;
    results[21] = misses;
    results[22] = irq_deadlines;
}
