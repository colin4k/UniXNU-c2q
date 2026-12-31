// QEMU-only observer. XNU functions are compiled above this file.
extern unsigned long results[25];
static struct timer_call events[3];
static uint64_t origin, final_deadline, sequence, callbacks;
static int mode;
static uint64_t run_deadline;

boolean_t ml_get_interrupts_enabled(void)
{
    uint64_t masks;
    __asm__ volatile("mrs %0,daif" : "=r"(masks));
    return (masks & 128) == 0;
}

#ifdef C2Q_CONTEXT_PROBE
static void ctx_timer_event(unsigned event);
#endif

static void fired(void *arg, void *cookie)
{
    struct timer_call *call = arg;
    cpu_data_t *cpu = getCpuDatap();
    check(!queue_lock && !call_lock && !ml_get_interrupts_enabled());
    check(cpu->rtclock_timer.has_expired && cpu->rtclock_timer.deadline == EndOfAllTime);
    check(!call->tc_queue && cookie == &call->tc_ttd);
    check(test_proc.timer_call_ttd == call->tc_ttd && mach_absolute_time() >= call->tc_soft_deadline);
#ifdef C2Q_CONTEXT_PROBE
    if (call != &events[2]) ctx_timer_event((call-events)+1);
#endif
    sequence = sequence * 10 + (call - events) + 1;
    ++callbacks;
}

static void insert_call(mpqueue_head_t *q, unsigned id, uint64_t soft, uint64_t hard)
{
    struct timer_call *call = &events[id-1];
    call->tc_func = fired;
    call->tc_param0 = call;
    call->tc_param1 = &call->tc_ttd;
    call->tc_soft_deadline = soft;
    call->tc_ttd = hard-origin;
    check(!timer_call_entry_enqueue_deadline(call,q,hard));
}

// Simulate the processor's quantum slot without invoking a scheduler.
static void quantum(void *arg, void *cookie)
{
    check(arg == &test_proc && !cookie && !ml_get_interrupts_enabled());
    check(!queue_lock && !call_lock && mach_absolute_time() >= run_deadline);
    check(sequence == 31 && getCpuDatap()->rtclock_timer.queue.count == 1);
    running_timer_clear(&test_proc,RUNNING_TIMER_QUANTUM);
#ifdef C2Q_CONTEXT_PROBE
    ctx_timer_event(4);
#endif
    sequence = sequence * 10 + 4;
    ++callbacks;
}

void queue_start(uint64_t hz, int scenario)
{
    cpu_data_t *cpu = getCpuDatap();
    rtclock_timer_t *timer = &cpu->rtclock_timer;
    mpqueue_head_t *q = &timer->queue;
    mode = scenario;
    cpu->cpu_stat.timer_cnt = 0;
    cpu->cpu_int_state = NULL;
    cpu->cpu_idle_pop = cpu->idle_timer_deadline = 0;
    cpu->rtcPop = EndOfAllTime;
    timer->has_expired = FALSE;
    queue_init(&q->head);
    priority_queue_init(&q->mpq_pqhead);
    q->count = 0;
    timer_scan_limit_abs = hz;
    origin = mach_absolute_time();
    uint64_t first = origin + hz/500;
    final_deadline = origin + hz/125;
    // Insert latest first. Event 1 is eligible at the soft deadline of
    // event 3 but has a later hard deadline, so 3 must be dequeued first.
    timer_queue_lock_spin(q);
    insert_call(q,2,final_deadline,final_deadline);
    insert_call(q,1,first,first+hz/1000);
    insert_call(q,3,first,first);
    if (mode == 1) {
        take(&call_lock);
        check(timer_call_entry_dequeue(&events[0]) == q);
        drop(&call_lock);
    }
    timer_queue_unlock(q);
    check(priority_queue_min(&q->mpq_pqhead,struct timer_call,tc_pqlink) == &events[2]);
    if (mode == 2) {
        for (int i=0; i<RUNNING_TIMER_MAX; ++i)
            test_proc.running_timers[i].tc_pqlink.deadline = EndOfAllTime;
        struct timer_call *run = &test_proc.running_timers[RUNNING_TIMER_QUANTUM];
        run_deadline = origin + hz/250;
        run->tc_pqlink.deadline = run_deadline;
        run->tc_func = quantum;
        run->tc_param0 = &test_proc;
        test_proc.running_timers_active = true;
    }
    results[11] = mode;
    results[12] = q->count;
    timer_set_deadline(first);
    check(cpu->rtcPop == first);
}

void queue_dispatch(uint64_t id)
{
    cpu_data_t *cpu = getCpuDatap();
    rtclock_timer_t *t = &cpu->rtclock_timer;
    check(!ml_get_interrupts_enabled() && id == 27 && mach_absolute_time() >= cpu->rtcPop);
    rtclock_intr(0);
    check(!queue_lock && !call_lock && !t->has_expired && !test_proc.timer_call_ttd);
    results[24] = (results[24] << 8) | id;
    if (cpu->cpu_stat.timer_cnt == 1) {
        check(sequence == (mode == 1 ? 3 : 31) && t->queue.count == 1);
        check(t->deadline == final_deadline && cpu->rtcPop == (mode == 2 ? run_deadline : final_deadline));
        check(t->queue.earliest_soft_deadline == final_deadline);
        check(events[1].tc_queue == &t->queue.head);
        results[13] = t->queue.count;
        results[18] = sequence;
        results[19] = cpu->rtcPop-origin;
        results[20] = cpu->cpu_decrementer;
    } else if (mode == 2 && cpu->cpu_stat.timer_cnt == 2) {
        check(sequence == 314 && t->queue.count == 1 && cpu->rtcPop == final_deadline);
        check(running_timers_deadline(&test_proc) == EndOfAllTime);
    } else {
        check(cpu->cpu_stat.timer_cnt == (mode == 2 ? 3 : 2) && queue_empty(&t->queue.head));
        check(!priority_queue_min(&t->queue.mpq_pqhead,struct timer_call,tc_pqlink));
        check(t->queue.earliest_soft_deadline == EndOfAllTime);
        results[14] = t->queue.count;
        results[16] = callbacks;
        results[17] = sequence;
        results[21] = t->deadline;
        results[22] = cpu->cpu_decrementer;
    }
    results[15] = cpu->cpu_stat.timer_cnt;
}
