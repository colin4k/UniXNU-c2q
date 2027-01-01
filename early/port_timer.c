// The VM probes retain their bootstrap mappings, which omit GIC MMIO.
// Poll the guest clock with IRQs masked and dispatch the XNU timer queue.
static unsigned peer_calls, timer_passes;
static uint64_t peer_at, started_at;

static uint64_t port_now(void)
{
    started_at = mach_absolute_time();
    return started_at;
}

static void timed_port_call(unsigned index)
{
    ipc_call(index,true,sending_ipc() ? MACH_PORT_QLIMIT_DEFAULT : 0,false,port_event,&ipc_clock);
    identity();
}

static void start_ipc_wait(void)
{
    if (!blocked) init_timer_queue();
    check(!alarm_call.tc_queue && !signal_call.tc_queue && !local_cpu->rtclock_timer.queue.count);
    check(!current_thread()->wait_timer && rate%1000 == 0);
    ipc_clock = (struct port_clock){ .now = port_now, .ticks_per_ms = rate/1000 };
    timed_port_call(1);
    check(ipc_clock.deadline && !current_thread()->wait_timer);
}

static void peer_fire(void *arg, void *cookie)
{
    check(arg == &signal_call && !cookie && !queue_lock && !call_lock && active == 2);
    uint64_t now = mach_absolute_time();
    check(!signal_call.tc_queue && now >= peer_at && ++peer_calls == blocked);
    check((now < ipc_clock.deadline) == (peer_at < ipc_clock.deadline));
    thread_t b = &slots[1].thread;
    check(b->wait_result == (port_expires() ? THREAD_TIMED_OUT : THREAD_WAITING));
    timed_port_call(2);
    check(b->wait_result == (port_expires() ? THREAD_TIMED_OUT : THREAD_AWAKENED));
}

static void schedule_peer(void)
{
    timer_call_setup(&signal_call,peer_fire,&signal_call);
    check(!timer_call_enter_with_leeway(&signal_call,NULL,peer_at,0,0,false));
}

static void arm_ipc_timer(thread_t b)
{
    // Four milliseconds in native ticks, independent of the IPC conversion.
    check(ipc_clock.deadline - started_at == rate/250);
    check(ipc_clock.deadline > mach_absolute_time() && !b->wait_timer);
    b->wait_timer = &alarm_call;
    timer_call_setup(&alarm_call,thread_timer_expire,b);
    peer_at = ipc_clock.deadline;
    if (scenario == CTX_RCV_EARLY || scenario == CTX_SND_EARLY) peer_at -= 2*ipc_clock.ticks_per_ms;
    if (scenario == CTX_RCV_LATE || scenario == CTX_SND_LATE) peer_at += 2*ipc_clock.ticks_per_ms;
    // For equal keys this two-entry heap dispatches the last insertion first.
    if (peer_at == ipc_clock.deadline && port_expires()) schedule_peer();
}

static void check_ipc_heap(thread_t b)
{
    rtclock_timer_t *rt = &local_cpu->rtclock_timer;
    check(b->wait_timer_active == 1 && b->wait_timer_armed && b->wait_timer == &alarm_call);
    check(alarm_call.tc_queue == &rt->queue.head && alarm_call.tc_soft_deadline == ipc_clock.deadline);
    if (!signal_call.tc_queue) schedule_peer();
    timer_call_t head = priority_queue_min(&rt->queue.mpq_pqhead,struct timer_call,tc_pqlink);
    check(signal_call.tc_soft_deadline == peer_at && signal_call.tc_pqlink.deadline == peer_at);
    check(alarm_call.tc_pqlink.deadline == ipc_clock.deadline);
    check(rt->queue.count == 2 && head == (port_expires() ? &alarm_call : &signal_call));
    check(local_cpu->rtcPop == head->tc_pqlink.deadline && mach_absolute_time() < local_cpu->rtcPop);
}

static void service_ipc_timers(void)
{
    rtclock_timer_t *rt = &local_cpu->rtclock_timer;
    unsigned before = awakened, passes = 0;
    check(active == 2 && rt->queue.count == 2 && READY_QUEUE.count == 1);
    while (rt->queue.count) {
        check(++passes <= 2 && local_cpu->rtcPop != EndOfAllTime);
        while (mach_absolute_time() < local_cpu->rtcPop) __asm__ volatile("yield");
        rtclock_intr(0);
        balanced();
        check(!call_lock && !queue_lock && !test_proc.timer_call_ttd);
        check(local_cpu->cpu_stat.timer_cnt == ++timer_passes);
    }
    check(passes == (peer_at > ipc_clock.deadline ? 2 : 1));
    check(awakened == before+1 && READY_QUEUE.count == 2 && peer_calls == blocked);
    check_disarmed(&slots[1].thread);
    check(!alarm_call.tc_queue && !signal_call.tc_queue && rt->deadline == EndOfAllTime);
    check(!timer_call_cancel(&alarm_call) && !timer_call_cancel(&signal_call));
}

static void check_ipc_timers(void)
{
    check(peer_calls == 8 && cancellations + expirations == 8);
    check(expirations == (port_expires() ? 8 : 0));
    check(timer_passes == (peer_at > ipc_clock.deadline ? 16 : 8));
    check(!local_cpu->rtclock_timer.queue.count && !alarm_call.tc_queue && !signal_call.tc_queue);
}
