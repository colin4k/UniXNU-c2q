// The IPC unit runs at the kernel alias. Enter the scheduler through a
// callback so it always sees its own run queue and threads by identity.
static port_callback_t bridge;
static thread_t sleeper;
static struct port_clock *ipc_time;
static bool dual;
static thread_t senders[3];
static unsigned first_sender, wake_ids[2], wake_count, completed_sends, completed_waits;
static bool has_deadline(void)
{
    return ipc_time && (!(dual || chained) || (ipc_time->expire && current_thread() == senders[ipc_time->expire]));
}
static unsigned sleeps, woken, direct, retries, space_misses;
static bool sending, detached;
static unsigned timeouts, timed_waits;

static void ipc_deadline(unsigned ms, unsigned scale, uint64_t *deadline)
{
    task_check(ipc_time && !ipc_time->deadline && port_locked && bridge);
    task_check(ms == PORT_TIMEOUT_MS && scale == 1000000 && ipc_time->ticks_per_ms);
    *deadline = ipc_time->deadline = ipc_time->now() + ms*ipc_time->ticks_per_ms;
    ++timed_waits;
}
#define clock_interval_to_deadline ipc_deadline

static struct turnstile **wait_slot(void)
{
    return sending ? port_send_turnstile_address(&endpoint) : port_rcv_turnstile_address(&endpoint);
}

static struct turnstile *prepare_wait(uintptr_t owner, struct turnstile **slot,
                                         struct turnstile *donor, unsigned type)
{
    task_check(bridge && !sleeper && port_locked && owner == (uintptr_t)&endpoint);
    task_check(slot == wait_slot() && !donor && type == TURNSTILE_SYNC_IPC);
    sleeper = current_thread();
    bridge(PORT_PREPARE,&endpoint.ip_waitq,NULL);
    task_check(*slot && !(*slot)->ts_inheritor);
    return *slot;
}

static wait_result_t begin_receive(struct waitq *q, event64_t event, int intr,
                                   unsigned urgency, uint64_t deadline, uint64_t leeway, thread_t t)
{
    task_check(bridge && q == &endpoint.ip_waitq && port_locked && t == sleeper);
    task_check(event == IPC_MQUEUE_RECEIVE && intr == THREAD_UNINT && deadline == (ipc_time ? ipc_time->deadline : 0));
    task_check(urgency == TIMEOUT_URGENCY_USER_NORMAL && leeway == TIMEOUT_NO_LEEWAY);
    bridge(PORT_WAIT,q,t);
    return t->wait_result;
}

static wait_result_t block_waiter(thread_continue_t continuation)
{
    task_check(!continuation && !port_locked && bridge && current_thread() == sleeper);
    ++sleeps;
    thread_t blocked_thread = sleeper;
    unsigned port = endpoint_index;
    if (dual || chained) sleeper = NULL; // each suspended call retains its own identity on its stack
    thread_t t = bridge(PORT_BLOCK,&endpoint.ip_waitq,NULL);
    if (chained) select_endpoint(port);
    if (dual || chained) {
        task_check(!sleeper && t == blocked_thread);
        sleeper = t;
    }
    task_check(t == sleeper && current_thread() == t && !port_locked);
    if (t->wait_result == THREAD_TIMED_OUT) {
        task_check(ipc_time && !t->wait_timer_active && !t->wait_timer_armed);
        ++timeouts;
    }
    if (dual || chained) task_check(++completed_waits <= 2 && woken+timeouts <= sleeps);
    else task_check(woken+timeouts == sleeps);
    return t->wait_result;
}

static thread_t identify_receiver(struct waitq *q, event64_t event, wait_result_t result, unsigned flags)
{
    task_check(q == &endpoint.ip_waitq && port_locked && event == IPC_MQUEUE_RECEIVE);
    task_check(result == THREAD_AWAKENED && flags == WAITQ_KEEP_LOCKED);
    if (!bridge || sending) {
        task_check(!sleeper && !q->waitq_ts);
        return THREAD_NULL;
    }
    return bridge(PORT_FIND,q,NULL);
}

static void resume_receiver(struct waitq *q, thread_t t, wait_result_t result, unsigned flags)
{
    task_check(bridge && q == &endpoint.ip_waitq && port_locked && t == sleeper);
    task_check(result == THREAD_AWAKENED && flags == WAITQ_WAKEUP_DEFAULT);
    bridge(PORT_RESUME,q,t);
    ++woken;
}

static void port_inheritor(ipc_port_t p, struct turnstile *ts, unsigned flags)
{
    task_check(port_locked && p == &endpoint && ts && ts == *wait_slot());
    task_check(!ts->ts_inheritor && flags == TURNSTILE_DELAYED_UPDATE);
}

static void complete_inheritor(struct turnstile *ts, unsigned flags)
{
    task_check(!port_locked && ts && ts == *wait_slot());
    task_check(flags == TURNSTILE_INTERLOCK_NOT_HELD);
}

static void port_hint(thread_t t, block_hint_t hint)
{
    task_check(bridge && port_locked && t == current_thread());
    // XNU sets the send hint before turnstile_prepare and the receive hint after it.
    if (sending) task_check(!sleeper && hint == kThreadWaitPortSend);
    else task_check(t == sleeper && hint == kThreadWaitPortReceive);
    t->pending_block_hint = hint;
}

static wait_result_t begin_send(struct waitq *q, event64_t event, int intr,
                                unsigned urgency, uint64_t deadline, uint64_t leeway)
{
    task_check(sending && bridge && port_locked && endpoint.ip_fullwaiters);
    task_check(*wait_slot() && q == &(*wait_slot())->ts_waitq && current_thread() == sleeper);
    task_check(event == IPC_MQUEUE_FULL && intr == THREAD_ABORTSAFE && deadline == (has_deadline() ? ipc_time->deadline : 0));
    task_check(urgency == TIMEOUT_URGENCY_USER_NORMAL && leeway == TIMEOUT_NO_LEEWAY);
    bridge(PORT_WAIT,&endpoint.ip_waitq,sleeper);
    return sleeper->wait_result;
}

static kern_return_t wake_sender(struct waitq *q, event64_t event, wait_result_t result, unsigned flags)
{
    task_check(sending && bridge && port_locked && ((dual || chained) ? !sleeper : sleeper && sleeper != current_thread()));
    task_check(*wait_slot() && q == &(*wait_slot())->ts_waitq && event == IPC_MQUEUE_FULL);
    task_check(result == THREAD_AWAKENED && flags == WAITQ_PROMOTE_PRIORITY);
    thread_t t = bridge(PORT_SPACE,&endpoint.ip_waitq,NULL);
    if (chained) {
        task_check(t == senders[endpoint_index+1] && t != current_thread());
        task_check(t->wait_result == THREAD_AWAKENED && ipc_time->expire != endpoint_index+1);
        ++woken;
        return KERN_SUCCESS;
    }
    if (dual) {
        task_check(t && wake_count < 2 && t->wait_result == THREAD_AWAKENED);
        unsigned id = t == senders[1] ? 1 : 2;
        task_check(t == senders[id] && id != ipc_time->expire);
        if (!wake_count) {
            if (!first_sender) first_sender = id;
            task_check(first_sender == id);
        } else task_check(wake_ids[0] != id);
        wake_ids[wake_count++] = id;
        ++woken;
        return KERN_SUCCESS;
    }
    if (t) {
        task_check(t == sleeper && woken+1 == sleeps);
        ++woken;
        return KERN_SUCCESS;
    }
    if (ipc_time) task_check(sleeper->wait_result == THREAD_TIMED_OUT && timeouts+1 == sleeps);
    else task_check(woken == sleeps);
    ++space_misses;
    return KERN_NOT_WAITING;
}

static void finish_send(uintptr_t owner, struct turnstile **slot, struct turnstile **out, unsigned type)
{
    task_check(sending && bridge && port_locked && !detached && sleeper == current_thread());
    task_check(owner == (uintptr_t)&endpoint && slot == wait_slot() && *slot);
    task_check(!out && type == TURNSTILE_SYNC_IPC && (dual || chained || woken+timeouts == sleeps));
    bridge(PORT_FINISH,&endpoint.ip_waitq,NULL);
    task_check(!!*slot == (dual && completed_waits == 1));
    detached = true;
}

static void cleanup_send(void)
{
    task_check(sending && detached && !port_locked && current_thread() == sleeper);
    detached = false;
    sleeper = THREAD_NULL;
}

static void clear_handoff(struct waitq *q, thread_t t)
{
    task_check(q == &endpoint.ip_waitq && port_locked && t == current_thread());
    if (sending) {
        task_check(bridge && !detached && !sleeper && (!!*wait_slot() == (dual && completed_waits == 1)));
        bridge(PORT_CLEAR,q,t);
    }
    task_check(!(t->sched_flags & TH_SFLAG_WAITQ_PROMOTED));
}

// This test preserves the kernel stack. Reject continuation-based blocking.
void ipc_mqueue_receive_continue(void *param, wait_result_t result)
{
    resident_failed();
}

#define waitq_lock(q) do { task_check((q)==&endpoint.ip_waitq); ip_mq_lock(&endpoint); } while (0)
#define turnstile_prepare prepare_wait
#define turnstile_complete finish_send
#define turnstile_cleanup cleanup_send
#define ipc_port_send_update_inheritor port_inheritor
#define waitq_assert_wait64_leeway begin_send
#define waitq_wakeup64_one wake_sender
#define waitq_clear_promotion_locked clear_handoff
#define ipc_port_recv_update_inheritor port_inheritor
#define turnstile_update_inheritor_complete complete_inheritor
#define thread_set_pending_block_hint port_hint
#define waitq_assert_wait64_locked begin_receive
#define waitq_wakeup64_identify_locked identify_receiver
#define waitq_resume_identified_thread resume_receiver
#define thread_block(c) block_waiter(c)
