// The IPC unit runs at the kernel alias. Enter the scheduler through a
// callback so it always sees its own run queue and threads by identity.
static port_callback_t bridge;
static thread_t sleeper;
static unsigned sleeps, woken, direct, retries;

static struct turnstile *prepare_receive(uintptr_t owner, struct turnstile **slot,
                                         struct turnstile *donor, unsigned type)
{
    task_check(bridge && !sleeper && port_locked && owner == (uintptr_t)&endpoint);
    task_check(slot == &endpoint.ip_waitq.waitq_ts && !donor && type == TURNSTILE_SYNC_IPC);
    sleeper = current_thread();
    bridge(PORT_PREPARE,&endpoint.ip_waitq,NULL);
    task_check(*slot && !(*slot)->ts_inheritor);
    return *slot;
}

static wait_result_t begin_receive(struct waitq *q, event64_t event, int intr,
                                   unsigned urgency, uint64_t deadline, uint64_t leeway, thread_t t)
{
    task_check(bridge && q == &endpoint.ip_waitq && port_locked && t == sleeper);
    task_check(event == IPC_MQUEUE_RECEIVE && intr == THREAD_UNINT && !deadline);
    task_check(urgency == TIMEOUT_URGENCY_USER_NORMAL && leeway == TIMEOUT_NO_LEEWAY);
    bridge(PORT_WAIT,q,t);
    return t->wait_result;
}

static wait_result_t block_receiver(thread_continue_t continuation)
{
    task_check(!continuation && !port_locked && bridge && current_thread() == sleeper);
    ++sleeps;
    thread_t t = bridge(PORT_BLOCK,&endpoint.ip_waitq,NULL);
    task_check(t == sleeper && current_thread() == t && !port_locked);
    return t->wait_result;
}

static thread_t identify_receiver(struct waitq *q, event64_t event, wait_result_t result, unsigned flags)
{
    task_check(q == &endpoint.ip_waitq && port_locked && event == IPC_MQUEUE_RECEIVE);
    task_check(result == THREAD_AWAKENED && flags == WAITQ_KEEP_LOCKED);
    if (!bridge) {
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

static void receive_inheritor(ipc_port_t p, struct turnstile *ts, unsigned flags)
{
    task_check(port_locked && p == &endpoint && ts && ts == endpoint.ip_waitq.waitq_ts);
    task_check(!ts->ts_inheritor && flags == TURNSTILE_DELAYED_UPDATE);
}

static void complete_inheritor(struct turnstile *ts, unsigned flags)
{
    task_check(!port_locked && ts && ts == endpoint.ip_waitq.waitq_ts);
    task_check(flags == TURNSTILE_INTERLOCK_NOT_HELD);
}

static void receive_hint(thread_t t, block_hint_t hint)
{
    task_check(t == sleeper && hint == kThreadWaitPortReceive);
    t->pending_block_hint = hint;
}

// This test preserves the kernel stack. Reject continuation-based blocking.
void ipc_mqueue_receive_continue(void *param, wait_result_t result)
{
    resident_failed();
}

#define waitq_lock(q) do { task_check((q)==&endpoint.ip_waitq); ip_mq_lock(&endpoint); } while (0)
#define turnstile_prepare prepare_receive
#define ipc_port_recv_update_inheritor receive_inheritor
#define turnstile_update_inheritor_complete complete_inheritor
#define thread_set_pending_block_hint receive_hint
#define waitq_assert_wait64_locked begin_receive
#define waitq_wakeup64_identify_locked identify_receiver
#define waitq_resume_identified_thread resume_receiver
#define thread_block(c) block_receiver(c)
