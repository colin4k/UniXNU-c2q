// Two real kernel workers, one private send turnstile. A is the bootstrap
// receiver. Only A runs while the two off-core waiters are reprioritized.
static unsigned attached, reserved, owner_updates;
static thread_t owner;
static struct waitq *dual_safe;

static boolean_t chain_policy(thread_t);
static bool applying_chain_policy;
static void apply_fixed_priority(thread_t t, int pri)
{
    check(t == locked_waiter && t->sched_mode == TH_MODE_FIXED && !t->__runq.runq);
    if (!two_senders()) {
        check(pri == MAXPRI_KERNEL && pri == t->sched_pri);
        return;
    }
    if (applying_chain_policy) {
        check(chain_mode && (t == current_thread() || t->state == TH_WAIT) && pri == t->base_pri);
    } else if (t == owner) {
        check(!active && t == current_thread() && pri == t->base_pri);
    } else if (t->sched_flags & TH_SFLAG_WAITQ_PROMOTED) {
        check(t != current_thread() && pri == MINPRI_WAITQ && t->sched_pri < pri);
        ++pair_boosts;
    } else {
        check(t == current_thread() && t->sched_pri == MINPRI_WAITQ && pri == t->base_pri);
        ++pair_restores;
    }
    t->sched_pri = pri;
    if (t == current_thread()) test_proc.current_pri = pri;
}

// Fixed-priority test policy for the receiver only. XNU owns both heaps and
// computes the effective priority. The full task QoS policy is not linked.
static boolean_t pair_user_policy(thread_t t)
{
    if (chain_mode) return chain_policy(t);
    check(t == owner && t == locked_waiter && t == current_thread());
    int push = thread_get_inheritor_turnstile_base_priority(t);
    if (t->user_promotion_basepri == MIN(push,MAXPRI_USER)) return FALSE;
    t->user_promotion_basepri = MIN(push,MAXPRI_USER);
    t->base_pri = MAX(10,t->user_promotion_basepri);
    thread_recompute_sched_pri(t,SETPRI_DEFAULT);
    ++owner_updates;
    return FALSE; // A never waits on another turnstile
}

static thread_t dual_top(void)
{
    return priority_queue_max(&dual_safe->waitq_prio_queue,struct thread,wait_prioq_links);
}

static void dual_propagate(void)
{
    check(!active && channel_lock && owner == current_thread() && port_ts.ts_inheritor == owner);
    lock_waiter(owner);
    check(!thread_update_turnstile_promotion_locked(owner,&port_ts));
    unlock_waiter(owner);
}

static void dual_attach(void)
{
    check(!owner && attached == 2 && !active && !READY_QUEUE.count);
    owner = current_thread();
    check(owner->sched_pri == 10 && !owner->user_promotion_basepri);
    waitq_lock(dual_safe);
    check(dual_top() == &slots[1].thread && port_ts.ts_priority == MAXPRI_KERNEL);
    port_ts.ts_inheritor = owner;
    port_ts.ts_inheritor_flags = TURNSTILE_INHERITOR_THREAD;
    check(!thread_add_turnstile_promotion(owner,&port_ts));
    check(owner->sched_pri == MAXPRI_USER);
    for (unsigned i=1;i<=2;i++) {
        thread_t t = &slots[i].thread;
        lock_waiter(t);
        check(t->state == TH_WAIT && waitq_same(t->waitq,dual_safe));
        t->base_pri = t->sched_pri = i == dual_high ? 25 : 20;
        bool changed = turnstile_update_thread_promotion_locked(&port_ts,t);
        unlock_waiter(t);
        check(changed);
        dual_propagate();
        check(port_ts.ts_priority == (i == 1 ? BASEPRI_KERNEL : 25));
        check(owner->sched_pri == (i == 1 ? MAXPRI_USER : 25));
    }
    check(dual_top() == &slots[dual_high].thread);
    waitq_unlock(dual_safe);
    identity();
}

static void dual_removed(thread_t t)
{
    waitq_lock(dual_safe);
    check(t->state == TH_RUN && waitq_is_null(t->waitq));
    bool changed = turnstile_recompute_priority_locked(&port_ts);
    unsigned removed_id = pair_timeout ? pair_timeout : dual_high;
    if (dual_top()) {
        check(t == &slots[removed_id].thread && dual_top() == &slots[3-removed_id].thread);
        unsigned remaining = removed_id == dual_high ? 20 : 25;
        check(changed == (remaining == 20) && port_ts.ts_priority == remaining);
        if (changed) dual_propagate();
        check(owner->user_promotion_basepri == remaining && owner->sched_pri == remaining);
        check(thread_get_inheritor_turnstile_base_priority(owner) == remaining);
    } else {
        check(changed && t == &slots[3-removed_id].thread && port_ts.ts_priority == 0);
        check(!thread_remove_turnstile_promotion(owner,&port_ts));
        check(priority_queue_empty(&owner->base_inheritor_queue));
        check(!owner->user_promotion_basepri && owner->sched_pri == 10);
        port_ts.ts_inheritor = NULL;
        port_ts.ts_inheritor_flags = TURNSTILE_UPDATE_FLAGS_NONE;
        owner = NULL;
    }
    waitq_unlock(dual_safe);
    identity();
}

// Shared boundaries for both two-sender experiments.
static void pair_wait(struct waitq *safe, thread_t t)
{
    uint64_t deadline = 0;
    if (active == pair_timeout) {
        deadline = ipc_clock.deadline;
        check(deadline-started_at == rate/250 && rate%1000 == 0);
        t->wait_timer = &alarm_call;
        timer_call_setup(&alarm_call,thread_timer_expire,t);
    }
    check(waitq_assert_wait64_leeway(safe,IPC_MQUEUE_FULL,THREAD_ABORTSAFE,
        TIMEOUT_URGENCY_USER_NORMAL,deadline,TIMEOUT_NO_LEEWAY) == THREAD_WAITING);
}

static void pair_send(thread_t self, unsigned ticket, port_callback_t callback)
{
    if (active == 1) {
        if (!blocked && pair_timeout) init_timer_queue();
        ipc_clock = (struct port_clock){ .now = port_now, .ticks_per_ms = rate/1000,
                                        .expire = pair_timeout };
    }
    ipc_call(active,true,ticket,false,callback,&ipc_clock);
    identity();
    check(self->sched_pri == self->base_pri && !(self->sched_flags & TH_SFLAG_WAITQ_PROMOTED));
    self->state = TH_WAIT; // park until A has audited and closed the port
}

static void pair_expire(void)
{
    check(local_cpu->rtclock_timer.queue.count == 1 && local_cpu->rtcPop == ipc_clock.deadline);
    check(mach_absolute_time() < local_cpu->rtcPop);
    ipc_wait_irq();
    check(!ml_get_interrupts_enabled() && expirations == blocked/2 && ipc_eois == expirations);
    check(local_cpu->cpu_stat.timer_cnt == expirations && !local_cpu->rtclock_timer.queue.count);
    check(local_cpu->rtclock_timer.deadline == EndOfAllTime && !alarm_call.tc_queue);
}

static thread_t pair_block(thread_t self)
{
    check(self->state == (TH_RUN|TH_WAIT));
    check(self->wait_event == IPC_MQUEUE_FULL && self->wait_result == THREAD_WAITING);
    check(self->block_hint == kThreadWaitPortSend && self->at_safe_point);
    self->state = TH_WAIT;
    ++blocked;
    thread_t next = sched_traditional_choose_thread(&test_proc,NOPRI,AST_NONE);
    check(next == &slots[active == 1 ? 2 : 0].thread);
    thread_t last = Switch_context(self,NULL,publish_switch(self,next,0));
    identity();
    audit_ready();
    check(self == current_thread() && last == previous && self->state == TH_RUN);
    check(waitq_wait_possible(self) && !self->block_hint && !self->pending_block_hint);
    if (active == pair_timeout) {
        check(self->wait_result == THREAD_TIMED_OUT && self->sched_pri == self->base_pri);
        check_disarmed(self);
        self->wait_timer = NULL;
    } else {
        check(self->wait_result == THREAD_AWAKENED && self->sched_pri == MINPRI_WAITQ);
    }
    probe_stack(slots[active].area,(uintptr_t)__builtin_frame_address(0));
    ++pair_resumes;
    return self;
}

static void resume_for_exit(thread_t self)
{
    for (unsigned i=1;i<=2;i++) {
        thread_t t = &slots[i].thread;
        check(t->state == TH_WAIT && waitq_wait_possible(t));
        t->base_pri = t->sched_pri = i == 1 ? MAXPRI_KERNEL : BASEPRI_KERNEL;
        t->state = TH_RUN;
        make_ready(t);
    }
    make_ready(self);
}

static thread_t dual_event(enum port_action op, struct waitq *q, thread_t t)
{
    balanced();
    check(q && waitq_type(q) == WQT_PORT && !in_port_lock);
    struct turnstile **slot = port_send_turnstile_address(ip_from_waitq(q));
    thread_t self = current_thread();
    if (op == PORT_PREPARE) {
        check(active == attached+1 && !q->waitq_ts && !owner);
        if (!attached) {
            check(!reserved && !wait_port && !*slot);
            port_event(op,q,t);
            dual_safe = &port_ts.ts_waitq;
        }
        check(q == wait_port && *slot == &port_ts);
        ++attached;
        return NULL;
    }
    if (op == PORT_CLEAR) {
        check(active && !owner && self == t && reserved && (attached ? wait_port == q : !wait_port));
        check(t->sched_pri == MINPRI_WAITQ && (t->sched_flags & TH_SFLAG_WAITQ_PROMOTED));
        in_port_lock = true;
        wait_port = q;
        waitq_clear_promotion_locked(q,t);
        if (!attached) wait_port = NULL;
        in_port_lock = false;
        check(t->sched_pri == t->base_pri && !(t->sched_flags & TH_SFLAG_WAITQ_PROMOTED));
        --reserved;
        return NULL;
    }
    check(q == wait_port && *slot == &port_ts);
    if (op == PORT_BLOCK) {
        check(active == attached);
        return pair_block(self);
    }
    in_port_lock = true;
    thread_t result = NULL;
    if (op == PORT_WAIT) {
        check(active == attached && self == t && !t->wait_timer);
        pair_wait(dual_safe,t);
        check(dual_top() == &slots[1].thread && port_ts.ts_priority == MAXPRI_KERNEL);
    } else if (op == PORT_SPACE) {
        check(!active && attached == 2 && owner && dual_top());
        result = dual_top();
        check(result == &slots[reserved ? 3-dual_first() : dual_first()].thread);
        check(waitq_wakeup64_one(dual_safe,IPC_MQUEUE_FULL,THREAD_AWAKENED,WAITQ_PROMOTE_PRIORITY) == KERN_SUCCESS);
        check(result->wait_result == THREAD_AWAKENED && result->sched_pri == MINPRI_WAITQ);
        dual_removed(result);
        ++reserved;
    } else {
        check(op == PORT_FINISH && active && attached && !owner && !dual_top());
        if (!--attached) {
            *slot = NULL;
            dual_safe = NULL;
            wait_port = NULL;
        }
    }
    in_port_lock = false;
    return result;
}

static void dual_dispatch(thread_t self)
{
    unsigned step = pair_step();
    const unsigned ticket = DUAL_SEND_COUNT;
    if (step == 1 || step == 2) {
        pair_send(self,ticket,dual_event);
    } else if (step == 3) {
        dual_attach();
        if (pair_timeout) {
            pair_expire();
            dual_removed(&slots[pair_timeout].thread);
        }
        ipc_call(0,true,ticket,false,dual_event,&ipc_clock);
        check(!owner && READY_QUEUE.count == 2 && reserved == (pair_timeout ? 1 : 2));
        make_ready(self);
    } else {
        check(step == 6 && !active && !attached && !reserved && !wait_port);
        ipc_call(3,true,ticket,false,dual_event,&ipc_clock);
        resume_for_exit(self);
    }
}

static void dual_report(void)
{
    check(pair_resumes == 16 && blocked == 16 && awakened == 32 && probe_samples == 48);
    check(!attached && !reserved && !owner && !dual_safe && !wait_port && !serviced);
    check(expirations == (pair_timeout ? 8 : 0));
    check(ipc_irqs == (arrival_irq() ? 8 : expirations) && ipc_eois == ipc_irqs);
    check(pair_boosts == 16-expirations && pair_restores == pair_boosts);
    if (!chain_mode) check(owner_updates == (pair_timeout && pair_timeout != dual_high ? 24 : 32));
    balanced();
}
