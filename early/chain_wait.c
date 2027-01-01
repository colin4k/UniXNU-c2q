// B waits for C on P1. C waits for A on P2. The two send turnstiles stay
// attached to distinct ports, even when a timeout breaks the dependency.
static struct waitq *chain_ports[3];
static unsigned chain_priority, chain_remaining, chain_detaches, chain_hops;
static unsigned chain_samples;

static boolean_t chain_policy(thread_t t)
{
    check(locked_waiter == t && !applying_chain_policy);
    check(t == &slots[0].thread || t == &slots[2].thread);
    int base = t == &slots[0].thread ? 10 : 16;
    int before = t->base_pri;
    int push = thread_get_inheritor_turnstile_base_priority(t);
    t->user_promotion_basepri = MIN(push,MAXPRI_USER);
    t->base_pri = MAX(base,t->user_promotion_basepri);
    // Control: keep both XNU heaps intact but ignore the boost on A only.
    if (chain_mode == CHAIN_MASKED && t == &slots[0].thread) t->base_pri = base;
    applying_chain_policy = true;
    thread_recompute_sched_pri(t,SETPRI_DEFAULT);
    applying_chain_policy = false;
    return before != t->base_pri && thread_get_waiting_turnstile(t) != NULL;
}

// Follow the thread's actual waitq. Drop the first turnstile lock before
// acquiring the second. This bounded harness permits at most two edges.
static void chain_propagate(thread_t source)
{
    for (unsigned hop=0; ;hop++) {
        check(hop < 2 && !channel_lock);
        lock_waiter(source);
        struct turnstile *ts = thread_get_waiting_turnstile(source);
        check(ts && ts == (source == &slots[1].thread ? &port_ts : &relay_ts));
        unlock_waiter(source);
        waitq_lock(&ts->ts_waitq);
        lock_waiter(source);
        check(source->state == TH_WAIT && thread_get_waiting_turnstile(source) == ts);
        check(turnstile_need_thread_promotion_update(ts,source));
        bool changed = turnstile_update_thread_promotion_locked(ts,source);
        check(!turnstile_need_thread_promotion_update(ts,source));
        unlock_waiter(source);
        check(changed && ts->ts_inheritor_flags == TURNSTILE_INHERITOR_THREAD);
        thread_t recipient = ts->ts_inheritor;
        check(recipient == &slots[ts == &port_ts ? 2 : 0].thread);
        lock_waiter(recipient);
        bool more = thread_update_turnstile_promotion_locked(recipient,ts);
        unlock_waiter(recipient);
        waitq_unlock(&ts->ts_waitq);
        ++chain_hops;
        if (!more) break;
        source = recipient;
    }
}

static void chain_attach(struct turnstile *ts, thread_t recipient)
{
    waitq_lock(&ts->ts_waitq);
    check(!ts->ts_inheritor && priority_queue_empty(&recipient->base_inheritor_queue));
    ts->ts_inheritor = recipient;
    ts->ts_inheritor_flags = TURNSTILE_INHERITOR_THREAD;
    bool more = thread_add_turnstile_promotion(recipient,ts);
    waitq_unlock(&ts->ts_waitq);
    if (more) chain_propagate(recipient);
}

static void chain_check(int leaf, int middle)
{
    thread_t a = &slots[0].thread, c = &slots[2].thread;
    check(!active && port_ts.ts_priority == leaf && relay_ts.ts_priority == middle);
    check(c->user_promotion_basepri == leaf && c->base_pri == middle && c->sched_pri == middle);
    int effective = chain_mode == CHAIN_MASKED ? 10 : middle;
    check(a->user_promotion_basepri == middle && a->base_pri == effective && a->sched_pri == effective);
    check(thread_get_inheritor_turnstile_base_priority(c) == leaf);
    check(thread_get_inheritor_turnstile_base_priority(a) == middle);
    identity();
}

static void chain_start(void)
{
    check(!active && !READY_QUEUE.count && chain_ports[1] && chain_ports[2] && !wait_port);
    check(chain_ports[1] != chain_ports[2] && !reserved);
    thread_t a = current_thread(), b = &slots[1].thread, c = &slots[2].thread;
    check(a->sched_pri == 10 && b->state == TH_WAIT && c->state == TH_WAIT);
    // Workers enter in their original creation order. Set the test base
    // priorities only after both workers are off the run queue.
    for (unsigned i=1;i<=2;i++) {
        thread_t t = &slots[i].thread;
        struct turnstile *ts = i == 1 ? &port_ts : &relay_ts;
        waitq_lock(&ts->ts_waitq);
        lock_waiter(t);
        check(thread_get_waiting_turnstile(t) == ts && !ts->ts_inheritor);
        t->sched_pri = t->base_pri = i == 1 ? 25 : 16;
        check(!turnstile_update_thread_promotion_locked(ts,t) && ts->ts_priority == t->base_pri);
        unlock_waiter(t);
        waitq_unlock(&ts->ts_waitq);
    }
    chain_attach(&relay_ts,a);
    check(a->sched_pri == (chain_mode == CHAIN_MASKED ? 10 : 16));
    chain_attach(&port_ts,c);
    chain_check(25,25);
    if (chain_mode == CHAIN_REKEY || chain_mode == CHAIN_DROP || chain_mode == CHAIN_RESTORE) {
        lock_waiter(b);
        b->sched_pri = b->base_pri = 12;
        unlock_waiter(b);
        chain_propagate(b);
        chain_check(12,16); // C's own base limits the downward change
    }
    if (chain_mode == CHAIN_REKEY || chain_mode == CHAIN_RESTORE) {
        lock_waiter(b);
        b->sched_pri = b->base_pri = 29;
        unlock_waiter(b);
        chain_propagate(b);
        chain_check(29,29);
    }
    if (!chain_priority) chain_priority = c->sched_pri;
    check(c->sched_pri == chain_priority);
}

static void chain_detach(unsigned id)
{
    struct turnstile *ts = id == 1 ? &port_ts : &relay_ts;
    thread_t recipient = &slots[id == 1 ? 2 : 0].thread;
    check(slots[id].thread.state == TH_RUN && waitq_is_null(slots[id].thread.waitq));
    waitq_lock(&ts->ts_waitq);
    check(ts->ts_inheritor == recipient && priority_queue_empty(&ts->ts_waitq.waitq_prio_queue));
    check(turnstile_recompute_priority_locked(ts) && !ts->ts_priority);
    bool more = thread_remove_turnstile_promotion(recipient,ts);
    ts->ts_inheritor = NULL;
    ts->ts_inheritor_flags = TURNSTILE_UPDATE_FLAGS_NONE;
    waitq_unlock(&ts->ts_waitq);
    check(!recipient->user_promotion_basepri && priority_queue_empty(&recipient->base_inheritor_queue));
    if (more) chain_propagate(recipient);
    thread_t a = &slots[0].thread, c = &slots[2].thread;
    if (!(chain_detaches++ % 2)) {
        check(id == (pair_timeout == 1 ? 1 : 2) && more == (id == 1));
        if (id == 1) {
            check(c->base_pri == 16 && a->sched_pri == 16 && relay_ts.ts_priority == 16);
        } else {
            check(a->sched_pri == 10 && c->base_pri == chain_priority && port_ts.ts_priority == (chain_mode == CHAIN_DROP ? 12 : chain_priority));
        }
        unsigned observed = 100*c->base_pri + a->base_pri;
        if (!chain_remaining) chain_remaining = observed;
        check(observed == chain_remaining);
    } else {
        check(!more && c->base_pri == 16 && a->base_pri == 10);
        check(!relay_ts.ts_inheritor && !port_ts.ts_inheritor);
    }
    identity();
}

static thread_t chain_event(enum port_action op, struct waitq *q, thread_t t)
{
    balanced();
    check(q && waitq_type(q) == WQT_PORT && waitq_valid(q) && !in_port_lock && !wait_port);
    unsigned id = op == PORT_SPACE ? (active == 0 ? 2 : 1) : active;
    check(id == 1 || id == 2);
    thread_t sender = &slots[id].thread;
    struct turnstile *ts = id == 1 ? &port_ts : &relay_ts;
    struct turnstile **slot = port_send_turnstile_address(ip_from_waitq(q));
    struct waitq *safe = &ts->ts_waitq;
    if (op == PORT_PREPARE) {
        check(!chain_ports[id] && !*slot && !q->waitq_ts);
        chain_ports[id] = q;
        __builtin_memset(ts,0,sizeof(*ts));
        union turnstile_type_gencount type = { .ts_type = TURNSTILE_SYNC_IPC };
        os_atomic_store(&ts->ts_type_gencount,type.value,relaxed);
        priority_queue_init(&ts->ts_inheritor_queue);
        waitq_init(safe,WQT_TURNSTILE,SYNC_POLICY_REVERSED);
        *slot = ts;
        return NULL;
    }
    check(q == chain_ports[id]);
    if (op == PORT_CLEAR) {
        check(!*slot && reserved == id && sender == t && t->sched_pri == MINPRI_WAITQ);
        wait_port = q;
        in_port_lock = true;
        waitq_clear_promotion_locked(q,t);
        in_port_lock = false;
        wait_port = NULL;
        check(t->sched_pri == t->base_pri && !(t->sched_flags & TH_SFLAG_WAITQ_PROMOTED));
        reserved = 0;
        chain_ports[id] = NULL;
        return NULL;
    }
    check(*slot == ts);
    if (op == PORT_BLOCK) return pair_block(sender);
    in_port_lock = true;
    thread_t result = NULL;
    if (op == PORT_WAIT) {
        check(sender == t && current_thread() == t && !t->wait_timer);
        pair_wait(safe,t);
        check(waitq_same(t->waitq,safe) && ts->ts_priority == t->base_pri);
    } else if (op == PORT_SPACE) {
        check(id != pair_timeout && !reserved && ts->ts_inheritor == current_thread());
        check(waitq_wakeup64_one(safe,IPC_MQUEUE_FULL,THREAD_AWAKENED,WAITQ_PROMOTE_PRIORITY) == KERN_SUCCESS);
        check(sender->wait_result == THREAD_AWAKENED && sender->sched_pri == MINPRI_WAITQ);
        chain_detach(id);
        result = sender;
        reserved = id;
    } else {
        check(op == PORT_FINISH && !ts->ts_inheritor && !ts->ts_priority);
        check(priority_queue_empty(&safe->waitq_prio_queue));
        *slot = NULL;
        if (id == pair_timeout) chain_ports[id] = NULL;
    }
    in_port_lock = false;
    return result;
}

static void chain_dispatch(thread_t self)
{
    unsigned step = pair_step();
    if (step == 1 || step == 2) {
        pair_send(self,CHAIN_SEND_COUNT,chain_event);
    } else if (step == 3) {
        chain_start();
        if (contention()) contend();
        if (pair_timeout) {
            pair_expire();
            chain_detach(pair_timeout);
        }
        ipc_call(0,true,CHAIN_SEND_COUNT,false,chain_event,&ipc_clock);
        check(run_queue_peek(&READY_QUEUE) == &slots[2].thread && self->sched_pri == 10);
        make_ready(self);
    } else {
        check(step == 6 && !active && !reserved && !chain_ports[1] && !chain_ports[2]);
        check(slots[2].thread.sched_pri == 16 && self->sched_pri == 10);
        if (contention()) contention_finish();
        ipc_call(3,true,CHAIN_SEND_COUNT,false,chain_event,&ipc_clock);
        ++chain_samples;
        resume_for_exit(self);
    }
}

static void chain_report(uint64_t *report)
{
    check(chain_samples == 8 && chain_detaches == 16);
    unsigned hops = chain_mode == CHAIN_REKEY || chain_mode == CHAIN_RESTORE ? 40 :
                    chain_mode == CHAIN_DROP ? 24 : pair_timeout == 1 ? 16 : 8;
    check(chain_hops == hops);
    check(report[0] == pair_boosts && report[1] == 16 && report[2] == expirations);
    results[18] = chain_priority;
    results[19] = chain_remaining;
    if (contention()) contention_report();
}
