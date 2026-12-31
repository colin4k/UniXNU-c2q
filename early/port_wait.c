// Single receiver. The port is locked by the caller during waitq operations.
// No turnstile donation or priority propagation beyond this private heap.
static thread_t port_event(enum port_action op, struct waitq *q, thread_t t)
{
    check(blocking_ipc() && q && waitq_valid(q) && waitq_type(q)==WQT_PORT);
    check(!in_port_lock && !locked_waiter && !channel_lock && !ml_get_interrupts_enabled());
    struct waitq *safe = &receiver_ts.ts_waitq;
    thread_t b = &slots[1].thread, c = &slots[2].thread;
    if (op == PORT_PREPARE) {
        check(!receiver_port && !q->waitq_ts && current_thread()==b && !wait_preempt);
        receiver_port = q;
        __builtin_memset(&receiver_ts,0,sizeof(receiver_ts));
        union turnstile_type_gencount type = { .ts_type = TURNSTILE_SYNC_IPC };
        os_atomic_store(&receiver_ts.ts_type_gencount,type.value,relaxed);
        priority_queue_init(&receiver_ts.ts_inheritor_queue);
        waitq_init(safe,WQT_TURNSTILE,SYNC_POLICY_REVERSED);
        q->waitq_ts = &receiver_ts;
        return NULL;
    }
    check(q == receiver_port && q->waitq_ts == &receiver_ts);
    if (op == PORT_BLOCK) {
        balanced();
        check(current_thread()==b && b->state==(TH_WAIT|TH_UNINT|TH_RUN));
        check(waitq_same(b->waitq,q) && b->wait_result==THREAD_WAITING);
        check(receiver_ts.ts_priority==b->base_pri && !priority_queue_empty(&safe->waitq_prio_queue));
        check(b->block_hint==kThreadWaitPortReceive && !b->pending_block_hint);
        b->state &= ~TH_RUN;
        ++blocked;
        thread_t next = sched_traditional_choose_thread(&test_proc,NOPRI,AST_NONE);
        check(next==c);
        // Resume on B's original stack inside ipc_mqueue_receive.
        thread_t last = Switch_context(b,NULL,publish_switch(b,next,0));
        identity();
        audit_ready();
        balanced();
        check(last==c && previous==c && current_thread()==b && switches%5==3);
        check(b->state==TH_RUN && b->wait_result==THREAD_AWAKENED && waitq_wait_possible(b));
        check(!b->block_hint && !b->pending_block_hint);
        probe_stack(slots[1].area,(uintptr_t)__builtin_frame_address(0));
        ++visits[1];
        return b;
    }
    in_port_lock = true;
    thread_t result = NULL;
    if (op == PORT_WAIT) {
        check(t==b && t==current_thread() && !wait_preempt);
        check(waitq_assert_wait64_locked(q,NO_EVENT64,THREAD_UNINT,TIMEOUT_URGENCY_USER_NORMAL,
                                         0,TIMEOUT_NO_LEEWAY,t)==THREAD_WAITING);
    } else if (op == PORT_FIND) {
        check(current_thread()==c && !wait_preempt);
        result = waitq_wakeup64_identify_locked(q,NO_EVENT64,THREAD_AWAKENED,WAITQ_KEEP_LOCKED);
        check(priority_queue_empty(&safe->waitq_prio_queue));
        if (result) check(result==b && wait_preempt && waitq_is_null(b->waitq));
        else check(!wait_preempt && b->state==TH_RUN);
    } else if (op == PORT_RESUME) {
        check(current_thread()==c && t==b && wait_preempt);
        waitq_resume_identified_thread(q,b,THREAD_AWAKENED,WAITQ_WAKEUP_DEFAULT);
        check(!wait_preempt && b->__runq.runq==&test_proc && run_queue_peek(&READY_QUEUE)==b);
    } else {
        check(op==PORT_FINISH && current_thread()==b && !wait_preempt);
        check(priority_queue_empty(&safe->waitq_prio_queue) && !receiver_ts.ts_inheritor);
        check(!turnstile_recompute_priority_locked(&receiver_ts) && !receiver_ts.ts_priority);
        q->waitq_ts = NULL;
        receiver_port = NULL;
    }
    in_port_lock = false;
    return result;
}
