static struct port_clock ipc_clock;
static void arm_ipc_timer(thread_t);
static void check_ipc_heap(thread_t);
int ipc_mqueue_full; // XNU uses the address as its queue-space wait event.

// One blocked sender or receiver. The port is locked by the caller during waitq operations.
// No turnstile donation or priority propagation beyond this private heap.
static thread_t port_event(enum port_action op, struct waitq *q, thread_t t)
{
    check(blocking_ipc() && q && waitq_valid(q) && waitq_type(q)==WQT_PORT);
    check(!in_port_lock && !locked_waiter && !channel_lock && !ml_get_interrupts_enabled());
    struct waitq *safe = &port_ts.ts_waitq;
    thread_t b = &slots[1].thread, c = &slots[2].thread;
    bool send = sending_ipc();
    struct turnstile **slot = send ? port_send_turnstile_address(ip_from_waitq(q)) : &q->waitq_ts;
    if (op == PORT_CLEAR) {
        check(send && !wait_port && !*slot && t==b && current_thread()==b);
        check(b->sched_flags & TH_SFLAG_WAITQ_PROMOTED);
        in_port_lock = true;
        wait_port = q;
        waitq_clear_promotion_locked(q,b);
        wait_port = NULL;
        in_port_lock = false;
        check(!(b->sched_flags & TH_SFLAG_WAITQ_PROMOTED));
        return NULL;
    }
    if (op == PORT_PREPARE) {
        check(!wait_port && !*slot && !q->waitq_ts && current_thread()==b && !wait_preempt);
        wait_port = q;
        __builtin_memset(&port_ts,0,sizeof(port_ts));
        union turnstile_type_gencount type = { .ts_type = TURNSTILE_SYNC_IPC };
        os_atomic_store(&port_ts.ts_type_gencount,type.value,relaxed);
        priority_queue_init(&port_ts.ts_inheritor_queue);
        waitq_init(safe,WQT_TURNSTILE,SYNC_POLICY_REVERSED);
        *slot = &port_ts;
        return NULL;
    }
    check(q == wait_port && *slot == &port_ts);
    if (op == PORT_BLOCK) {
        balanced();
        check(current_thread()==b && b->state==(port_wait_state()|TH_RUN));
        check(waitq_same(b->waitq,(send ? safe : q)) && b->wait_result==THREAD_WAITING);
        check(port_ts.ts_priority==b->base_pri && !priority_queue_empty(&safe->waitq_prio_queue));
        check(b->block_hint==(send ? kThreadWaitPortSend : kThreadWaitPortReceive) && !b->pending_block_hint);
        check(b->at_safe_point==send && b->wait_event==(send ? IPC_MQUEUE_FULL : NO_EVENT64));
        if (timed_ipc()) check_ipc_heap(b);
        b->state &= ~TH_RUN;
        ++blocked;
        thread_t next = sched_traditional_choose_thread(&test_proc,NOPRI,AST_NONE);
        check(next==c);
        // Resume on B's saved stack inside the Mach IPC call.
        thread_t last = Switch_context(b,NULL,publish_switch(b,next,0));
        identity();
        audit_ready();
        balanced();
        check(last==c && previous==c && current_thread()==b && switches%5==3);
        check(b->state==TH_RUN && waitq_wait_possible(b));
        check(b->wait_result==(port_expires() ? THREAD_TIMED_OUT : THREAD_AWAKENED));
        if (timed_ipc()) {
            check_disarmed(b);
            b->wait_timer = NULL;
        }
        check(!b->block_hint && !b->pending_block_hint);
        probe_stack(slots[1].area,(uintptr_t)__builtin_frame_address(0));
        ++visits[1];
        return b;
    }
    in_port_lock = true;
    thread_t result = NULL;
    if (op == PORT_WAIT) {
        check(t==b && t==current_thread() && !wait_preempt);
        if (timed_ipc()) arm_ipc_timer(t);
        uint64_t deadline = timed_ipc() ? ipc_clock.deadline : 0;
        if (send) {
            check(waitq_assert_wait64_leeway(safe,IPC_MQUEUE_FULL,THREAD_ABORTSAFE,
                TIMEOUT_URGENCY_USER_NORMAL,deadline,TIMEOUT_NO_LEEWAY)==THREAD_WAITING);
        } else {
            check(waitq_assert_wait64_locked(q,NO_EVENT64,THREAD_UNINT,TIMEOUT_URGENCY_USER_NORMAL,
                                             deadline,TIMEOUT_NO_LEEWAY,t)==THREAD_WAITING);
        }
    } else if (op == PORT_SPACE) {
        check(send && current_thread()==c && !wait_preempt);
        kern_return_t kr = waitq_wakeup64_one(safe,IPC_MQUEUE_FULL,THREAD_AWAKENED,WAITQ_PROMOTE_PRIORITY);
        check(kr==KERN_SUCCESS || kr==KERN_NOT_WAITING);
        check(!wait_preempt && b->__runq.runq==&test_proc && run_queue_peek(&READY_QUEUE)==b);
        check(priority_queue_empty(&safe->waitq_prio_queue) && b->state==TH_RUN);
        if (kr==KERN_SUCCESS) result = b;
    } else if (op == PORT_FIND) {
        check(!send && current_thread()==c && !wait_preempt);
        result = waitq_wakeup64_identify_locked(q,NO_EVENT64,THREAD_AWAKENED,WAITQ_KEEP_LOCKED);
        check(priority_queue_empty(&safe->waitq_prio_queue));
        if (result) check(result==b && wait_preempt && waitq_is_null(b->waitq));
        else check(!wait_preempt && b->state==TH_RUN);
    } else if (op == PORT_RESUME) {
        check(!send && current_thread()==c && t==b && wait_preempt);
        waitq_resume_identified_thread(q,b,THREAD_AWAKENED,WAITQ_WAKEUP_DEFAULT);
        check(!wait_preempt && b->__runq.runq==&test_proc && run_queue_peek(&READY_QUEUE)==b);
    } else {
        check(op==PORT_FINISH && current_thread()==b && !wait_preempt);
        check(priority_queue_empty(&safe->waitq_prio_queue) && !port_ts.ts_inheritor);
        check(!turnstile_recompute_priority_locked(&port_ts) && !port_ts.ts_priority);
        *slot = NULL;
        wait_port = NULL;
    }
    in_port_lock = false;
    return result;
}
