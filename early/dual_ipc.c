// B fills the port. B and C then suspend in separate send_locked frames.
static void dual_send(ipc_space_t s, mach_port_name_t name, port_callback_t callback, unsigned id)
{
    const unsigned limit = MACH_PORT_QLIMIT_DEFAULT;
    thread_t t = current_thread();
    __typeof__(t->saved) saved = t->saved;
    if (id == 1) {
        task_check(!dual && !bridge && !sending && !sleeper && !detached);
        task_check(ipc_time && ipc_time->expire <= 2);
        dual = true;
        check_queue(0,0);
        for (unsigned i=0;i<limit;i++) {
            task_check(post_one(s,name,i,false) == MACH_MSG_SUCCESS);
            check_queue(0,i+1);
        }
        bridge = callback;
        sending = true;
    } else {
        task_check(dual && bridge == callback && senders[1]->state == TH_WAIT);
        audit_queue(0,limit,1,0,true);
    }
    task_check(!senders[id]);
    senders[id] = t;
    mach_msg_return_t mr = post_one(s,name,limit+id-1,true);
    task_check(!sleeper && !detached && bridge == callback);
    if (id == ipc_time->expire) {
        task_check(mr == MACH_SEND_TIMED_OUT && t->wait_result == THREAD_TIMED_OUT);
        ipc_port_release_send(&endpoint);
    } else {
        task_check(mr == MACH_MSG_SUCCESS && t->wait_result == THREAD_AWAKENED);
        task_check(completed_sends < wake_count && wake_ids[completed_sends] == id);
        ++completed_sends;
    }
    t->saved = saved;
}

static void dual_read(ipc_space_t s, mach_port_name_t name, port_callback_t callback, bool drain)
{
    const unsigned limit = MACH_PORT_QLIMIT_DEFAULT, spaces = ipc_time->expire ? 1 : 2;
    thread_t t = current_thread();
    // A is outside the kernel task. Supply only the task accounting context
    // for the nonblocking receives and restore it before leaving this call.
    struct thread_ro accounting = { .tro_task = kernel_task, .tro_owner = t };
    task_check(!t->t_tro && dual && bridge == callback && !sleeper && !detached);
    t->t_tro = &accounting;
    __typeof__(t->saved) saved = t->saved;
    if (!drain) {
        task_check(port_send_turnstile(&endpoint) && !wake_count && !completed_waits);
        audit_queue(0,limit,2,0,true);
    } else {
        task_check(!port_send_turnstile(&endpoint) && completed_waits == 2 && wake_count == spaces);
        task_check(completed_sends == spaces && woken+timeouts == sleeps);
        task_check(endpoint.ip_srights == limit+1 && endpoint.ip_messages.imq_msgcount == limit);
    }
    for (unsigned i=drain ? spaces : 0; i<(drain ? limit+spaces : spaces); i++) {
        receive_one(s,name,t,RECEIVE_BYTES,false);
        task_check(t->ith_state == MACH_MSG_SUCCESS);
        consume_packet(t,i,limit);
        ++delivered;
        if (!drain) {
            task_check(wake_count == i+1);
            audit_queue(i+1,limit-i-1,2,i+1,true);
            task_check(post_one(s,name,i,false) == MACH_SEND_TIMED_OUT);
            ipc_port_release_send(&endpoint);
            ++full_timeouts;
        }
    }
    if (drain) {
        audit_queue(limit+spaces,0,0,0,true);
        senders[1] = senders[2] = NULL;
        wake_count = completed_waits = completed_sends = 0;
        bridge = NULL;
        sending = dual = false;
    }
    t->saved = saved;
    t->t_tro = NULL;
}
