// Two live ports in one XNU IPC space. Both sends retain their port and
// packet across Switch_context. No port or space lock crosses a switch.
static mach_port_name_t stale_names[2];

static void chain_open(ipc_space_t s)
{
    const unsigned limit = MACH_PORT_QLIMIT_DEFAULT;
    for (unsigned i=0;i<2;i++) {
        select_endpoint(i);
        ipc_port_t p = IP_NULL;
        task_check(!port_live && !live_name && !in_flight[i]);
        task_check(ipc_port_alloc(s,IPC_PORT_INIT_MAKE_SEND_RIGHT,&live_name,&p) == KERN_SUCCESS);
        task_check(p == &endpoint && p->ip_receiver_name == live_name && ip_in_space(p,s));
        task_check(ip_active(p) && p->ip_srights == 1 && p->ip_messages.imq_qlimit == limit);
        ip_mq_unlock(p);
        check_table(s);
        for (unsigned n=0;n<limit;n++) {
            task_check(post_one(s,live_name,n,false) == MACH_MSG_SUCCESS);
            check_queue(0,n+1);
        }
    }
    task_check(names[0] != names[1] && live_ports[0] && live_ports[1]);
    if (chain_rounds) {
        // XNU may lock the new object in a reused table slot before
        // rejecting the stale generation. Follow the slot, not allocation order.
        for (unsigned i=0;i<2;i++) {
            unsigned old = MACH_PORT_INDEX(stale_names[i]);
            select_endpoint(old == MACH_PORT_INDEX(names[0]) ? 0 : 1);
            task_check(old == MACH_PORT_INDEX(live_name) && stale_names[i] != live_name);
            check_stale(s,stale_names[i]);
        }
    }
}

static void chain_receive(ipc_space_t s, unsigned sender)
{
    const unsigned limit = MACH_PORT_QLIMIT_DEFAULT;
    select_endpoint(sender-1);
    thread_t t = current_thread();
    task_check(sender == 1 ? t == senders[2] : t->thread_id == 0xa1);
    task_check(port_send_turnstile(&endpoint) && senders[sender] != t);
    audit_queue(0,limit,1,0,true);
    if (ipc_time->expire == sender) {
        task_check(senders[sender]->wait_result == THREAD_TIMED_OUT);
        return;
    }
    task_check(senders[sender]->state == TH_WAIT);
    receive_one(s,live_name,t,RECEIVE_BYTES,false);
    task_check(t->ith_state == MACH_MSG_SUCCESS);
    consume_packet(t,0,limit);
    ++delivered;
    audit_queue(1,limit-1,1,1,true);
    task_check(senders[sender]->wait_result == THREAD_AWAKENED);
}

static void chain_close(ipc_space_t s, thread_t t)
{
    const unsigned limit = MACH_PORT_QLIMIT_DEFAULT;
    task_check(completed_waits == 2 && woken+timeouts == sleeps && !sleeper && !detached);
    sending = false;
    bridge = NULL;
    // Drain both ports before advancing the packet generation on destroy.
    for (unsigned i=0;i<2;i++) {
        select_endpoint(i);
        unsigned first = ipc_time->expire == i+1 ? 0 : 1;
        task_check(!port_send_turnstile(&endpoint));
        audit_queue(first,limit,0,0,true);
        for (unsigned n=first;n<limit+first;n++) {
            receive_one(s,live_name,t,RECEIVE_BYTES,false);
            task_check(t->ith_state == MACH_MSG_SUCCESS);
            consume_packet(t,n,limit+first);
            ++delivered;
        }
        audit_queue(limit+first,0,0,0,true);
    }
    for (unsigned i=0;i<2;i++) {
        select_endpoint(i);
        ipc_entry_t entry;
        task_check(ipc_right_lookup_write(s,live_name,&entry) == KERN_SUCCESS);
        task_check(entry->ie_object == ip_to_object(&endpoint) && IE_BITS_UREFS(entry->ie_bits) == 1);
        task_check(IE_BITS_TYPE(entry->ie_bits) == MACH_PORT_TYPE_SEND_RECEIVE);
        task_check(ipc_right_destroy(s,live_name,entry,true,0) == KERN_SUCCESS);
        task_check(!port_live && no_senders == destroyed);
        stale_names[i] = live_name;
        live_name = MACH_PORT_NULL;
        check_stale(s,stale_names[i]);
        check_table(s);
    }
    select_endpoint(0);
    ++chain_rounds;
    chained = false;
    ipc_time = NULL;
    completed_waits = 0;
    senders[1] = senders[2] = NULL;
}

static void chain_ipc(unsigned id, port_callback_t callback, struct port_clock *clock)
{
    thread_t t = current_thread();
    ipc_space_t s = kernel_task->itk_space;
    __typeof__(t->saved) saved = t->saved;
    if (id == 1) {
        task_check(s->is_task == kernel_task && is_active(s));
        task_check(!chained && !sending && !bridge && !ipc_time && !clock->deadline && clock->expire <= 2);
        chained = true;
        ipc_time = clock;
        chain_open(s);
        bridge = callback;
        sending = true;
    }
    task_check(chained && sending && bridge == callback && clock == ipc_time && !port_locked);
    if (id == 1 || id == 2) {
        task_check(t->t_tro->tro_task == kernel_task);
        task_check(!senders[id] && t->thread_id == 100+2*chain_rounds+id && t->active);
        senders[id] = t;
        select_endpoint(id-1);
        mach_msg_return_t mr = post_one(s,live_name,MACH_PORT_QLIMIT_DEFAULT,true);
        task_check(endpoint_index == id-1 && !port_send_turnstile(&endpoint));
        if (clock->expire == id) {
            task_check(mr == MACH_SEND_TIMED_OUT && t->wait_result == THREAD_TIMED_OUT);
            ipc_port_release_send(&endpoint);
        } else {
            task_check(mr == MACH_MSG_SUCCESS && t->wait_result == THREAD_AWAKENED);
        }
        if (id == 2) chain_receive(s,1);
    } else {
        // As in the two-sender probe A supplies only the accounting context.
        struct thread_ro accounting = { .tro_task = kernel_task, .tro_owner = t };
        task_check((id == 0 || id == 3) && t->thread_id == 0xa1 && !t->t_tro);
        t->t_tro = &accounting;
        if (!id) chain_receive(s,2);
        else chain_close(s,t);
        t->t_tro = NULL;
    }
    t->saved = saved;
}
