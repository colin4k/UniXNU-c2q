// Each sender retains an extra destination right per inline packet. The
// receiver (or the timed-out sender) releases it before reusing storage.
struct payload { uint32_t round, item; };
enum {
    USER_BYTES = sizeof(mach_msg_user_header_t) + sizeof(struct payload),
    RECEIVE_BYTES = USER_BYTES + sizeof(mach_msg_trailer_t),
};
_Static_assert(sizeof(mach_msg_header_t)+sizeof(struct payload)+sizeof(mach_msg_max_trailer_t)
               <= IKM_BIG_MSG_SIZE,"inline packet must include space for the trailer");
static unsigned delivered, full_timeouts, short_reads, empty_timeouts;

// Each blocked send holds one extra destination reference.
// After wakeup the reserved slot counts toward imq_msgcount, but the
// packet is not on the linked list until the original sender resumes.
static void audit_queue(unsigned first, unsigned count, unsigned pending, unsigned reserved, bool fullwaiters)
{
    ipc_mqueue_t mq = &endpoint.ip_messages;
    task_check(port_live && !port_locked && !reading && !space_locked && endpoint.ip_fullwaiters == fullwaiters);
    ip_mq_lock(&endpoint);
    task_check(mq->imq_msgcount == count+reserved && mq->imq_seqno == first);
    if (chained) task_check(in_flight[endpoint_index] == count);
    else task_check(posted == removed+direct+count);
    task_check(endpoint.ip_srights == 1+count+pending);
    task_check(os_atomic_load(&endpoint.ip_object.io_references,relaxed) == 1+count+pending);
    ipc_kmsg_t k = ipc_kmsg_queue_first(&mq->imq_messages);
    for (unsigned i=first;i<first+count;i++) {
        task_check(k == &packets[i]);
        k = ipc_kmsg_queue_next(&mq->imq_messages,k);
    }
    task_check(!k);
    ip_mq_unlock(&endpoint);
}

static void check_queue(unsigned first, unsigned count)
{
    audit_queue(first,count,false,false,false);
}

static mach_msg_return_t post_one(ipc_space_t s, mach_port_name_t name, unsigned i, bool wait)
{
    ipc_port_t dest;
    task_check(ipc_port_translate_send(s,name,&dest) == KERN_SUCCESS && dest == &endpoint);
    ipc_port_copy_send_any_locked(dest);
    ipc_kmsg_t k = &packets[i];
    __builtin_memset(k,0,sizeof(*k));
    k->ikm_type = IKM_TYPE_ALL_INLINED;
    k->ikm_qos_override = dual && wait ? MACH_PORT_QLIMIT_DEFAULT : i+1;
    mach_msg_header_t *hdr = ikm_header(k);
    hdr->msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_PORT_SEND,0);
    hdr->msgh_size = sizeof(*hdr)+sizeof(struct payload);
    hdr->msgh_remote_port = dest;
    hdr->msgh_id = 1000 + 10*destroyed + i;
    struct payload body = { destroyed, i };
    __builtin_memcpy(hdr+1,&body,sizeof(body));
    ipc_kmsg_init_trailer_and_sign(k,TASK_NULL);
    unsigned timeout = wait && has_deadline() ? PORT_TIMEOUT_MS : 0;
    mach_msg_return_t mr = ipc_mqueue_send_locked(&dest->ip_messages,k,
        wait && !timeout ? 0 : MACH_SEND_TIMEOUT,timeout);
    task_check(!port_locked);
    return mr;
}

static void send_batch(ipc_space_t s, mach_port_name_t name, unsigned count)
{
    task_check(count && count <= MACH_PORT_QLIMIT_DEFAULT);
    check_queue(0,0);
    for (unsigned i=0;i<count+(count == MACH_PORT_QLIMIT_DEFAULT);i++) {
        mach_msg_return_t mr = post_one(s,name,i,false);
        if (i == count) {
            task_check(mr == MACH_SEND_TIMED_OUT);
            ipc_port_release_send(&endpoint);
            ++full_timeouts;
        } else {
            task_check(mr == MACH_MSG_SUCCESS);
        }
        check_queue(0,i == count ? count : i+1);
        task_check(packets[0].ikm_qos_override == (i == count ? count : i+1));
    }
}

static void receive_one(ipc_space_t s, mach_port_name_t name, thread_t t, unsigned capacity, bool keep)
{
    ipc_port_t port;
    task_check(ipc_port_translate_receive(s,name,&port) == KERN_SUCCESS && port == &endpoint);
    __builtin_memset(&t->saved.receive,0,sizeof(t->saved.receive));
    t->ith_option = MACH_RCV_TIMEOUT | (keep ? MACH_RCV_LARGE : 0);
    t->ith_recv_bufs.recv_msg_size = capacity;
    t->ith_state = MACH_RCV_IN_PROGRESS;
    task_check(ipc_mqueue_receive_on_thread_and_unlock(&port->ip_waitq,0,THREAD_UNINT,t) == THREAD_NOT_WAITING);
    task_check(!port_locked);
}

static void consume_packet(thread_t t, unsigned i, unsigned count)
{
    ipc_kmsg_t k = t->ith_kmsg;
    task_check(t->ith_seqno == i && k->ikm_qos_override == count);
    if (dual && i >= MACH_PORT_QLIMIT_DEFAULT) {
        unsigned position = i-MACH_PORT_QLIMIT_DEFAULT;
        task_check(position < wake_count);
        i = MACH_PORT_QLIMIT_DEFAULT + wake_ids[position]-1;
    }
    task_check(k == &packets[i]);
    task_check(!ipc_kmsg_validate_signature(k));
    mach_msg_header_t *hdr = ikm_header(k);
    task_check(hdr->msgh_remote_port == &endpoint && hdr->msgh_id == 1000+10*destroyed+i);
    task_check(hdr->msgh_size == sizeof(*hdr)+sizeof(struct payload));
    struct payload body;
    __builtin_memcpy(&body,hdr+1,sizeof(body));
    task_check(body.round == destroyed && body.item == i);
    task_check(ipc_kmsg_get_trailer(k)->msgh_trailer_size == MACH_MSG_TRAILER_MINIMUM_SIZE);
    t->ith_kmsg = IKM_NULL;
    ipc_port_release_send(hdr->msgh_remote_port);
}

static void drain_batch(ipc_space_t s, mach_port_name_t name, unsigned count, bool small)
{
    thread_t t = current_thread();
    __typeof__(t->saved) saved = t->saved;
    check_queue(0,count);
    for (unsigned i=0;i<count;i++) {
        if (small && i == 1) {
            // One byte short including the trailer. MACH_RCV_LARGE preserves
            // both the head and the sequence number for an exact-size retry.
            receive_one(s,name,t,RECEIVE_BYTES-1,true);
            task_check(t->ith_state == MACH_RCV_TOO_LARGE && !t->ith_kmsg && !t->ith_seqno);
            task_check(t->ith_receiver_name == name && t->ith_msize == USER_BYTES && !t->ith_asize);
            check_queue(i,count-i);
            ++short_reads;
        }
        bool consume_short = small && i == 2;
        receive_one(s,name,t,RECEIVE_BYTES-consume_short,false);
        if (consume_short) {
            task_check(t->ith_state == MACH_RCV_TOO_LARGE);
            ++short_reads;
        } else {
            task_check(t->ith_state == MACH_MSG_SUCCESS);
            ++delivered;
        }
        consume_packet(t,i,count);
        check_queue(i+1,count-i-1);
    }
    receive_one(s,name,t,RECEIVE_BYTES,false);
    task_check(t->ith_state == MACH_RCV_TIMED_OUT && !t->ith_kmsg);
    ++empty_timeouts;
    check_queue(count,0);
    t->saved = saved;
}

// B keeps a reference across the switch to C. Only B tears down the port
// after validating the packet and dropping the extra destination right.
static void blocking_receive(ipc_space_t s, mach_port_name_t name, port_callback_t callback, bool small)
{
    thread_t t = current_thread();
    __typeof__(t->saved) saved = t->saved;
    ipc_port_t p;
    task_check(!bridge && !sleeper);
    check_queue(0,0);
    task_check(ipc_port_translate_receive(s,name,&p) == KERN_SUCCESS && p == &endpoint);
    ip_reference(p);
    ip_mq_unlock(p);
    bridge = callback;
    __builtin_memset(&t->saved.receive,0,sizeof(t->saved.receive));
    t->ith_option = small ? MACH_RCV_LARGE : 0;
    t->ith_recv_bufs.recv_msg_size = RECEIVE_BYTES-small;
    if (ipc_time) t->ith_option |= MACH_RCV_TIMEOUT;
    ipc_mqueue_receive(&p->ip_waitq,ipc_time ? PORT_TIMEOUT_MS : 0,THREAD_UNINT,t,false);
    task_check(bridge == callback && sleeper == t && !port_locked);
    ip_mq_lock(p);
    bridge(PORT_FINISH,&p->ip_waitq,NULL);
    bridge = NULL;
    sleeper = THREAD_NULL;
    ip_mq_unlock(p);
    ip_release(p);
    if (t->wait_result == THREAD_TIMED_OUT) {
        task_check(ipc_time && t->ith_state == MACH_RCV_TIMED_OUT && !t->ith_kmsg);
        check_queue(0,1);
        receive_one(s,name,t,RECEIVE_BYTES,false);
        ++retries;
    } else if (small) {
        task_check(t->ith_state == MACH_RCV_TOO_LARGE && !t->ith_kmsg && !t->ith_seqno);
        task_check(t->ith_receiver_name == name && t->ith_msize == USER_BYTES && !t->ith_asize);
        check_queue(0,1);
        receive_one(s,name,t,RECEIVE_BYTES,false);
        ++retries;
    } else {
        ++direct;
    }
    task_check(t->ith_state == MACH_MSG_SUCCESS);
    consume_packet(t,0,1);
    ++delivered;
    check_queue(1,0);
    t->saved = saved;
}

static void send_to_waiter(ipc_space_t s, mach_port_name_t name, port_callback_t callback, bool small)
{
    task_check(bridge == callback && sleeper && sleeper != current_thread());
    bool late = sleeper->wait_result == THREAD_TIMED_OUT;
    task_check(sleeper->ith_state == MACH_RCV_IN_PROGRESS);
    if (late) task_check(ipc_time && sleeper->state == TH_RUN && !small);
    else task_check(sleeper->state == (TH_WAIT|TH_UNINT));
    task_check(post_one(s,name,0,false) == MACH_MSG_SUCCESS);
    task_check(sleeper->state == TH_RUN && woken+timeouts+late == sleeps && sleeps == destroyed+1);
    bool queued = small || late;
    ip_mq_lock(&endpoint);
    ipc_mqueue_t mq = &endpoint.ip_messages;
    task_check(endpoint.ip_srights == 2 && os_atomic_load(&endpoint.ip_object.io_references,relaxed) == 3);
    task_check(mq->imq_msgcount == queued && mq->imq_seqno == !queued);
    task_check(ipc_kmsg_queue_first(&mq->imq_messages) == (queued ? &packets[0] : IKM_NULL));
    task_check(sleeper->ith_kmsg == (queued ? IKM_NULL : &packets[0]));
    ip_mq_unlock(&endpoint);
}

// C consumes the head, then races the just-awakened B for the vacant slot.
// Only the long variant removes a second packet while B is still runnable.
static void release_space(ipc_space_t s, mach_port_name_t name, port_callback_t callback, bool small)
{
    const unsigned limit = MACH_PORT_QLIMIT_DEFAULT;
    thread_t t = current_thread();
    __typeof__(t->saved) saved = t->saved;
    task_check(bridge == callback && sending && sleeper && sleeper != t);
    bool late = sleeper->wait_result == THREAD_TIMED_OUT;
    if (late) task_check(ipc_time && sleeper->state == TH_RUN && !small);
    else task_check(sleeper->state == TH_WAIT);
    audit_queue(0,limit,true,false,true);
    if (small) {
        receive_one(s,name,t,RECEIVE_BYTES-1,true);
        task_check(t->ith_state == MACH_RCV_TOO_LARGE && !t->ith_kmsg && !t->ith_seqno);
        task_check(t->ith_receiver_name == name && t->ith_msize == USER_BYTES && !t->ith_asize);
        task_check(sleeper->state == TH_WAIT && woken+1 == sleeps);
        audit_queue(0,limit,true,false,true);
        ++short_reads;
    }
    receive_one(s,name,t,RECEIVE_BYTES,false);
    task_check(t->ith_state == MACH_MSG_SUCCESS && sleeper->state == TH_RUN && woken+timeouts+late == sleeps);
    consume_packet(t,0,limit);
    ++delivered;
    if (late) {
        // The pending sender has already left the heap. There is no reservation.
        audit_queue(1,limit-1,true,false,false);
        t->saved = saved;
        return;
    }
    audit_queue(1,limit-1,true,true,true);
    // The first packet has been consumed, so slot 0 is safe to reuse.
    task_check(post_one(s,name,0,false) == MACH_SEND_TIMED_OUT);
    ipc_port_release_send(&endpoint);
    ++full_timeouts;
    audit_queue(1,limit-1,true,true,true);
    if (small) {
        receive_one(s,name,t,RECEIVE_BYTES,false);
        task_check(t->ith_state == MACH_MSG_SUCCESS && space_misses == sleeps);
        consume_packet(t,1,limit);
        ++delivered;
        audit_queue(2,limit-2,true,true,false);
    }
    t->saved = saved;
}

static void blocking_send(ipc_space_t s, mach_port_name_t name, port_callback_t callback, bool small)
{
    const unsigned limit = MACH_PORT_QLIMIT_DEFAULT;
    thread_t t = current_thread();
    __typeof__(t->saved) saved = t->saved;
    task_check(!bridge && !sleeper && !sending && !detached);
    check_queue(0,0);
    for (unsigned i=0;i<limit;i++) {
        task_check(post_one(s,name,i,false) == MACH_MSG_SUCCESS);
        check_queue(0,i+1);
    }
    bridge = callback;
    sending = true;
    mach_msg_return_t mr = post_one(s,name,limit,true);
    bool late = t->wait_result == THREAD_TIMED_OUT;
    task_check(mr == (late ? MACH_SEND_TIMED_OUT : MACH_MSG_SUCCESS));
    task_check(bridge == callback && !sleeper && !detached && !port_send_turnstile(&endpoint));
    task_check(woken+timeouts == sleeps && sleeps == destroyed+1 && full_timeouts == woken);
    sending = false;
    bridge = NULL;
    if (late) {
        task_check(ipc_time && !small && space_misses == timeouts);
        // A timed-out send returns ownership. Drop the extra right before retrying.
        ipc_port_release_send(&endpoint);
        check_queue(1,limit-1);
        task_check(post_one(s,name,limit,false) == MACH_MSG_SUCCESS);
        ++retries;
    }
    // ip_fullwaiters is a hint. It stays set unless C actually looked for
    // another waiter before the send turnstile was detached.
    unsigned first = small ? 2 : 1;
    audit_queue(first,limit+1-first,false,false,!small && !late);
    for (unsigned i=first;i<=limit;i++) {
        receive_one(s,name,t,RECEIVE_BYTES,false);
        task_check(t->ith_state == MACH_MSG_SUCCESS);
        consume_packet(t,i,limit+1);
        ++delivered;
        audit_queue(i+1,limit-i,false,false,!small && !late);
    }
    t->saved = saved;
}
