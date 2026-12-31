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

static void check_queue(unsigned first, unsigned count)
{
    ipc_mqueue_t mq = &endpoint.ip_messages;
    task_check(port_live && !port_locked && !reading && !space_locked && !endpoint.ip_fullwaiters);
    ip_mq_lock(&endpoint);
    task_check(mq->imq_msgcount == count && mq->imq_seqno == first);
    task_check(posted == removed+direct+count && endpoint.ip_srights == 1+count);
    task_check(os_atomic_load(&endpoint.ip_object.io_references,relaxed) == 1+count);
    ipc_kmsg_t k = ipc_kmsg_queue_first(&mq->imq_messages);
    for (unsigned i=first;i<first+count;i++) {
        task_check(k == &packets[i]);
        k = ipc_kmsg_queue_next(&mq->imq_messages,k);
    }
    task_check(!k);
    ip_mq_unlock(&endpoint);
}

static mach_msg_return_t post_one(ipc_space_t s, mach_port_name_t name, unsigned i)
{
    ipc_port_t dest;
    task_check(ipc_port_translate_send(s,name,&dest) == KERN_SUCCESS && dest == &endpoint);
    ipc_port_copy_send_any_locked(dest);
    ipc_kmsg_t k = &packets[i];
    __builtin_memset(k,0,sizeof(*k));
    k->ikm_type = IKM_TYPE_ALL_INLINED;
    k->ikm_qos_override = i+1;
    mach_msg_header_t *hdr = ikm_header(k);
    hdr->msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_PORT_SEND,0);
    hdr->msgh_size = sizeof(*hdr)+sizeof(struct payload);
    hdr->msgh_remote_port = dest;
    hdr->msgh_id = 1000 + 10*destroyed + i;
    struct payload body = { destroyed, i };
    __builtin_memcpy(hdr+1,&body,sizeof(body));
    ipc_kmsg_init_trailer_and_sign(k,TASK_NULL);
    mach_msg_return_t mr = ipc_mqueue_send_locked(&dest->ip_messages,k,MACH_SEND_TIMEOUT,0);
    task_check(!port_locked);
    return mr;
}

static void send_batch(ipc_space_t s, mach_port_name_t name, unsigned count)
{
    task_check(count && count <= MACH_PORT_QLIMIT_DEFAULT);
    check_queue(0,0);
    for (unsigned i=0;i<count+(count == MACH_PORT_QLIMIT_DEFAULT);i++) {
        mach_msg_return_t mr = post_one(s,name,i);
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
    task_check(k == &packets[i] && t->ith_seqno == i && k->ikm_qos_override == count);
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
    ipc_mqueue_receive(&p->ip_waitq,0,THREAD_UNINT,t,false);
    task_check(bridge == callback && sleeper == t && !port_locked);
    ip_mq_lock(p);
    bridge(PORT_FINISH,&p->ip_waitq,NULL);
    bridge = NULL;
    sleeper = THREAD_NULL;
    ip_mq_unlock(p);
    ip_release(p);
    if (small) {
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
    task_check(sleeper->ith_state == MACH_RCV_IN_PROGRESS && sleeper->state == (TH_WAIT|TH_UNINT));
    task_check(post_one(s,name,0) == MACH_MSG_SUCCESS);
    task_check(sleeper->state == TH_RUN && woken == sleeps && sleeps == destroyed+1);
    ip_mq_lock(&endpoint);
    ipc_mqueue_t mq = &endpoint.ip_messages;
    task_check(endpoint.ip_srights == 2 && os_atomic_load(&endpoint.ip_object.io_references,relaxed) == 3);
    task_check(mq->imq_msgcount == small && mq->imq_seqno == !small);
    task_check(ipc_kmsg_queue_first(&mq->imq_messages) == (small ? &packets[0] : IKM_NULL));
    task_check(sleeper->ith_kmsg == (small ? IKM_NULL : &packets[0]));
    ip_mq_unlock(&endpoint);
}
