static void dispose_port(ipc_port_t p)
{
    waitq_link_list_t free_list = {};
    task_check(p == &endpoint && port_live && port_locked && !space_locked);
    task_check(ip_active(p) && !p->ip_srights && !p->ip_sorights && !p->ip_pdrequest);
    task_check(!ipc_port_clear_receiver(p,true,&free_list));
    task_check(!ip_active(p) && !p->ip_receiver_name && !p->ip_mscount);
    ip_mq_unlock(p);
    task_check(os_atomic_dec_orig(&ip_to_object(p)->io_references,relaxed) == 1);
    port_live = false;
    ++destroyed;
}

static mach_port_name_t previous_name, names[2];
#define live_name (names[endpoint_index])
static unsigned receives, sends, denied, stale;

// Entry zero heads the free list. Check the full permutation after every
// change, including the case where the occupied index is no longer free.
static void check_table(ipc_space_t s)
{
    _Static_assert(IPC_ENTRY_TABLE_MIN == 32,"free list audit uses a 32-bit mask");
    task_check(!space_locked && !port_locked && !reading && s == &namespace);
    is_write_lock(s);
    ipc_entry_table_t table = is_active_table(s);
    task_check(ipc_entry_table_count(table) == IPC_ENTRY_TABLE_MIN);
    task_check(s->is_table_free == IPC_ENTRY_TABLE_MIN-1-live_ports[0]-live_ports[1] && !s->is_table_hashed);
    unsigned seen = 1;
    for (unsigned n=0;n<2;n++) {
        if (!live_ports[n]) continue;
        unsigned i = MACH_PORT_INDEX(names[n]);
        task_check(i < IPC_ENTRY_TABLE_MIN && !(seen & (1u<<i)));
        task_check(entries[i].ie_object == ip_to_object(&endpoints[n]));
        seen |= 1u << i;
    }
    for (unsigned i=entries[0].ie_next;i;i=entries[i].ie_next) {
        task_check(i < IPC_ENTRY_TABLE_MIN && !(seen & (1u << i)));
        task_check(!entries[i].ie_object && !IE_BITS_TYPE(entries[i].ie_bits));
        seen |= 1u << i;
    }
    task_check(seen == UINT32_MAX);
    is_write_unlock(s);
}

static void open_space(task_t t)
{
    ipc_space_t s = IS_NULL;
    task_check(!t->itk_space && !namespace.is_task);
    task_check(ipc_space_create(IPC_LABEL_NONE,&s) == KERN_SUCCESS);
    task_check(s == &namespace && is_active(s) && !s->is_label);
    task_check(os_atomic_load(&s->is_bits,relaxed) == (2u << IS_FLAGS_BITS));
    s->is_task = t;
    t->itk_space = s;
    check_table(s);
    is_write_lock(s);
    task_check(ipc_entries_hold(s,IPC_ENTRY_TABLE_MIN*7/8) == KERN_SUCCESS);
    task_check(ipc_entries_hold(s,IPC_ENTRY_TABLE_MIN*7/8+1) == KERN_NO_SPACE);
    is_write_unlock(s);
    ipc_port_t p = IP_NULL;
    mach_port_name_t name = MACH_PORT_NULL;
    task_check(ipc_port_alloc(s,IPC_PORT_ENFORCE_REPLY_PORT_SEMANTICS |
        IPC_PORT_ENFORCE_RIGID_REPLY_PORT_SEMANTICS,&name,&p) == KERN_INVALID_ARGUMENT);
    task_check(!port_live && !p && !name);
    task_check(ipc_port_translate_receive(s,MACH_PORT_NULL,&p) == KERN_INVALID_NAME);
    task_check(ipc_port_translate_receive(s,MACH_PORT_MAKE(IPC_ENTRY_TABLE_MIN,0),&p) == KERN_INVALID_NAME);
    check_table(s);
}

static void check_stale(ipc_space_t s, mach_port_name_t name)
{
    ipc_port_t p = IP_DEAD;
    task_check(ipc_port_translate_receive(s,name,&p) == KERN_INVALID_NAME);
    task_check(!p && !port_locked && !reading);
    ipc_entry_t entry;
    task_check(ipc_right_lookup_write(s,name,&entry) == KERN_INVALID_NAME && !space_locked);
    ++stale;
}

static unsigned chain_rounds;
static void chain_ipc(unsigned, port_callback_t, struct port_clock *);

void ipc_dispatch(unsigned index, bool with_send, unsigned count, bool small, port_callback_t callback, struct port_clock *clock)
{
    thread_t t = current_thread();
    if (count == CHAIN_SEND_COUNT) {
        task_check(with_send && !small && callback && clock);
        chain_ipc(index,callback,clock);
        return;
    }
    bool pair = count == DUAL_SEND_COUNT;
    if (pair && (index == 0 || index == 3)) {
        task_check(callback && dual && with_send && clock && !small && t->thread_id == 0xa1);
    } else {
        task_check((index == 1 || index == 2) && t->t_tro->tro_task == kernel_task);
        task_check(t->thread_id == 100 + 2*destroyed + index && t->active);
    }
    ipc_space_t s = kernel_task->itk_space;
    if (index == 1) {
        task_check(!ipc_time && (!clock || (callback && !small && !clock->deadline)));
        ipc_time = clock;
    } else {
        task_check(ipc_time == clock);
    }
    if (callback) task_check(with_send && (!count || count == MACH_PORT_QLIMIT_DEFAULT || pair));
    task_check(s->is_task == kernel_task && is_active(s));
    ipc_port_t p = IP_NULL;
    ipc_entry_t entry;
    if (index == 1) {
        task_check(!live_name && !port_live);
        ipc_port_init_flags_t flags = with_send ? IPC_PORT_INIT_MAKE_SEND_RIGHT : IPC_PORT_INIT_NONE;
        task_check(ipc_port_alloc(s,flags,&live_name,&p) == KERN_SUCCESS);
        task_check(p == &endpoint && port_locked && !space_locked && ip_active(p));
        task_check(p->ip_receiver_name == live_name && ip_in_space(p,s));
        task_check(p->ip_srights == with_send && p->ip_mscount == with_send);
        task_check(p->ip_messages.imq_qlimit == MACH_PORT_QLIMIT_DEFAULT && !p->ip_messages.imq_msgcount);
        ip_mq_unlock(p);
        if (previous_name) {
            task_check(MACH_PORT_INDEX(live_name) == MACH_PORT_INDEX(previous_name));
            task_check(MACH_PORT_GEN(live_name) != MACH_PORT_GEN(previous_name));
            check_stale(s,previous_name);
        }
        if (pair) dual_send(s,live_name,callback,index);
        else if (callback && count) blocking_send(s,live_name,callback,small);
        else if (callback) blocking_receive(s,live_name,callback,small);
        else if (count) send_batch(s,live_name,count);
    } else if (pair) {
        if (index == 2) dual_send(s,live_name,callback,index);
        else dual_read(s,live_name,callback,index == 3);
    } else if (callback) {
        if (count) release_space(s,live_name,callback,small);
        else send_to_waiter(s,live_name,callback,small);
    }
    if (index == (pair ? 3 : callback ? 1 : 2)) {
        task_check(port_live && MACH_PORT_VALID(live_name));
        task_check(ipc_port_translate_receive(s,live_name,&p) == KERN_SUCCESS);
        task_check(port_locked && !reading && p == &endpoint && p->ip_receiver_name == live_name);
        ++receives;
        ip_mq_unlock(p);
        kern_return_t kr = ipc_port_translate_send(s,live_name,&p);
        if (with_send) {
            task_check(kr == KERN_SUCCESS && port_locked && p == &endpoint);
            ++sends;
            ip_mq_unlock(p);
        } else {
            task_check(kr == KERN_INVALID_RIGHT && !p && !port_locked);
            ++denied;
        }
        if (count && !callback) drain_batch(s,live_name,count,small);
        task_check(ipc_right_lookup_write(s,live_name,&entry) == KERN_SUCCESS);
        task_check(space_locked && entry->ie_object == ip_to_object(&endpoint));
        task_check(IE_BITS_TYPE(entry->ie_bits) == (with_send ? MACH_PORT_TYPE_SEND_RECEIVE : MACH_PORT_TYPE_RECEIVE));
        task_check(IE_BITS_UREFS(entry->ie_bits) == with_send);
        task_check(ipc_right_destroy(s,live_name,entry,true,0) == KERN_SUCCESS);
        task_check(!port_live && destroyed == receives && sends == no_senders);
        ipc_time = NULL;
        previous_name = live_name;
        live_name = MACH_PORT_NULL;
        check_stale(s,previous_name);
    }
    check_table(s);
}

static void close_space(task_t t, volatile uint64_t *report)
{
    ipc_space_t s = t->itk_space;
    task_check(!port_live && s == &namespace && s->is_task == t);
    check_table(s);
    ipc_space_terminate(s);
    task_check(retired_table && !is_active(s) && !s->is_table_free && !space_freed);
    task_check(os_atomic_load(&s->is_bits,relaxed) == (1u << IS_FLAGS_BITS));
    ipc_port_t p = IP_DEAD;
    task_check(ipc_port_translate_receive(s,MACH_PORT_MAKE(1,0),&p) == KERN_INVALID_TASK);
    task_check(!p && !reading && !port_locked && !space_locked);
    s->is_task = TASK_NULL;
    t->itk_space = IS_NULL;
    is_release(s);
    task_check(space_freed && !os_atomic_load(&namespace.is_bits,relaxed));
    if (report) {
        if (chain_rounds) {
            task_check(chain_rounds == 8 && destroyed == 16 && no_senders == 16 && stale == 30);
            task_check(!chained && !bridge && !sleeper && !ipc_time && !sending && !detached);
            task_check(sleeps == 16 && woken+timeouts == sleeps && timed_waits == timeouts);
            task_check(posted == removed && posted == delivered && delivered == 96-timeouts);
            task_check(!live_ports[0] && !live_ports[1] && !in_flight[0] && !in_flight[1]);
            report[0] = woken;
            report[1] = destroyed;
            report[2] = timeouts;
            report[3] = delivered;
            return;
        }
        task_check(destroyed == 8 && receives == 8 && sends + denied == 8 && stale == 15);
        if (first_sender) {
            task_check(!dual && !sending && !bridge && !ipc_time && !detached && !sleeper);
            task_check(!senders[1] && !senders[2] && sleeps == 16 && woken+timeouts == sleeps);
            task_check(timed_waits == timeouts && posted == delivered && delivered == removed);
            task_check(delivered == MACH_PORT_QLIMIT_DEFAULT*destroyed+woken && full_timeouts == woken && !space_misses);
            report[0] = first_sender;
            report[1] = timeouts;
            report[2] = woken;
            report[3] = delivered;
            return;
        }
        if (timed_waits) {
            task_check(timed_waits == sleeps && sleeps == 8 && woken+timeouts == sleeps);
            task_check(!bridge && !sleeper && !sending && !detached && !ipc_time);
            task_check(posted == delivered && retries == timeouts && !short_reads);
            if (posted == 8) {
                task_check(removed == retries && direct == woken && !space_misses && !full_timeouts);
            } else {
                task_check(posted == 8*(MACH_PORT_QLIMIT_DEFAULT+1) && removed == posted);
                task_check(!direct && full_timeouts == woken && space_misses == timeouts);
            }
            report[0] = woken;
            report[1] = timeouts;
            report[2] = retries;
            report[3] = delivered;
            return;
        }
        if (sleeps) {
            task_check(!bridge && !sleeper && sleeps == 8 && woken == sleeps);
            if (full_timeouts) {
                task_check(!sending && !detached && !direct && !retries);
                task_check(posted == 8*(MACH_PORT_QLIMIT_DEFAULT+1) && delivered == posted && removed == posted);
                task_check(full_timeouts == sleeps && space_misses == short_reads);
                report[0] = sleeps;
                report[1] = woken;
                report[2] = full_timeouts;
                report[3] = space_misses;
                return;
            }
            task_check(posted == delivered && posted == 8 && removed == retries && direct+retries == 8);
            report[0] = sleeps;
            report[1] = woken;
            report[2] = direct;
            report[3] = retries;
            return;
        }
        if (posted) {
            task_check(posted == removed && empty_timeouts == destroyed);
            report[0] = posted;
            report[1] = delivered;
            report[2] = full_timeouts;
            report[3] = short_reads;
            return;
        }
        report[0] = receives;
        report[1] = sends;
        report[2] = denied;
        report[3] = stale;
    } else {
        task_check(!destroyed && !receives && !stale);
    }
}
