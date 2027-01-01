// QEMU virt only. Borrow two identity-mapped pages just past the VM frame
// arena. TTBR0[0] is empty at entry and must be empty again before exit.
#define GIC_TABLE (PROBE_PA + PROBE_COUNT * PROBE_PAGE)
#define GIC_PPI (1u << 27)
static const uintptr_t gic_pages[] = { 0x08000000, 0x080a0000, 0x080b0000 };
static volatile uint64_t *gic_root;
static const uint64_t *irq_frame;
extern void ipc_wait_irq(void), ipc_irq_resume(void);

static void check_gic_window(bool mapped_now)
{
    for (unsigned i=0; i<3; i++) {
        uintptr_t pa = gic_pages[i];
        if (mapped_now) {
            probe_translation(pa,pa,true);
            // GICD starts on a 2 MiB boundary. Its left guard has no L2 entry.
            probe_fault(pa-PROBE_PAGE,false,i == 0 ? 6 : 7);
            uint64_t *l3 = (uint64_t *)(GIC_TABLE+PROBE_PAGE);
            check(l3[(pa>>12)&511] == (pa | 0x006000000000060fULL));
            probe_fault(pa+PROBE_PAGE,false,7);
        } else {
            probe_fault(pa,true,5);
        }
    }
}

void ipc_map_gic(void)
{
    uint64_t tcr = __builtin_arm_rsr64("tcr_el1");
    check(!ml_get_interrupts_enabled() && (tcr & 63) == 26 && !(tcr & (3UL<<14)));
    check(((__builtin_arm_rsr64("mair_el1") >> 24) & 255) == 0);
    uintptr_t root = __builtin_arm_rsr64("ttbr0_el1") & PROBE_MASK;
    check(root == 0x40010000);
    gic_root = (volatile uint64_t *)root;
    check(!*gic_root);
    check_gic_window(false);
    probe_translation(GIC_TABLE,GIC_TABLE,true);
    probe_translation(GIC_TABLE+PROBE_PAGE,GIC_TABLE+PROBE_PAGE,true);
    uint64_t *l2 = (uint64_t *)GIC_TABLE, *l3 = l2 + 512;
    __builtin_memset(l2,0,2*PROBE_PAGE);
    // Device-nGnRnE (AttrIdx 3), EL1 RW, outer shareable, AF, PXN+UXN.
    for (unsigned i=0; i<3; i++) {
        uintptr_t pa = gic_pages[i];
        l3[(pa>>12)&511] = pa | (3ULL<<53) | (1<<10) | (2<<8) | (3<<2) | 3;
    }
    l2[gic_pages[0]>>21] = (GIC_TABLE+PROBE_PAGE) | 3;
    __asm__ volatile("dsb ishst" ::: "memory");
    *gic_root = GIC_TABLE | 3;
    probe_sync();
    check_gic_window(true);
}

static unsigned ppi_state(unsigned offset)
{
    return *(volatile uint32_t *)(gic_pages[2]+offset) & GIC_PPI;
}

void ipc_unmap_gic(void)
{
    check(ipc_irq && !ml_get_interrupts_enabled() && !irq_frame);
    check(!(__builtin_arm_rsr64("cntv_ctl_el0") & 1));
    *(volatile uint32_t *)(gic_pages[2]+0x180) = GIC_PPI;
    __asm__ volatile("dsb sy" ::: "memory");
    check(!ppi_state(0x100) && !ppi_state(0x200) && !ppi_state(0x300));
    check(*gic_root == (GIC_TABLE | 3));
    check_gic_window(true);
    *gic_root = 0;
    probe_sync();
    check_gic_window(false);
    __builtin_memset((void *)GIC_TABLE,0,2*PROBE_PAGE);
}

extern uint64_t receiver_work(void);
extern char work_begin[], work_end[];
static uint64_t interrupted_pc, interrupted_left;

static void check_work_frame(const uint64_t *frame)
{
    uint64_t pc = frame[20], left = frame[1];
    check(pc >= (uintptr_t)work_begin && pc < (uintptr_t)work_end);
    check(left && left < 0x20000 && frame[0] == 1);
    // ELR points to the next instruction. At SUB, ADD has already retired.
    check(frame[2]+3*left == 0x60000 + (pc == (uintptr_t)work_begin+4 ? 3 : 0));
    check(frame[3] == 0x5a5a && frame[4] == 0xa0000000 && frame[5] == frame[19]);
    check((frame[21] & 0xf000008f) == 0xa0000005);
}

static unsigned ipc_target(void) { return (pair_timeout || arrival_irq()) ? 0 : 2; }

void port_timer_irq(uint64_t id, const uint64_t *frame)
{
    check(id == 27 && active == ipc_target() && !irq_frame && ipc_irqs == ipc_eois);
    check((uintptr_t)frame >= (uintptr_t)slots[active].area->stack);
    check((uintptr_t)frame+176 <= (uintptr_t)&slots[active].area->context);
    if (arrival_irq()) {
        check_work_frame(frame);
        interrupted_pc = frame[20];
        interrupted_left = frame[1];
    } else {
        check(frame[20] == (uintptr_t)ipc_irq_resume && (frame[21] & 0x8f) == 5);
    }
    uint64_t compare = __builtin_arm_rsr64("cntv_cval_el0");
    check(ppi_state(0x300) && compare >= local_cpu->rtcPop && mach_absolute_time() >= compare);
    irq_frame = frame;
    ++ipc_irqs;
    rtclock_intr(0);
}

static void port_irq_complete(const uint64_t *frame)
{
    check(active == ipc_target() && frame == irq_frame && ipc_irqs == ipc_eois+1);
    check(!ppi_state(0x300) && !ppi_state(0x200));
    if (arrival_irq()) {
        check_work_frame(frame);
        check(frame[20] == interrupted_pc && frame[1] == interrupted_left);
    }
    irq_frame = NULL;
    ++ipc_eois;
}

static unsigned peer_calls, timer_passes;
static uint64_t peer_at, started_at;

static uint64_t port_now(void)
{
    started_at = mach_absolute_time();
    return started_at;
}

static void timed_port_call(unsigned index)
{
    ipc_call(index,true,sending_ipc() ? MACH_PORT_QLIMIT_DEFAULT : 0,false,port_event,&ipc_clock);
    identity();
}

static void start_ipc_wait(void)
{
    if (!blocked) init_timer_queue();
    check(!alarm_call.tc_queue && !signal_call.tc_queue && !local_cpu->rtclock_timer.queue.count);
    check(!current_thread()->wait_timer && rate%1000 == 0);
    ipc_clock = (struct port_clock){ .now = port_now, .ticks_per_ms = rate/1000 };
    timed_port_call(1);
    check(ipc_clock.deadline && !current_thread()->wait_timer);
}

static void peer_fire(void *arg, void *cookie)
{
    check(arg == &signal_call && !cookie && !queue_lock && !call_lock && active == 2);
    uint64_t now = mach_absolute_time();
    check(!signal_call.tc_queue && now >= peer_at && ++peer_calls == blocked);
    check((now < ipc_clock.deadline) == (peer_at < ipc_clock.deadline));
    thread_t b = &slots[1].thread;
    check(b->wait_result == (port_expires() ? THREAD_TIMED_OUT : THREAD_WAITING));
    timed_port_call(2);
    check(b->wait_result == (port_expires() ? THREAD_TIMED_OUT : THREAD_AWAKENED));
}

static void schedule_peer(void)
{
    timer_call_setup(&signal_call,peer_fire,&signal_call);
    check(!timer_call_enter_with_leeway(&signal_call,NULL,peer_at,0,0,false));
}

static void arm_ipc_timer(thread_t b)
{
    // Four milliseconds in native ticks, independent of the IPC conversion.
    check(ipc_clock.deadline - started_at == rate/250);
    check(ipc_clock.deadline > mach_absolute_time() && !b->wait_timer);
    b->wait_timer = &alarm_call;
    timer_call_setup(&alarm_call,thread_timer_expire,b);
    peer_at = ipc_clock.deadline;
    if (scenario == CTX_RCV_EARLY || scenario == CTX_SND_EARLY) peer_at -= 2*ipc_clock.ticks_per_ms;
    if (scenario == CTX_RCV_LATE || scenario == CTX_SND_LATE) peer_at += 2*ipc_clock.ticks_per_ms;
    // For equal keys this two-entry heap dispatches the last insertion first.
    if (peer_at == ipc_clock.deadline && port_expires()) schedule_peer();
}

static void check_ipc_heap(thread_t b)
{
    rtclock_timer_t *rt = &local_cpu->rtclock_timer;
    check(b->wait_timer_active == 1 && b->wait_timer_armed && b->wait_timer == &alarm_call);
    check(alarm_call.tc_queue == &rt->queue.head && alarm_call.tc_soft_deadline == ipc_clock.deadline);
    if (!signal_call.tc_queue) schedule_peer();
    timer_call_t head = priority_queue_min(&rt->queue.mpq_pqhead,struct timer_call,tc_pqlink);
    check(signal_call.tc_soft_deadline == peer_at && signal_call.tc_pqlink.deadline == peer_at);
    check(alarm_call.tc_pqlink.deadline == ipc_clock.deadline);
    check(rt->queue.count == 2 && head == (port_expires() ? &alarm_call : &signal_call));
    check(local_cpu->rtcPop == head->tc_pqlink.deadline && mach_absolute_time() < local_cpu->rtcPop);
}

static void service_ipc_timers(void)
{
    rtclock_timer_t *rt = &local_cpu->rtclock_timer;
    unsigned before = awakened, passes = 0;
    check(active == 2 && rt->queue.count == 2 && READY_QUEUE.count == 1);
    while (rt->queue.count) {
        check(++passes <= 2 && local_cpu->rtcPop != EndOfAllTime);
        if (ipc_irq) {
            check(!ml_get_interrupts_enabled() && mach_absolute_time() < local_cpu->rtcPop);
            ipc_wait_irq();
            check(!ml_get_interrupts_enabled() && ipc_eois == timer_passes+1);
        } else {
            while (mach_absolute_time() < local_cpu->rtcPop) __asm__ volatile("yield");
            rtclock_intr(0);
        }
        balanced();
        check(!call_lock && !queue_lock && !test_proc.timer_call_ttd);
        check(local_cpu->cpu_stat.timer_cnt == ++timer_passes);
    }
    check(passes == (peer_at > ipc_clock.deadline ? 2 : 1));
    check(awakened == before+1 && READY_QUEUE.count == 2 && peer_calls == blocked);
    check_disarmed(&slots[1].thread);
    check(!alarm_call.tc_queue && !signal_call.tc_queue && rt->deadline == EndOfAllTime);
    check(!timer_call_cancel(&alarm_call) && !timer_call_cancel(&signal_call));
}

static void check_ipc_timers(void)
{
    check(ipc_irqs == ipc_eois && ipc_eois == (ipc_irq ? timer_passes : 0));
    check(peer_calls == 8 && cancellations + expirations == 8);
    check(expirations == (port_expires() ? 8 : 0));
    check(timer_passes == (peer_at > ipc_clock.deadline ? 16 : 8));
    check(!local_cpu->rtclock_timer.queue.count && !alarm_call.tc_queue && !signal_call.tc_queue);
}
