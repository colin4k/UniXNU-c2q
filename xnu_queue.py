"""Build timer queue and scheduler experiments from pinned XNU sources."""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
CASES = ('irqqueue','irqcancel','irqrun')


def part(text,start,end):
    first = text.index(start)
    return text[first:text.index(end,first)]


def worker_unit(src,thread):
    """Use the inline zone bitmap path on two reserved worker slots."""
    zone = (src/'osfmk/kern/zalloc.c').read_text()
    header = (src/'osfmk/kern/zalloc_internal.h').read_text()
    pcb = (src/'osfmk/arm64/pcb.c').read_text()
    return [
        part(header,'typedef struct zone_packed_virtual_address {', 'typedef struct zone_magazine *zone_magazine_t;'),
        part(header,'#define MAX_ZONES', '\n'),
        part(zone,'__enum_closed_decl(zm_len_t,', '/*!\n * @typedef zone_magazine_t'),
        part(zone,'#define zba_map_index(', '#if !ZALLOC_TEST'),
        '#define zpercpu_count() (queue_failed(),0)',
        '#define zone_page_meta_accounting_panic(...) queue_failed()',
        '#define zba_scan_bitmap_ref(...) (queue_failed(),0)',
        '#define zba_bits_ref_ptr(...) (queue_failed(),(bitmap_t *)NULL)',
        part(zone,'static vm_offset_t\nzba_scan_bitmap_inline(', 'static vm_offset_t\nzba_scan_bitmap_ref('),
        part(zone,'static vm_offset_t\nzone_meta_find_and_clear_bit(', '/*!\n * @function zone_meta_bits_alloc_init'),
        part(zone,'static bool\nzone_meta_is_free(', '#if VM_TAG_SIZECLASSES'),
        part(thread,'static SECURITY_READ_ONLY_LATE(struct thread) thread_template =', '#define CTID_SIZE_BIT'),
        part(thread,'static inline void\ninit_thread_from_template(', 'static void\nthread_ro_create('),
        '#undef KERNEL_DEBUG\n#define KERNEL_DEBUG(...)',
        '#undef CONFIG_STKSZ\n#define CONFIG_STKSZ 0',
        'extern void ctx_entry(void);\n#define thread_continue ctx_entry',
        part(pcb,'vm_offset_t\nmachine_stack_detach(', '/*\n * Routine: machine_stack_handoff'),
        '#undef thread_continue',
    ]


def deadline_calls(arm,calls):
    return [
        part(arm,'mpqueue_head_t *\ntimer_queue_assign(', 'mpqueue_head_t *\ntimer_queue_cpu('),
        part(calls,'void\ntimer_call_setup(', 'timer_call_t\ntimer_call_alloc('),
        part(calls,'mpqueue_head_t  *timer_call_enqueue_deadline_unlocked(', 'timer_coalescing_priority_params_t tcoal_prio_params;'),
        part(calls,'__inline__ mpqueue_head_t *\ntimer_call_enqueue_deadline_unlocked(', 'uint64_t\ntimer_call_past_deadline_timer_handle('),
        part(calls,'static boolean_t\ntimer_call_enter_internal(', 'static uint32_t timer_queue_shutdown_lock_skips;'),
    ]


def deadline_unit(arm,calls,sched,timer):
    """XNU arm timer calls and the scheduler side of a timed wait."""
    return [
        (ROOT/'early/deadline_env.h').read_text(),
        *deadline_calls(arm,calls),
        part(timer,'void\ntimer_start(', 'void\ntimer_stop('),
        part(sched,'void\ncheck_monotonic_time(', 'boolean_t\nthread_allowed_for_handoff('),
        '#define thread_go xnu_thread_go',
        part(sched,'void\nthread_go(', '/*\n *\tRoutine:\tthread_mark_wait_locked'),
        '#undef thread_go',
        part(sched,'__private_extern__ kern_return_t\nclear_wait_internal(', '/*\n *\tthread_wakeup_prim:'),
    ]


def waitq_unit(wait,sched,arm,calls,timer,ts,priority):
    """Compile FIFO and IPC priority waits with the same kernel headers as the run queue."""
    from xnu_ipc import functions
    # Skip forward declarations when extracting the static heap operations.
    definitions = ts[ts.index('* Name: turnstile_need_thread_promotion_update'):]
    return [
        (ROOT/'early/waitq_env.h').read_text(),
        part(priority,'void\nthread_recompute_sched_pri(', 'void\nsched_default_quantum_expire('),
        *functions(priority,'void sched_thread_promote_reason','void sched_thread_unpromote_reason'),
        *deadline_unit(arm,calls,sched,timer),
        part(sched,'wait_result_t\nthread_mark_wait_locked(', '/*\n *\tRoutine:\tthread_interrupt_level'),
        part(ts,'static const turnstile_promote_policy_t turnstile_promote_policy[', '/* Global table for turnstile hash'),
        part(ts,'union turnstile_type_gencount {', '/* Only safe to be called from stackshot'),
        part(ts,'static int\nturnstile_compute_thread_push(', '/*\n * Name: turnstile_recompute_priority\n'),
        *functions(ts,'int thread_get_inheritor_turnstile_base_priority'),
        part(ts,'struct turnstile *\nthread_get_waiting_turnstile(', '\n}')+'\n}',
        '#define thread_recompute_kernel_promotion_locked(t) (queue_failed(),FALSE)',
        'static boolean_t pair_user_policy(thread_t);',
        '#define thread_recompute_user_promotion_locked pair_user_policy',
        *(part(definitions,'static boolean_t\n'+name+'(', '\n}')+'\n}' for name in (
            'turnstile_need_thread_promotion_update','turnstile_priority_queue_update_entry_key',
            'turnstile_update_thread_promotion_locked',
            'thread_add_turnstile_promotion','thread_update_turnstile_promotion_locked',
            'thread_remove_turnstile_promotion')),
        *fifo_unit(wait),
    ]


def fifo_unit(wait):
    return [
        part(wait,'#define _CAST_TO_EVENT_MASK(', 'static inline uint32_t\nwaitq_hash('),
        part(wait,'static inline void\nwaitq_thread_insert(', 'bool\nwaitq_wait_possible('),
        part(wait,'struct waitq_select_args {', '/**\n * @function do_waitq_select_n_locked_queue'),
        part(wait,'static void\ndo_waitq_select_n_locked_queue(', '__attribute__((noinline))\nstatic void\ndo_waitq_select_n_locked_sets('),
        part(wait,'static void\ndo_waitq_select_n_locked(', 'void\nwaitq_resume_and_bind_identified_thread('),
        part(wait,'void\nwaitq_init(', 'void\nwaitq_deinit('),
        part(wait,'static void\n__waitq_validate(', 'kern_return_t\nwaitq_link_locked('),
        part(wait,'wait_result_t\nwaitq_assert_wait64(', 'kern_return_t\nwaitq_wakeup64_thread('),
    ]


def rearm_queue(arm,calls):
    """Extract the pinned queue operations for the paired WaitQ experiment."""
    # Keep independent skip counters for concurrently running CPU pairs.
    scan = part(calls,'static uint32_t timer_queue_expire_lock_skips;', 'void\ntimer_queue_trace_cpu(')
    for kind in ('expire','migrate'):
        declaration = f'static uint32_t timer_queue_{kind}_lock_skips;'
        if scan.count(declaration)!=1:
            raise ValueError('Unexpected timer skip counter declaration')
        scan = scan.replace(declaration,'')
    return [
        (ROOT/'early/rearm_timer.h').read_text(),
        part(calls,'static mpqueue_head_t*\nmpqueue_for_timer_call','static __inline__ void\ntimer_call_entry_enqueue_tail'),
        part(calls,'static __inline__ void\ntimer_call_entry_dequeue_async(', '#if TIMER_ASSERT'),
        scan,
        *deadline_calls(arm,calls),
    ]


def hotplug_unit(headers,arm,calls,machine):
    """Keep the ARM64 shutdown path intact except for the platform IPI hooks."""
    return [
        *headers,
        '#define C2Q_HOTPLUG 1',
        part((ROOT/'early/interlock_env.h').read_text(),'extern void smp_fail','static void lock_waiter('),
        part((ROOT/'early/deadline_env.h').read_text(),'#undef simple_lock_init','#ifndef C2Q_INTERLOCK'),
        *rearm_queue(arm,calls),
        part(calls,'static uint32_t timer_queue_shutdown_lock_skips;', 'static uint32_t timer_queue_expire_lock_skips;'),
        '#define timer_resync_deadlines() ((void)0)',
        part(arm,'void\ntimer_queue_expire_local(', 'boolean_t\ntimer_resort_threshold('),
        (ROOT/'early/hotplug.c').read_text(),
        part(machine,'void\nml_cpu_down(void)', 'void\nml_cpu_down_update_counts('),
    ]


def smp_wait_unit(headers,wait,sched,timer,*,adapter='smp_wait.c',queue=()):
    """Shared FIFO, with either a scheduler ticket or separate locks."""
    return [
        *headers,
        '#undef SCHED\n#define SCHED(name) name',
        *(['#define C2Q_INTERLOCK 1',(ROOT/'early/interlock_env.h').read_text()]
          if adapter!='smp_wait.c' else []),
        '#undef thread_lock_assert',
        '#define thread_lock_assert(t,...) check(locked_waiter==(t))',
        (ROOT/'early/waitq_env.h').read_text(),
        (ROOT/'early/deadline_env.h').read_text(),
        *queue,
        (ROOT/'early'/adapter).read_text(),
        part(wait,'bool\nwaitq_wait_possible(', '__startup_func\nstatic void\nwaitq_bootstrap('),
        part(timer,'void\ntimer_start(', 'void\ntimer_stop('),
        part(sched,'void\ncheck_monotonic_time(', 'boolean_t\nthread_allowed_for_handoff('),
        part(sched,'void\nthread_go(', '/*\n *\tRoutine:\tthread_mark_wait_locked'),
        part(sched,'wait_result_t\nthread_mark_wait_locked(', '/*\n *\tRoutine:\tthread_interrupt_level'),
        part(sched,'__private_extern__ kern_return_t\nclear_wait_internal(', '/*\n *\tthread_wakeup_prim:'),
        *fifo_unit(wait),
    ]


def resident_unit(src):
    """Compile the pinned non-SPTM ARM allocator and resident bootstrap in isolation."""
    pmap = (src/'osfmk/arm/pmap/pmap.c').read_text()
    vm = (src/'osfmk/vm/vm_resident.c').read_text()
    return '\n'.join([
        '#include <kern/thread.h>\n#include <kern/task.h>\n#include <vm/pmap.h>',
        '#include <vm/vm_map.h>\n#include <vm/vm_page.h>\n#include <vm/vm_kern.h>',
        '#include <vm/vm_purgeable_internal.h>\n#include <vm/vm_protos.h>',
        (ROOT/'early/resident.h').read_text(),
        (ROOT/'early/resident_env.h').read_text(),
        part(pmap,'static unsigned int avail_page_count = 0;', '/**\n * Checks to see if a given page'),
        part(pmap,'static void\ninitialize_ram_ranges(', '/*\n *\tInitialize the pmap module.'),
        part(vm,'char    vm_page_inactive_states[', '#if CONFIG_SECLUDED_MEMORY'),
        part(vm,'vm_offset_t virtual_space_start;', '#if VM_TAG_SIZECLASSES'),
        part(vm,'SECURITY_READ_ONLY_LATE(vm_page_t) vm_pages =', 'unsigned int    vm_page_free_wanted;'),
        part(vm,'vm_page_queue_head_t    vm_page_queue_active ', 'unsigned int    vm_page_active_count;'),
        part(vm,'#define COLOR_GROUPS_TO_STEAL', '/*\n * During single threaded early boot'),
        part(vm,'static boolean_t fill = FALSE;', '/*\n * For x86 first 8 Gig'),
        part(vm,'void\nvm_page_init(\n','/*\n *\tvm_page_grab_fictitious:'),
        part(vm,'void\nvm_page_release_startup(\n','/*\n *\tvm_page_wait:'),
        part(vm,'static void *\npmap_steal_memory_internal(', 'void *\npmap_steal_zone_memory('),
        part(vm,'void vm_page_release_startup(vm_page_t mem);', '#endif  /* MACHINE_PAGES */'),
        part(vm,'void\nvm_page_bootstrap(', '#ifndef MACHINE_PAGES'),
        part(vm,'vm_page_t\nvm_page_grab(void)', '#if CONFIG_SECLUDED_MEMORY\nvm_page_t\nvm_page_grab_secluded(void)'),
        part(vm,'void\nvm_page_release(\n', '/*\n * This version of vm_page_release()'),
        (ROOT/'early/hash_api.h').read_text(),
        (ROOT/'early/hash_env.h').read_text(),
        part(vm,'void\nvm_page_remove_internal(', 'void\nvm_page_enqueue_inactive('),
        part(vm,'#define vm_page_hash(object, offset)', '/*\n *\tvm_page_replace:'),
        part(vm,'void\nvm_page_remove(\n', '#define VM_PAGE_HASH_LOOKUP_THRESHOLD'),
        part(vm,'#define VM_PAGE_HASH_LOOKUP_THRESHOLD', '#if DEBUG_VM_PAGE_LOOKUP'),
        part(vm,'vm_page_t\nvm_page_lookup(\n', '/*\n *\tvm_page_rename:'),
        (ROOT/'early/resident_probe.c').read_text(),
        (ROOT/'early/hash_probe.c').read_text(),
    ])


def compile_queue(src,work,compile_arm,kernel):
    arm = (src/'osfmk/arm/arm_timer.c').read_text()
    clock = (src/'osfmk/arm/rtclock.c').read_text()
    calls = (src/'osfmk/kern/timer_call.c').read_text()
    headers = [
        arm[:arm.index('/*\n *      Event timer interrupt.')],
        '#include <arm/rtclock.h>\n#include <arm/exception.h>',
        (ROOT/'early/queue_env.h').read_text(),
    ]
    unit = [
        *headers,
        part(calls,'static mpqueue_head_t*\nmpqueue_for_timer_call','static __inline__ void\ntimer_call_entry_enqueue_tail'),
        part(calls,'static uint32_t timer_queue_expire_lock_skips;', 'extern int serverperfmode;'),
        part(calls,'bool\nrunning_timers_expire(', 'void\nrunning_timer_cancel('),
        part(calls,'uint64_t\nrunning_timers_deadline(', 'void\nrunning_timers_activate('),
        part(arm,'void\ntimer_intr(', 'void\ntimer_queue_expire_local('),
        part(clock,'void\nrtclock_intr(', 'static int\ndeadline_to_decrementer'),
        (ROOT/'early/queue_probe.c').read_text(),
    ]
    (work/'callouts.c').write_text('\n'.join(unit))
    ast = (src/'osfmk/kern/ast.c').read_text()
    wait = (src/'osfmk/kern/waitq.c').read_text()
    common = (src/'osfmk/arm/cpu_common.c').read_text()
    sched = (src/'osfmk/kern/sched_prim.c').read_text()
    thread = (src/'osfmk/kern/thread.c').read_text()
    traditional = (src/'osfmk/kern/sched_traditional.c').read_text()
    traditional = traditional[traditional.index('static inline run_queue_t\nrunq_for_processor('):]
    runq = [
        '#undef thread_lock_assert\n#define thread_lock_assert(...) check(!ml_get_interrupts_enabled())',
        '#undef pset_assert_locked\n#define pset_assert_locked(...) check(!ml_get_interrupts_enabled())',
        '#undef SCHED_STATS_RUNQ_CHANGE\n#define SCHED_STATS_RUNQ_CHANGE(...)',
        '#undef SCHED\n#define SCHED(name) name',
        'static bitmap_t sched_preempt_pri[BITMAP_LEN(NRQS_MAX)];',
        part(sched,'static void\npreempt_pri_init(void)', '#endif /* CONFIG_SCHED_TIMESHARE_CORE */'),
        part(sched,'boolean_t\npriority_is_urgent(int priority)', '#endif /* CONFIG_SCHED_TIMESHARE_CORE */'),
        part(thread,'void\nthread_set_runq_locked(', 'void\nthread_set_honor_qlimit('),
        part(sched,'void\nrun_queue_init(', 'static bool\nrt_runq_enqueue('),
    ]
    runq_for_cpu = [
        'static const boolean_t sched_traditional_use_pset_runqueue = FALSE;',
        part(traditional,'static inline run_queue_t\nrunq_for_processor(', 'static thread_t\nsched_traditional_choose_thread('),
    ]
    csw = part(traditional,'static ast_t\nsched_traditional_processor_csw_check(',
               'static boolean_t\nsched_traditional_processor_queue_has_priority(')
    # The migration probe uses the same run queue with exclusive local
    # ownership. Only the MPSC inbox accepts concurrent producers.
    mpsc = (src/'osfmk/kern/mpsc_queue.c').read_text()
    migration = [
        '#include <kern/thread.h>\n#include <kern/sched_prim.h>\n#include <kern/mpsc_queue.h>',
        'extern void migration_gap(void);',
        'static mpsc_queue_chain_t _mpsc_queue_wait_for_enqueuer(struct mpsc_queue_chain *_Atomic *ptr) {',
        '    migration_gap();',
        '    mpsc_queue_chain_t next;',
        '    while (!(next = os_atomic_load(ptr, acquire))) __asm__ volatile("yield");',
        '    return next;',
        '}',
        part(mpsc,'mpsc_queue_chain_t\nmpsc_queue_dequeue_batch(', '#pragma mark "GCD"'),
        'extern void check(int);',
        *runq, *runq_for_cpu, csw,
        (ROOT/'early/migration_queue.c').read_text(),
    ]
    (work/'migration.c').write_text('\n'.join(migration))
    timed = (src/'osfmk/kern/timer.c').read_text()
    machine = (src/'osfmk/arm64/machine_routines.c').read_text()
    (work/'hotplug.c').write_text('\n'.join(hotplug_unit(headers,arm,calls,machine)))
    (work/'smpwait.c').write_text('\n'.join(smp_wait_unit(headers,wait,sched,timed)))
    for adapter in ('interlock.c','rearm.c'):
        queue = rearm_queue(arm,calls) if adapter=='rearm.c' else ()
        source = smp_wait_unit(headers,wait,sched,timed,adapter=adapter,queue=queue)
        (work/adapter).write_text('\n'.join(source))
    switch = [
        '#define C2Q_CONTEXT_PROBE 1',
        *unit,
        part(common,'ast_t *\nast_pending(void)', 'cpu_type_t\nslot_type('),
        part(wait,'bool\nwaitq_wait_possible(', '__startup_func\nstatic void\nwaitq_bootstrap('),
        part(ast,'void\nast_on(ast_t reasons)', 'void\nast_context(thread_t thread)'),
        part(ast,'static void __attribute__((noinline, disable_tail_calls))\nthread_preempted_in_kernel',
             'void\nast_taken_user('),
        # The fixture owns one processor with IRQs masked during queue operations.
        *runq,
        *runq_for_cpu,
        part(traditional,'static thread_t\nsched_traditional_choose_thread_from_runq(', 'static sched_mode_t\nsched_traditional_initial_thread_sched_mode('),
        part(traditional,'static thread_t\nsched_traditional_choose_thread(', '/*\n *\tsched_traditional_choose_thread_from_runq:'),
        part(traditional,'static boolean_t\nsched_traditional_processor_enqueue(', 'static boolean_t\nsched_traditional_processor_queue_empty('),
        csw,
        *worker_unit(src,thread),
        *waitq_unit(wait,sched,arm,calls,timed,(src/'osfmk/kern/turnstile.c').read_text(),
                    (src/'osfmk/kern/priority.c').read_text()),
        (ROOT/'early/resident.h').read_text(),
        (ROOT/'early/pmap_probe.h').read_text(),
        (ROOT/'early/hash_api.h').read_text(),
        (ROOT/'early/vm_probe.c').read_text(),
        (ROOT/'early/kthread_api.h').read_text(),
        (ROOT/'early/port_wait.h').read_text(),
        (ROOT/'early/context.c').read_text(),
        (ROOT/'early/waitq_probe.c').read_text(),
        (ROOT/'early/deadline.c').read_text(),
        (ROOT/'early/port_wait.c').read_text(),
        (ROOT/'early/port_timer.c').read_text(),
        (ROOT/'early/dual_wait.c').read_text(),
        (ROOT/'early/contention.c').read_text(),
        (ROOT/'early/chain_wait.c').read_text(),
        (ROOT/'early/worker_pool.c').read_text(),
    ]
    (work/'switchcalls.c').write_text('\n'.join(switch))
    (work/'resident.c').write_text(resident_unit(src))
    import xnu_pmap
    import xnu_task
    (work/'kthread.c').write_text(xnu_task.threads(src))
    (work/'taskboot.c').write_text(xnu_task.unit(src))
    (work/'proclayout.c').write_text(xnu_task.bsd(src))
    (work/'pmap.c').write_text(xnu_pmap.unit(src))
    (work/'vmboot.c').write_text(xnu_pmap.boot_unit(src))
    for name,path,language in [('vmboot',work/'vmboot.c','c'),
                               ('kthread',work/'kthread.c','c'),
                               ('taskboot',work/'taskboot.c','c'),
                               ('proclayout',work/'proclayout.c','c'),
                               ('pmap',work/'pmap.c','c'),
                               ('resident',work/'resident.c','c'),
                               ('callouts',work/'callouts.c','c'),
                               ('switchcalls',work/'switchcalls.c','c'),
                               ('hotplug',work/'hotplug.c','c'),
                               ('rearm',work/'rearm.c','c'),
                               ('interlock',work/'interlock.c','c'),
                               ('smpwait',work/'smpwait.c','c'),
                               ('migration',work/'migration.c','c'),
                               ('heap',src/'libkern/c++/priority_queue.cpp','c++')]:
        flags = ['-std=c++17','-fno-rtti','-fno-exceptions'] if language=='c++' else []
        defines = kernel
        if name == 'proclayout':
            # BSD and Mach have different private declarations for proc_t.
            defines = [option.replace('-DMACH_KERNEL','-DBSD_KERNEL') for option in kernel]
        compile_arm(*defines,*flags,'-E','-P',path,'-o',name+'.i')
        subprocess.run([sys.executable,'-m','ziglang','cc','-target','aarch64-freestanding-none',
                        '-ffreestanding','-fno-builtin','-fno-stack-protector','-fblocks','-g0','-O2',
                        '-mstrict-align','-mgeneral-regs-only','-fno-inline-functions','-ffunction-sections','-fdata-sections',
                        '-Wno-parentheses-equality','-Wno-unused-value',*flags,'-x',language,'-c',name+'.i',
                        '-o',name+'.elf.o'],cwd=work,check=True)


def expected(case,hz):
    from xnu_identify import expected as clocks
    from xnu_timer import RATES
    if case not in CASES or hz not in RATES:
        raise ValueError('Unknown queue scenario')
    fields = dict(list(clocks('missinghz').items())[:10])
    mode,initial,order,first = {
        'irqqueue': (0,3,312,31),
        'irqcancel': (1,2,32,3),
        'irqrun': (2,3,3142,31),
    }[case]
    next_deadline = hz//250 if mode==2 else hz//125
    # First delivery occurs at or after 2 ms. setPop subtracts elapsed time.
    fields.update(cntfrq=hz,mode=mode,initial=initial,remaining_first=1,remaining_last=0,
                  deliveries=3 if mode==2 else 2,callbacks=len(str(order)),order=order,
                  first_order=first,next_deadline=next_deadline,
                  rearmed=range(10,next_deadline-hz//500+1),
                  empty_deadline=(1<<64)-1,terminal_decrementer=0x7fffffff,
                  pending_active=0,interrupts=0x1b1b1b if mode==2 else 0x1b1b)
    return fields


def verify(text,case,hz):
    from xnu_cold import parse_record
    fields = expected(case,hz)
    for name,value in parse_record(text,fields):
        limit = fields[name]
        if (value not in limit if isinstance(limit,range) else value!=limit):
            raise ValueError(f'{case} unexpected {name} {value:#x}')
