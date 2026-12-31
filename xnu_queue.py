"""Build a single-CPU timer callout experiment from pinned XNU sources."""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
CASES = ('irqqueue','irqcancel','irqrun')


def part(text,start,end):
    first = text.index(start)
    return text[first:text.index(end,first)]


def waitq_unit(wait,sched):
    """Compile the FIFO path with the same kernel headers as the run queue."""
    return [
        (ROOT/'early/waitq_env.h').read_text(),
        part(sched,'wait_result_t\nthread_mark_wait_locked(', '/*\n *\tRoutine:\tthread_interrupt_level'),
        part(wait,'#define _CAST_TO_EVENT_MASK(', 'static inline uint32_t\nwaitq_hash('),
        part(wait,'static inline void\nwaitq_thread_insert(', 'static inline void\nwaitq_thread_remove('),
        part(wait,'struct waitq_select_args {', 'static inline void\nmaybe_adjust_thread_pri('),
        part(wait,'static void\nwaitq_select_queue_add(', 'static void\nwaitq_prioq_iterate_locked('),
        part(wait,'static void\ndo_waitq_select_n_locked_queue(', '__attribute__((noinline))\nstatic void\ndo_waitq_select_n_locked_sets('),
        part(wait,'static void\ndo_waitq_select_n_locked(', 'bool\nwaitq_pull_thread_locked('),
        part(wait,'static inline bool\nwaitq_should_unlock(', 'thread_t\nwaitq_wakeup64_identify_locked('),
        part(wait,'void\nwaitq_init(', 'void\nwaitq_deinit('),
        part(wait,'static void\n__waitq_validate(', 'kern_return_t\nwaitq_link_locked('),
        part(wait,'wait_result_t\nwaitq_assert_wait64(', 'wait_result_t\nwaitq_assert_wait64_leeway('),
        part(wait,'kern_return_t\nwaitq_wakeup64_one(', 'kern_return_t\nwaitq_wakeup64_thread('),
    ]


def compile_queue(src,work,compile_arm,kernel):
    arm = (src/'osfmk/arm/arm_timer.c').read_text()
    clock = (src/'osfmk/arm/rtclock.c').read_text()
    calls = (src/'osfmk/kern/timer_call.c').read_text()
    unit = [
        arm[:arm.index('/*\n *      Event timer interrupt.')],
        '#include <arm/rtclock.h>\n#include <arm/exception.h>',
        (ROOT/'early/queue_env.h').read_text(),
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
    switch = [
        '#define C2Q_CONTEXT_PROBE 1',
        *unit,
        part(common,'ast_t *\nast_pending(void)', 'cpu_type_t\nslot_type('),
        part(wait,'bool\nwaitq_wait_possible(', '__startup_func\nstatic void\nwaitq_bootstrap('),
        part(ast,'void\nast_on(ast_t reasons)', 'void\nast_context(thread_t thread)'),
        part(ast,'static void __attribute__((noinline, disable_tail_calls))\nthread_preempted_in_kernel',
             'void\nast_taken_user('),
        # The fixture owns one processor with IRQs masked during queue operations.
        '#undef thread_lock_assert\n#define thread_lock_assert(...) check(!ml_get_interrupts_enabled())',
        '#undef pset_assert_locked\n#define pset_assert_locked(...) check(!ml_get_interrupts_enabled())',
        '#undef SCHED_STATS_RUNQ_CHANGE\n#define SCHED_STATS_RUNQ_CHANGE(...)',
        '#undef SCHED\n#define SCHED(name) name',
        'static bitmap_t sched_preempt_pri[BITMAP_LEN(NRQS_MAX)];',
        part(sched,'static void\npreempt_pri_init(void)', '#endif /* CONFIG_SCHED_TIMESHARE_CORE */'),
        part(sched,'boolean_t\npriority_is_urgent(int priority)', '#endif /* CONFIG_SCHED_TIMESHARE_CORE */'),
        part(thread,'void\nthread_set_runq_locked(', 'void\nthread_set_honor_qlimit('),
        part(sched,'void\nrun_queue_init(', 'static bool\nrt_runq_enqueue('),
        'static const boolean_t sched_traditional_use_pset_runqueue = FALSE;',
        part(traditional,'static inline run_queue_t\nrunq_for_processor(', 'static thread_t\nsched_traditional_choose_thread('),
        part(traditional,'static thread_t\nsched_traditional_choose_thread_from_runq(', 'static sched_mode_t\nsched_traditional_initial_thread_sched_mode('),
        part(traditional,'static thread_t\nsched_traditional_choose_thread(', '/*\n *\tsched_traditional_choose_thread_from_runq:'),
        part(traditional,'static boolean_t\nsched_traditional_processor_enqueue(', 'static boolean_t\nsched_traditional_processor_queue_empty('),
        part(traditional,'static ast_t\nsched_traditional_processor_csw_check(', 'static boolean_t\nsched_traditional_processor_queue_has_priority('),
        *waitq_unit(wait,sched),
        (ROOT/'early/context.c').read_text(),
        (ROOT/'early/waitq_probe.c').read_text(),
    ]
    (work/'switchcalls.c').write_text('\n'.join(switch))
    for name,path,language in [('callouts',work/'callouts.c','c'),
                               ('switchcalls',work/'switchcalls.c','c'),
                               ('heap',src/'libkern/c++/priority_queue.cpp','c++')]:
        flags = ['-std=c++17','-fno-rtti','-fno-exceptions'] if language=='c++' else []
        compile_arm(*kernel,*flags,'-E','-P',path,'-o',name+'.i')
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
