"""Check timed and contended IPC callback order in QEMU instruction traces from a --context build."""
from collections import Counter
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import build_manifest
from qemu_check import boot
from xnu_cold import RAM
from xnu_context import CHAIN, CONTENTION, DUAL, IRQ_CONTENTION, IRQ_IPC, TIMED_IPC
from xnu_platform import BASE
from xnu_timer import RATES


def dual_events(case):
    expired = case in DUAL[2:]
    # B and C suspend separately. The thread that times out is the only
    # sender with a deadline. Both rekeys precede either wake or timeout.
    events = []
    for sender in 'bc':
        events.append('dual_send')
        if expired and case.endswith(sender):
            events += ['ipc_deadline','timer_call_enter_with_leeway']
    events += ['dual_attach','thread_add_turnstile_promotion']
    events += ['turnstile_update_thread_promotion_locked','thread_update_turnstile_promotion_locked']*2
    if expired:
        events += ['ipc_wait_irq','port_timer_irq','rtclock_intr','thread_timer_expire',
                   'waitq_pull_thread_locked','ctx_returned','dual_removed']
        if 'nonhead' not in case:
            events.append('thread_update_turnstile_promotion_locked')
    events.append('dual_read')
    wake = ['waitq_wakeup64_one','sched_thread_promote_reason','dual_removed']
    if not expired:
        events += wake + ['thread_update_turnstile_promotion_locked']
    events += wake + ['thread_remove_turnstile_promotion']
    events += ['sched_thread_unpromote_reason']*(1 if expired else 2)
    return events + ['dual_read']


def inheritance_events(case):
    update = 'turnstile_update_thread_promotion_locked'
    push = [update,'thread_update_turnstile_promotion_locked','chain_policy']
    events = ['chain_start',update,update]
    events += ['chain_attach','thread_add_turnstile_promotion','chain_policy']*2
    events += ['chain_propagate'] + push + ['chain_check']
    changes = {'ctxchainrekey':2,'ctxdrop':1,'ctxrestore':2}.get(case,0)
    return events + (['chain_propagate'] + push*2 + ['chain_check'])*changes


def contention_events(case):
    # Include every context switch and message transfer. A matching total
    # cannot show whether the competitor actually delayed the receiver.
    switch,post,release = 'Switch_context','ipc_mqueue_post','ipc_port_release_send'
    events = [switch,'chain_open'] + [post]*10 + ['pair_block',switch]*2
    irq = case in IRQ_CONTENTION
    base = case.removesuffix('irq')
    events += inheritance_events(base) + ['contend']
    if irq:
        events += ['interrupt_arrival','timer_call_enter_with_leeway','receiver_work',
                   'port_timer_irq','check_work_frame','rtclock_intr','arrival_fire']
    events += ['enqueue_competitor','sched_traditional_processor_csw_check']
    early = base in ('ctxinvert','ctxdrop','ctxurgent')
    if early:
        events.append('ast_on')
    if irq:
        events += ['ctx_irq_exit','arrival_exit']
    if irq or early:
        events.append('ast_taken_kernel')
    # Urgent requests can suspend the IRQ return path. Ordinary requests
    # remain pending until after the interrupted computation has finished.
    dispatch = ['thread_block_reason','contention_pick',switch,'competitor_entry',switch]
    if base == 'ctxurgent':
        events += ['thread_preempted_in_kernel'] + dispatch
    if irq:
        events += ['ctx_returned','port_irq_complete','check_work_frame','arrival_return']
    if early and base != 'ctxurgent':
        events += dispatch
    events += ['chain_receive','waitq_wakeup64_one','sched_thread_promote_reason',
               'chain_detach','thread_remove_turnstile_promotion','chain_policy',
               release,switch,post,'sched_thread_unpromote_reason']*2
    if not early:
        events.extend([switch,'competitor_entry'])
    events += [switch,'contention_finish','chain_close'] + [release]*10
    return events + [switch,'ast_on',switch,'ast_on',switch]


def chain_events(case):
    events = ['chain_open'] + ['pair_block']*2
    if case in CHAIN[2:]:
        timed = 1 if case == 'ctxchainleaf' else 2
        events[timed:timed] = ['ipc_deadline','timer_call_enter_with_leeway']
    events += inheritance_events(case)
    push = ['turnstile_update_thread_promotion_locked','thread_update_turnstile_promotion_locked','chain_policy']
    detach = ['chain_detach','thread_remove_turnstile_promotion','chain_policy']
    if case in CHAIN[2:]:
        events += ['ipc_wait_irq','port_timer_irq','rtclock_intr','thread_timer_expire',
                   'waitq_pull_thread_locked','ctx_returned'] + detach
        if case == 'ctxchainleaf':
            events += ['chain_propagate'] + push
    for timeout in ('ctxchainmid','ctxchainleaf'):
        events.append('chain_receive')
        if case != timeout:
            events += ['waitq_wakeup64_one','sched_thread_promote_reason'] + detach
            events.append('sched_thread_unpromote_reason')
    return events + ['chain_close']


def round_events(case):
    if case in CONTENTION + IRQ_CONTENTION:
        return contention_events(case)
    if case in CHAIN:
        return chain_events(case)
    if case in DUAL:
        return dual_events(case)
    if case not in TIMED_IPC + IRQ_IPC:
        raise ValueError('Unknown timed IPC case')
    irq = case in IRQ_IPC
    base = case.removesuffix('irq')
    enter = ['ipc_wait_irq','port_timer_irq','rtclock_intr'] if irq else ['rtclock_intr']
    leave = ['ctx_returned'] if irq else []
    events = ['ipc_deadline','timer_call_enter_with_leeway','timer_call_enter_with_leeway'] + enter
    expired = base.endswith(('late','tielose'))
    if expired:
        events += ['thread_timer_expire','waitq_pull_thread_locked']
    if base.endswith('late'):
        events += leave + enter
    events.append('peer_fire')
    if not expired:
        events.append('timer_call_cancel')  # thread_unblock cancels B before EOI
    return events + leave + ['timer_call_cancel']*2  # stale entry probes


def verify_events(case,events):
    expected = round_events(case)*8
    if events != expected:
        i = next((i for i,(a,b) in enumerate(zip(events,expected)) if a != b),
                 min(len(events),len(expected)))
        raise ValueError(f'{case} mismatch at event {i}, got {events[i:i+1]}, expected {expected[i:i+1]}')


def entry_points(elf):
    nm = shutil.which('llvm-nm') or shutil.which('nm')
    if not nm:
        raise RuntimeError('Install llvm-nm or GNU nm to inspect ARM64 ELF files')
    symbols = {}
    for line in subprocess.check_output([nm,elf],text=True).splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[1] in ('t','T'):
            symbols[fields[2]] = int(fields[0],16)
    names = set(round_events('ctxrcvlateirq')) | {'Switch_context','ipc_mqueue_post','ipc_port_release_send'}
    if elf.stem in DUAL:
        names.update(dual_events('ctxdualexpireb'))
    if elf.stem in CONTENTION + IRQ_CONTENTION:
        names.update(contention_events('ctxurgentirq'))
        names.update(chain_events('ctxchainleaf'))
    elif elf.stem in CHAIN:
        names.update(chain_events('ctxchainleaf'))
    # The scheduler runs at the identity alias and IPC at the high kernel alias.
    return {symbols[name]+offset:name for name in names for offset in (0,BASE-RAM)}


def check_trace(case,hz):
    target = 'out/virt/'+case+'.elf'
    points = entry_points(build_manifest.require([target])[target])
    filters = ','.join(f'{pc:#x}..{pc+3:#x}' for pc in sorted(points))
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)/'exec.log'
        boot(512,cold=case,timer_hz=hz,trace=(path,filters))
        calls = []
        for line in path.read_text().splitlines():
            match = re.match(r'^Trace .*?\[[0-9a-fA-F]+/([0-9a-fA-F]+)/',line)
            if match:
                calls.append(points[int(match[1],16)])
    if case in CONTENTION + IRQ_CONTENTION:
        verify_events(case,calls)
        print(case,hz,'scheduling and IPC trace OK')
        return
    totals = Counter(calls)
    sender = case.startswith('ctxsnd')
    if case in CHAIN:
        counts = (72,88 if case in CHAIN[2:] else 96,96)
    elif case in DUAL:
        posted = 48 if case in DUAL[2:] else 56
        counts = (72,posted,posted+16)
    else:
        counts = (40,48,56) if sender else (40,8,8)
    for name,count in zip(('Switch_context','ipc_mqueue_post','ipc_port_release_send'),counts):
        if totals.pop(name,0) != count:
            raise ValueError(f'{case} unexpected call count for {name}')
    verify_events(case,[name for name in calls if name in totals])
    print(case,hz,'timer and IPC trace OK')


CASES = TIMED_IPC + IRQ_IPC + DUAL + CHAIN + CONTENTION + IRQ_CONTENTION


def run(rates=RATES):
    build_manifest.require(['out/virt/'+case+'.elf' for case in CASES])
    for case in CASES:
        for hz in rates:
            check_trace(case,hz)


if __name__ == '__main__':
    try:
        run()
    except build_manifest.StaleBuild as exc:
        print(exc,file=sys.stderr)
        sys.exit(1)
