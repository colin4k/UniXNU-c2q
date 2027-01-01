"""Check timed IPC callback order in QEMU instruction traces from a --context build."""
from collections import Counter
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from qemu_check import boot
from xnu_cold import RAM
from xnu_context import IRQ_IPC, TIMED_IPC
from xnu_platform import BASE
from xnu_timer import RATES


def round_events(case):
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
    # The scheduler runs at the identity alias and IPC at the high kernel alias.
    return {symbols[name]+offset:name for name in names for offset in (0,BASE-RAM)}


def check_trace(case,hz):
    points = entry_points(Path('out/virt')/(case+'.elf'))
    filters = ','.join(f'{pc:#x}..{pc+3:#x}' for pc in sorted(points))
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)/'exec.log'
        boot(512,cold=case,timer_hz=hz,trace=(path,filters))
        calls = []
        for line in path.read_text().splitlines():
            match = re.match(r'^Trace .*?\[[0-9a-fA-F]+/([0-9a-fA-F]+)/',line)
            if match:
                calls.append(points[int(match[1],16)])
    totals = Counter(calls)
    sender = case.startswith('ctxsnd')
    for name,count in [('Switch_context',40),('ipc_mqueue_post',48 if sender else 8),
                       ('ipc_port_release_send',56 if sender else 8)]:
        if totals.pop(name,0) != count:
            raise ValueError(f'{case} unexpected call count for {name}')
    verify_events(case,[name for name in calls if name in totals])
    print(case,hz,'timer and IPC trace OK')


if __name__ == '__main__':
    for case in TIMED_IPC + IRQ_IPC:
        for hz in RATES:
            check_trace(case,hz)
