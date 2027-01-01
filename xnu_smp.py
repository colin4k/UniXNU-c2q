"""Offline ARM64 PSCI, XNU context and GICv3 SGI checks for QEMU virt."""
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import build_manifest
import xnu_hotplug
import xnu_interlock
import xnu_rearm
import xnu_context
import xnu_parallel
import xnu_stream
import xnu_timeslice
import xnu_timer
from board_scan import nodes

ROOT = Path(__file__).resolve().parent
OUT = ROOT/'out/virt'
OBJS = ROOT/'out/xnu-objects'
SIZES = (2,4,8)
METHODS = ('hvc','smc')
KINDS = ('smp','migrate','parallel','timeslice','stream','smpwait','interlock','rearm','hotplug')
ROUNDS = 8
OFFSETS = dict(TH_KSTACKPTR=352, TH_CTH_SELF=336, TH_THREAD_ID=1296, ACT_CPUDATAP=472,
               CPU_ACTIVE_THREAD=40, CPU_TPIDR_EL0=1264, SS64_KERNEL_SP=96, SS64_KERNEL_LR=88)


def build():
    build_manifest.begin('smp', {})
    OUT.mkdir(parents=True,exist_ok=True)
    lines = (OBJS/'assym.s').read_text().splitlines()
    layout = [f'#define {key} {value}' for key,value in OFFSETS.items()]
    if any(line not in lines for line in layout):
        raise ValueError('Unexpected XNU context offsets')
    (OUT/'smp_layout.h').write_text('\n'.join(layout)+'\n')
    routines = xnu_context.routines((OBJS/'cswitch.o').read_bytes())
    pieces = {'load':routines['machine_load_context'],'switch':routines['Switch_context'],
              'current':xnu_timer.routines(OBJS)['clock_block'][0x60:0x68]}
    source = (ROOT/'early/smp.S').read_text()
    for name,data in pieces.items():
        source = source.replace(f'#include "smp_{name}.inc"', '.byte '+','.join(map(str,data)))
    asm = OUT/'smp_source.S'
    asm.write_text(source)
    ld = OUT/'smp.ld'
    ld.write_text('''ENTRY(_start)
SECTIONS {
    . = 0x40080000;
    .text : { *(.text.entry) *(.text*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) }
    .bss : { *(.bss*) *(COMMON) }
    ASSERT(. <= 0x40100000, "SMP probe overflow")
}
''')
    zig = [sys.executable,'-m','ziglang']
    outputs = []
    for count in SIZES:
        flags = ['-target','aarch64-freestanding-none','-DQEMU_VIRT_ONLY',f'-DCPU_COUNT={count}','-g0']
        obj = OUT/f'smp{count}.o'
        subprocess.run([*zig,'cc',*flags,'-c',asm,'-o',obj],check=True)
        for kind in KINDS:
            code = OUT/f'{kind}{count}.c.o'
            image = OUT/f'{kind}{count}.elf'
            defines = ['-DMIGRATE'] if kind!='smp' else []
            extra = [OBJS/'migration.elf.o'] if kind!='smp' else []
            entry = obj
            if kind in ('interlock','rearm','hotplug'):
                defines.append('-D'+kind.upper())
                extra.extend([OBJS/f'{kind}.elf.o',OBJS/'heap.elf.o'])
            if kind in ('parallel','timeslice','stream','smpwait'):
                defines.append('-D'+kind.upper())
                if kind=='smpwait':
                    defines.append('-DSTREAM')
                    extra.extend([OBJS/'smpwait.elf.o',OBJS/'heap.elf.o'])
                if kind in ('timeslice','stream','smpwait'):
                    entry = OUT/f'{kind}_entry{count}.o'
                    subprocess.run([*zig,'cc',*flags,*defines,'-c',asm,'-o',entry],check=True)
                extra.append(OUT/f'{kind}_loop{count}.o')
                loop_flags = ['-DTIMESLICE'] if kind in ('stream','smpwait') else defines
                subprocess.run([*zig,'cc',*flags,*loop_flags,'-c',ROOT/'early/parallel.S','-o',extra[-1]],check=True)
            subprocess.run([*zig,'cc',*flags,*defines,'-ffreestanding','-mgeneral-regs-only','-mstrict-align',
                            '-fno-stack-protector','-fno-builtin','-O2','-Wall','-Werror','-I',OUT,
                            '-c',ROOT/'early/smp.c','-o',code],check=True)
            subprocess.run([*zig,'ld.lld','-T',ld,entry,code,*extra,'--gc-sections','-o',image],check=True)
            linked = image.read_bytes()
            if any(data not in linked for data in pieces.values()):
                raise ValueError('SMP image lacks pinned XNU code')
            outputs.append('out/virt/'+kind+str(count)+'.elf')
    build_manifest.finish('smp', outputs)


def images():
    return ['out/virt/'+kind+str(count)+'.elf' for count in SIZES for kind in KINDS]


def check_virt(tree,count,method):
    """Reject other PSCI conduits, CPU affinities and MMIO windows before boot."""
    if count not in SIZES or method not in METHODS:
        raise ValueError('Unsupported SMP profile')
    xnu_timer.check_virt(tree)
    psci = tree.get('/psci',{})
    if (psci.get('method') != method.encode()+b'\0' or
            b'arm,psci-0.2' not in psci.get('compatible',b'').split(b'\0') or
            psci.get('cpu_on') != struct.pack('>I',0xc4000003) or
            psci.get('cpu_off') != struct.pack('>I',0x84000002)):
        raise ValueError('Unexpected PSCI binding')
    cpus = tree.get('/cpus',{})
    if cpus.get('#address-cells') != struct.pack('>I',1) or cpus.get('#size-cells') != bytes(4):
        raise ValueError('Unexpected CPU address format')
    found = {p for p in tree if p.startswith('/cpus/cpu@')}
    if found != {f'/cpus/cpu@{i:x}' for i in range(count)}:
        raise ValueError('Expected contiguous virt CPU nodes')
    for i in range(count):
        cpu = tree[f'/cpus/cpu@{i:x}']
        if (cpu.get('device_type') != b'cpu\0' or cpu.get('enable-method') != b'psci\0'
                or cpu.get('reg') != struct.pack('>I',i)):
            raise ValueError(f'CPU {i} affinity or enable method')
    gic = tree['/intc@8000000']
    if (gic.get('#redistributor-regions',struct.pack('>I',1)) != struct.pack('>I',1)
            or 'redistributor-stride' in gic or struct.unpack('>4Q',gic['reg'])[3] < count*0x20000):
        raise ValueError('Unexpected redistributor range')
    uart = tree.get('/pl011@9000000',{})
    if (b'arm,pl011' not in uart.get('compatible',b'').split(b'\0') or
            uart.get('reg') != struct.pack('>QQ',0x9000000,0x1000)):
        raise ValueError('Unexpected PL011 binding')
    if tree.get('/memory@40000000',{}).get('reg') != struct.pack('>QQ',0x40000000,512<<20):
        raise ValueError('Unexpected SMP RAM')
    for p in ['/psci','/pl011@9000000','/memory@40000000',*found]:
        if tree[p].get('status',b'okay\0') != b'okay\0':
            raise ValueError('Disabled node '+p)


def route(count,round_id):
    peers = list(range(1,count))
    if round_id % 2:
        peers.reverse()
    return peers + [0]


def expected(count,method,hz):
    if count not in SIZES or method not in METHODS or hz not in xnu_timer.RATES:
        raise ValueError('Invalid SMP parameters')
    fields = dict(magic=0x433251534d500001,cpus=count,psci=range(2,0x80000000),cntfrq=hz)
    masks,digests = [0]*count,[0]*count
    for r in range(ROUNDS):
        sender,value = 0,0xc2a00000+r
        for dest in route(count,r):
            masks[dest] |= 1<<sender
            value = ((value ^ ((r+1)*256+dest))*0x100000001b3) & ((1<<64)-1)
            digests[dest] = (257*digests[dest]+value) & ((1<<64)-1)
            sender = dest
    for i in range(count):
        values = dict(mpidr=i,entry_el=2 if method=='smc' else 1,cookie=0xc200+i,
                      redistributor=i,sources=masks[i],sent=ROUNDS,irq=ROUNDS,eoi=ROUNDS,
                      worker=ROUNDS,restored=ROUNDS,digest=digests[i],offline=int(i!=0))
        fields.update({f'cpu{i}.{key}':value for key,value in values.items()})
    fields['end'] = 0x534d5020454e4400
    return fields


def migration_expected(count,method,hz):
    if count not in SIZES or method not in METHODS or hz not in xnu_timer.RATES:
        raise ValueError('Invalid migration profile')
    fields = dict(magic=0x4332514d49470001,cpus=count,psci=range(2,0x80000000),cntfrq=hz)
    order = int(''.join(str(n) for n in range(count,0,-1))*2,16)
    for i in range(count):
        token = 0xc200+i
        for step in range(2*count):
            token = ((token ^ ((step+1)*256+step%count))*0x100000001b3) & ((1<<64)-1)
        values = dict(mpidr=i,entry_el=2 if method=='smc' else 1,
                      senders=range(0x11,0x89),sent=range(2*count-1),
                      irq=2,eoi=2,worker=2*count,restored=2*count,order=order,
                      gap=1,offline=int(i!=0))
        fields.update({f'cpu{i}.{key}':v for key,v in values.items()})
        job = dict(phase=6*count,token=token,visited=(1<<count)-1,moves=2*count-1)
        fields.update({f'job{i}.{key}':v for key,v in job.items()})
    fields['end'] = 0x4d494720454e4400
    return fields


def read_record(text,fields):
    lines = text.splitlines()
    if lines and re.fullmatch('bad[0-9a-f]{13}',lines[-1]):
        reason = int(lines[-1],16)
        raise ValueError(f'SMP failed on CPU {(reason>>32)&255} at line/vector {reason&0xffff}')
    if len(lines)!=len(fields) or any(not re.fullmatch('[0-9a-f]{16}',s) for s in lines):
        raise ValueError('Truncated or malformed SMP report: '+text[-100:])
    record = {}
    for (name,limit),line in zip(fields.items(),lines):
        value = record[name] = int(line,16)
        if (value not in limit if isinstance(limit,range) else value != limit):
            raise ValueError(f'Unexpected {name}: {value:#x}')

    return record


def verify(text,count,method,hz,migrate=False):
    fields = (migration_expected if migrate else expected)(count,method,hz)
    record = read_record(text,fields)
    if migrate:
        # The enqueue winner may differ on every boot. Match both laps
        # against the senders' independent counts and reject local wakeups.
        sent = [0]*count
        for dest in range(count):
            pair = record[f'cpu{dest}.senders']
            for sender in (pair>>4,pair&15):
                if not 1<=sender<=count or sender==dest+1:
                    raise ValueError(f'Invalid CPU {dest} wakeup source')
                sent[sender-1] += 1
        if sent != [record[f'cpu{i}.sent'] for i in range(count)]:
            raise ValueError('Wakeup accounting mismatch')


def trace_points(elf,migrate=False,parallel=False,timeslice=False,stream=False,smpwait=False,interlock=False,rearm=False,hotplug=False):
    import shutil
    nm = shutil.which('llvm-nm') or shutil.which('nm')
    if not nm:
        raise RuntimeError('Install llvm-nm or GNU nm to trace the SMP ELF')
    names = {'install_cpu','machine_load_context','idle','receive_sgi','Switch_context','relay'}
    if migrate:
        names.update(('reserve_job','link_job','mpsc_queue_dequeue_batch','mpsc_queue_batch_next',
                      'migration_gap','run_queue_enqueue','run_queue_dequeue','resume_job'))
    if parallel:
        names.update(xnu_parallel.SYMBOLS)
    if timeslice:
        names.remove('receive_sgi')
        names.update(xnu_timeslice.SYMBOLS)
    if stream or smpwait:
        names.remove('receive_sgi')
        names.update(xnu_stream.SYMBOLS)
    if smpwait:
        names.update(xnu_stream.WAIT_SYMBOLS)
    if interlock:
        names.remove('receive_sgi')
        names.update(xnu_interlock.SYMBOLS)
    if rearm:
        names.update(xnu_rearm.SYMBOLS)
    if hotplug:
        names = {'install_cpu','machine_load_context','idle','receive_sgi'} | xnu_hotplug.SYMBOLS
    points = {}
    for line in subprocess.check_output([nm,elf],text=True).splitlines():
        parts = line.split()
        if len(parts)==3 and parts[2] in names and parts[1] in ('t','T'):
            points[int(parts[0],16)] = parts[2]
    if set(points.values()) != names:
        raise ValueError('SMP trace symbols missing')
    return points


def trace_order(count):
    for i in range(count):
        yield i,'install_cpu'
        yield i,'machine_load_context'
        yield i,'idle'
    for r in range(ROUNDS):
        for i in route(count,r):
            yield i,'IRQ'
            yield i,'receive_sgi'
            yield i,'Switch_context'
            if not r:
                yield i,'relay'
            yield i,'Switch_context'


def migration_order(count):
    """Sets stand for concurrent regions. The final reservation is always last."""
    for i in range(count):
        for name in ('install_cpu','machine_load_context','idle'):
            yield i,name
    for epoch in range(2*count):
        dest = epoch%count
        extra = (dest+1)%count
        peers = set(range(count))-{dest}
        yield peers,'reserve_job'
        yield extra,'reserve_job'
        if epoch<count:
            yield extra,'link_job'
        yield peers,'link_job'
        yield dest,'IRQ'
        yield dest,'receive_sgi'
        yield dest,'mpsc_queue_dequeue_batch'
        for k in range(count):
            yield dest,'run_queue_enqueue'
            yield dest,'mpsc_queue_batch_next'
            if epoch>=count and k==count-2:
                yield dest,'migration_gap'
                yield extra,'link_job'
        yield dest,'mpsc_queue_dequeue_batch'
        for _ in range(count):
            yield dest,'run_queue_dequeue'
            yield dest,'Switch_context'
            if not epoch:
                yield dest,'relay'
            yield dest,'resume_job'
            yield dest,'Switch_context'


def trace_events(text,points):
    events = []
    lines = text.splitlines()
    for j,line in enumerate(lines):
        if match := re.match(r'Taking exception \d+ \[IRQ\] on CPU (\d+)',line):
            events.append((int(match[1]),'IRQ'))
        elif match := re.match(r'Trace (\d+): (\S+).*?\[[0-9a-fA-F]+/([0-9a-fA-F]+)/',line):
            # QEMU logs a translation block before attempting to enter it.
            # A stop marker has no CPU ID. Only pair adjacent lines with
            # matching host block and guest PC. Never deduplicate retries.
            if j+1<len(lines) and lines[j+1].startswith('Stopped execution of TB chain before '):
                stop=re.match(r'Stopped execution of TB chain before (0x[0-9a-fA-F]+) \[([0-9a-fA-F]+)\]',
                              lines[j+1])
                if stop and stop[1]==match[2] and int(stop[2],16)==int(match[3],16):
                    continue
            events.append((int(match[1]),points.get(int(match[3],16))))
    return events


def verify_trace(text,points,count,migrate=False):
    events = trace_events(text,points)
    order = migration_order(count) if migrate else trace_order(count)
    index = 0
    for cpu,name in order:
        pending = set(cpu) if isinstance(cpu,set) else {cpu}
        while pending:
            event = events[index] if index<len(events) else None
            if not event or event[1]!=name or event[0] not in pending:
                raise ValueError(f'SMP event {index}: got {event}, expected {name} on {pending}')
            pending.remove(event[0])
            index += 1
    if index!=len(events):
        raise ValueError(f'Extra SMP event {index}: {events[index]}')


def boot(count,method,hz=19200000,trace=False,migrate=False,*,parallel=False,timeslice=False,stream=False,smpwait=False,interlock=False,rearm=False,hotplug=False):
    if sum((parallel,migrate,timeslice,stream,smpwait,interlock,rearm,hotplug))>1:
        raise ValueError('Choose only one SMP image')
    (migration_expected if migrate else expected)(count,method,hz)
    kind = 'parallel' if parallel else 'migrate' if migrate else 'smp'
    if timeslice:
        kind = 'timeslice'
    if stream or smpwait:
        kind = 'smpwait' if smpwait else 'stream'
    if interlock:
        kind = 'interlock'
    if rearm:
        kind = 'rearm'
    if hotplug:
        kind = 'hotplug'
    name = f'{kind}{count}-{method}-{hz}'
    target = f'out/virt/{kind}{count}.elf'
    elf = build_manifest.require([target])[target]
    virt = 'on' if method=='smc' else 'off'
    command = ['qemu-system-aarch64','-machine',f'virt,acpi=off,gic-version=3,virtualization={virt}',
               '-cpu',f'cortex-a72,cntfrq={hz}','-smp',str(count),'-accel','tcg,thread=multi',
               '-m','512','-nic','none','-nographic','-monitor','none','-no-reboot']
    with tempfile.TemporaryDirectory() as tmp:
        dtb = Path(tmp)/'virt.dtb'
        dump = command.copy()
        dump[dump.index('-machine')+1] += ',dumpdtb='+str(dtb)
        subprocess.run(dump,check=True,timeout=15,capture_output=True)
        check_virt(nodes(dtb.read_bytes()),count,method)
        if trace:
            points = trace_points(elf,migrate,parallel,timeslice,stream,smpwait,interlock,rearm,hotplug)
            filters = ','.join(f'{pc:#x}..{pc+3:#x}' for pc in points)
            log = Path(tmp)/'trace.log'
            command.extend(['-d','int,exec,nochain','-dfilter',filters,'-D',str(log)])
        try:
            result = subprocess.run([*command,'-kernel',str(elf)],capture_output=True,timeout=20,text=True)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(name+' timed out during SMP execution') from exc
        (OUT/(name+'.log')).write_text(result.stdout)
        if result.returncode:
            raise RuntimeError(name+' QEMU failed: '+result.stderr[-300:])
        if stream or smpwait:
            events = xnu_stream.decode(result.stdout,count,method,hz,smpwait=smpwait)
            stats = xnu_stream.replay(events,count,hz,smpwait=smpwait)
            if trace:
                xnu_stream.verify_trace(events,trace_events(log.read_text(),points),count,smpwait=smpwait)
            label = f"continuous scheduling, {stats['WAKE']} wakes, {stats['steals']} steals"
            if smpwait:
                label = f"XNU FIFO, {stats['event_wins']} event wins, {stats['timeout_wins']} timeout wins"
        elif interlock:
            record = read_record(result.stdout,xnu_interlock.fields(count,method,hz))
            stats = xnu_interlock.verify(record,count)
            if trace:
                xnu_interlock.verify_trace(record,count,trace_events(log.read_text(),points))
            label = f"XNU independent locks, {stats['deferred']} reservations, {stats['inline']} inline wakes"
        elif hotplug:
            record = read_record(result.stdout,xnu_hotplug.fields(count,method,hz))
            stats = xnu_hotplug.verify(record,count,hz)
            if trace:
                raw=log.read_text()
                events=trace_events(raw,points)
                try:
                    xnu_hotplug.verify_trace(record,count,events)
                except ValueError as exc:
                    # QEMU's temporary trace disappears on return. Keep a
                    # matched snapshot even if the next boot rewrites the UART log.
                    folder=Path(tempfile.mkdtemp(prefix=name+'-failure-',dir=OUT))
                    (folder/'uart.log').write_text(result.stdout)
                    (folder/'trace.log').write_text(raw)
                    (folder/'events.log').write_text(str(exc)+'\n'+''.join(
                        f'{j} CPU {cpu} {fn}\n' for j,(cpu,fn) in enumerate(events)))
                    raise ValueError(f'{name}: {exc}. Logs in {folder}') from exc
            label = (f"PSCI {stats['restarts']} restarts, {stats['moved']} XNU timers drained, "
                     f"{stats['local']} local callbacks, {stats['batches']} batches, "
                     f"{stats['waiters']} batch waiters, {stats['in_scan_writers']} writers during expiry, "
                     f"{stats['remote_cancel']} remote cancel, {stats['contended']} contested handoffs, "
                     f"{stats['replacement_fires']} replacement fire")
        elif rearm:
            record = read_record(result.stdout,xnu_rearm.fields(count,method,hz))
            stats = xnu_rearm.verify(record,count,hz)
            if trace:
                xnu_rearm.verify_trace(record,count,trace_events(log.read_text(),points))
            label = (f"XNU timer IRQ, {stats['moves']} thread moves, {stats['migrated']} timers moved, "
                     f"{stats['remote_cancels']} remote cancels, {stats['stale']} stale callbacks, "
                     f"{stats['detached']} async dequeues, {stats['replacements']} replacement fires")
        elif parallel or timeslice:
            model = xnu_timeslice if timeslice else xnu_parallel
            data = read_record(result.stdout,model.fields(count,method,hz))
            rows = model.verify(data,count)
            if trace:
                model.verify_trace(trace_events(log.read_text(),points),rows)
            label = 'Timer, queue balance and ERET' if timeslice else 'XNU parallel scheduling and SGI preemption'
        else:
            verify(result.stdout,count,method,hz,migrate)
            if trace:
                verify_trace(log.read_text(),points,count,migrate)
            label = 'XNU MPSC, run queue and migration' if migrate else 'PSCI, XNU contexts and SGI'
    print(name,label+(' trace' if trace else ''),'OK')


def run(trace=False,rates=xnu_timer.RATES):
    build_manifest.require(images())
    for count in SIZES:
        for method in METHODS:
            for hz in rates:
                boot(count,method,hz,trace)
                boot(count,method,hz,trace,migrate=True)
                boot(count,method,hz,trace,parallel=True)
                boot(count,method,hz,trace,timeslice=True)
                boot(count,method,hz,trace,stream=True)
                boot(count,method,hz,trace,smpwait=True)
                boot(count,method,hz,trace,interlock=True)
                boot(count,method,hz,trace,rearm=True)
                boot(count,method,hz,trace,hotplug=True)


if __name__=='__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',action='store_true',help='build from diagnostic_sources.py --entry objects')
    parser.add_argument('--trace',action='store_true',help='verify QEMU per-CPU execution and IRQ order')
    args = parser.parse_args()
    try:
        if args.build:
            build()
        run(args.trace)
    except build_manifest.StaleBuild as exc:
        print(exc,file=sys.stderr)
        sys.exit(1)
