"""Validate XNU queue handoff and physical vCPU restarts on QEMU virt."""
from collections import Counter
from itertools import zip_longest

CYCLES = 2
SYMBOLS = set("""
    hp_init restart_cpu offline_cpu hp_depart timer_call_enter_with_leeway
    timer_call_cancel timer_queue_assign timer_call_entry_dequeue timer_queue_cancel
    timer_call_entry_enqueue_deadline ml_cpu_down timer_queue_shutdown hp_xcall
    notify_boot hp_dispatch timer_queue_expire_local timer_queue_expire
    timer_queue_expire_with_options migrated_callback power_on hp_rejoin
    local_callback hp_check_local timer_call_entry_dequeue_async
""".split())
TIMES = 'start due notified sgi ppi drained off on cookie joined local_due local_irq'.split()


def fields(count,method,hz):
    if count not in (2,4,8) or method not in ('hvc','smc') or hz not in (19200000,62500000):
        raise ValueError('Invalid hotplug profile')
    data = dict(magic=0x43325148504c0001,cpus=count,psci=range(2,0x80000000),
                cntfrq=hz,cycles=CYCLES)
    for i in range(count):
        n = (count-1)*CYCLES
        cpu = dict(affinity=i,entry=1 if method=='hvc' else 2,final=int(i!=0),
                   irq=CYCLES if i else range(n,n+count))
        data.update({f'cpu{i}.{key}':v for key,v in cpu.items()})
    for i in range(1,count):
        for g in range(1,CYCLES+1):
            values = dict.fromkeys(TIMES,range(1,1<<64))
            values.update(ppi=range(1<<64),cookie=0xc200+i+(g<<16),order=21,fires=g,offline=1,online=0)
            data.update({f'cpu{i}.{g}.{key}':v for key,v in values.items()})
    data['end']=0x48504c20454e4400
    return data


def verify(record,count,hz):
    last = 0
    stats = Counter()
    for g in range(1,CYCLES+1):
        for i in range(1,count):
            prefix = f'cpu{i}.{g}.'
            start,due,notified,sgi,ppi,drained,off,on,_,joined,local,irq = (
                record[prefix+key] for key in TIMES)
            if due-start!=(0 if g==1 else hz//100) or local-joined!=hz//1000:
                raise ValueError(prefix+'timer interval')
            if not last<=start<=notified<=sgi<=drained<=off<=on<=joined<local<=irq:
                raise ValueError(prefix+'power or interrupt order')
            if drained<due or (ppi and not sgi<due<=ppi<=drained):
                raise ValueError(prefix+'forwarded deadline')
            last=irq
            stats.update(restarts=1,moved=2,local=1,deferred=int(bool(ppi)),immediate=int(not ppi))
    if record['cpu0.irq']!=stats['restarts']+stats['deferred']:
        raise ValueError('boot IRQ total')
    return stats


BOOT = ['install_cpu','machine_load_context','idle']
ENTER = ['timer_call_enter_with_leeway','timer_queue_assign','timer_call_entry_enqueue_deadline']
DRAIN = ['timer_call_entry_dequeue','timer_queue_assign','timer_call_entry_enqueue_deadline']
DEPART = (['offline_cpu','hp_depart']+ENTER*3+
          ['timer_call_cancel','timer_call_entry_dequeue','timer_queue_cancel',
           'ml_cpu_down','timer_queue_shutdown']+DRAIN*2+['hp_xcall','notify_boot'])
SERVICE = ['IRQ','receive_sgi','hp_dispatch','timer_queue_expire_local',
           'timer_queue_expire','timer_queue_expire_with_options']
JOIN = BOOT+['hp_rejoin']+ENTER+SERVICE+['timer_call_entry_dequeue','local_callback','hp_check_local']


def expected_trace(record,count):
    # CPU 0 starts each secondary in order. Other cores wait for a request.
    for i in range(count):
        for event in BOOT+['hp_init']:
            yield i,event
    for g in range(1,CYCLES+1):
        for i in range(1,count):
            yield 0,'restart_cpu'
            for event in DEPART:
                yield i,event
            scans = 2 if record[f'cpu{i}.{g}.ppi'] else 1
            for event in SERVICE*scans+['timer_call_entry_dequeue','migrated_callback']*2:
                yield 0,event
            yield 0,'power_on'
            for event in JOIN:
                yield i,event


def verify_trace(record,count,events):
    for j,(expected,seen) in enumerate(zip_longest(expected_trace(record,count),events)):
        if expected!=seen:
            raise ValueError(f'Hotplug event {j} expected {expected}, observed {seen}')
