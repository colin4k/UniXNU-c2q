"""Validate XNU queue handoff and PSCI vCPU restarts on QEMU virt."""
from collections import Counter
from itertools import islice

SERIAL = 2
CYCLES = 4
SYMBOLS = set("""
    restart_batch hp_ticket hp_batch_check hp_arrive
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
    data = dict(magic=0x43325148504c0002,cpus=count,psci=range(2,0x80000000),
                cntfrq=hz,cycles=CYCLES)
    # One SGI per serial transfer or batch, then at most one PPI per future deadline.
    n = (count-1)*SERIAL + (CYCLES-SERIAL)
    for i in range(count):
        cpu = dict(affinity=i,entry=1 if method=='hvc' else 2,final=int(i!=0),
                   irq=CYCLES if i else range(n,n+count+1))
        data.update({f'cpu{i}.{key}':v for key,v in cpu.items()})
    for i in range(1,count):
        for g in range(1,CYCLES+1):
            values = dict.fromkeys(TIMES,range(1,1<<64))
            values.update(ppi=range(1<<64),cookie=0xc200+i+(g<<16),order=21,fires=g,offline=1,online=0)
            if g>SERIAL:
                values.update(order=range(12,22,9),tickets=range(1<<16))  # 12 or 21
            data.update({f'cpu{i}.{g}.{key}':v for key,v in values.items()})
    for g in range(SERIAL+1,CYCLES+1):
        data[f'batch{g}.deliveries']=range(1,1<<(8*(count-1)))
    data['end']=0x48504c20454e4400
    return data


def ticket_order(record,count,g):
    n=count-1
    order=[None]*(2*n)
    for i in range(1,count):
        pair=record[f'cpu{i}.{g}.tickets']
        for phase,t in enumerate((pair&255,pair>>8)):
            if not phase*n<=t<(phase+1)*n or order[t] is not None:
                raise ValueError(f'batch {g} invalid or repeated ticket {t}')
            order[t]=i
    return order


def check_deliveries(record,count,g):
    # A nibble identifies both the source CPU and which of its two calls fired.
    codes=f"{record[f'batch{g}.deliveries']:x}"
    if sorted(codes)!=list('123456789abcde'[:2*(count-1)]):
        raise ValueError(f'batch {g} lost or duplicate callback')
    for i in range(1,count):
        first=codes.index(f'{2*i-1:x}')
        second=codes.index(f'{2*i:x}')
        if record[f'cpu{i}.{g}.order']!=(12 if first<second else 21):
            raise ValueError(f'batch {g} CPU {i} callback order')


def verify(record,count,hz):
    last = 0
    stats = Counter()
    for g in range(1,CYCLES+1):
        batch=g>SERIAL
        delay=(0,hz//100,0,hz//50)[g-1]
        max_on=max_irq=0
        min_join=1<<64
        for i in range(1,count):
            prefix = f'cpu{i}.{g}.'
            start,due,notified,sgi,ppi,drained,off,on,_,joined,local,irq = (
                record[prefix+key] for key in TIMES)
            if due-start!=delay or local-joined!=hz//1000:
                raise ValueError(prefix+'timer interval')
            if batch:
                ordered=last<=start<=notified<=off<=sgi<=drained<=on<=joined<local<=irq
                if i==1:
                    shared=(start,sgi,ppi,drained)
                elif shared!=(start,sgi,ppi,drained):
                    raise ValueError(prefix+'inconsistent batch timestamps')
                max_on=max(max_on,on)
                min_join=min(min_join,joined)
                max_irq=max(max_irq,irq)
            else:
                ordered=last<=start<=notified<=sgi<=drained<=off<=on<=joined<local<=irq
                last=irq
            if not ordered:
                raise ValueError(prefix+'power or interrupt order')
            if drained<due or (ppi and not sgi<due<=ppi<=drained):
                raise ValueError(prefix+'forwarded deadline')
            stats.update(restarts=1,moved=2,local=1)
            if not batch or i==1:
                stats.update(deferred=int(bool(ppi)),immediate=int(not ppi))
        if batch:
            if max_on>min_join:
                raise ValueError(f'batch {g} early rejoin')
            ticket_order(record,count,g)
            check_deliveries(record,count,g)
            stats.update(batches=1,batch_restarts=count-1,waiters=count-2)
            last=max_irq
    if record['cpu0.irq']!=stats['immediate']+2*stats['deferred']:
        raise ValueError('boot IRQ total')
    return stats


BOOT = ['install_cpu','machine_load_context','idle']
ENTER = ['timer_call_enter_with_leeway','timer_queue_assign','timer_call_entry_enqueue_deadline']
DRAIN = ['timer_call_entry_dequeue','timer_queue_assign','timer_call_entry_enqueue_deadline']
LEAVE = (['offline_cpu','hp_depart']+ENTER*3+
          ['timer_call_cancel','timer_call_entry_dequeue','timer_queue_cancel',
           'ml_cpu_down','timer_queue_shutdown'])
NOTIFY = ['hp_xcall','notify_boot']
DEPART = LEAVE+DRAIN*2+NOTIFY
SERVICE = ['IRQ','receive_sgi','hp_dispatch','timer_queue_expire_local',
           'timer_queue_expire','timer_queue_expire_with_options']
JOIN = BOOT+['hp_rejoin']+ENTER+SERVICE+['timer_call_entry_dequeue','local_callback','hp_check_local']


BATCH_DRAIN=DRAIN[:2]+['hp_ticket']+DRAIN[2:]
BATCH_DEPART=LEAVE+BATCH_DRAIN*2+NOTIFY
BATCH_JOIN=BOOT+['hp_arrive']+JOIN[len(BOOT):]


def serial_trace(record,count):
    # CPU 0 starts each secondary in order. Other cores wait for a request.
    for i in range(count):
        for event in BOOT+['hp_init']:
            yield i,event
    for g in range(1,SERIAL+1):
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


def parallel_phase(events,count,path):
    # Keep each core's exact call sequence but allow arbitrary interleaving.
    phase=list(islice(events,(count-1)*len(path)))
    for i in range(1,count):
        if [name for cpu,name in phase if cpu==i]!=path:
            raise ValueError(f'Hotplug CPU {i} invalid {path[0]} path')
    return phase


def verify_trace(record,count,events):
    stream=iter(events)
    def expect(cpu,event):
        seen=next(stream,None)
        if seen!=(cpu,event):
            raise ValueError(f'Hotplug expected {(cpu,event)}, observed {seen}')

    for cpu,event in serial_trace(record,count):
        expect(cpu,event)
    for g in range(SERIAL+1,CYCLES+1):
        expect(0,'restart_batch')
        departures=parallel_phase(stream,count,BATCH_DEPART)
        tickets=set()
        inserts=[]
        for cpu,name in departures:
            if name=='hp_ticket':
                tickets.add(cpu)
            if name=='timer_call_entry_enqueue_deadline' and cpu in tickets:
                if len(tickets)!=count-1:
                    raise ValueError('Insertion before ticket rendezvous')
                inserts.append(cpu)
        if inserts!=ticket_order(record,count,g):
            raise ValueError('Queue insertion out of ticket order')
        expect(0,'hp_batch_check')
        scans=2 if record[f'cpu1.{g}.ppi'] else 1
        for name in SERVICE*scans+['timer_call_entry_dequeue','migrated_callback']*(2*(count-1)):
            expect(0,name)

        # CPU_ON calls are serial. Each new secondary may start immediately.
        wave=list(islice(stream,(count-1)*(1+len(BATCH_JOIN))))
        powered=arrived=0
        for cpu,name in wave:
            if not cpu:
                if name!='power_on':
                    raise ValueError('Unexpected boot CPU event during restart')
                powered+=1
            elif name=='install_cpu' and cpu>powered:
                raise ValueError('Entry before CPU_ON')
            elif name=='hp_arrive':
                arrived+=1
            elif name=='hp_rejoin' and arrived!=count-1:
                raise ValueError('Rejoin before all CPUs entered')
        if powered!=count-1:
            raise ValueError('Missing or extra CPU_ON')
        parallel_phase((e for e in wave if e[0]),count,BATCH_JOIN)
    if any(True for _ in stream):
        raise ValueError('Trailing hotplug events')
