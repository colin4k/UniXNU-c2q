"""Validate XNU queue handoff and PSCI vCPU restarts on QEMU virt."""
from collections import Counter
from itertools import islice

SERIAL = 2
CYCLES = 4
SYMBOLS = set("""
    handoff_edit handoff_callback hp_moving hp_contended hp_publish
    hp_live_begin hp_live_depart hp_live_scan hp_live_locked hp_live_signal
    seed_callback live_callback canceled_callback scan_locked edit_queued check_detached
    restart_batch hp_ticket hp_batch_check hp_arrive
    hp_init restart_cpu offline_cpu hp_depart timer_call_enter_with_leeway
    timer_call_cancel timer_queue_assign timer_call_entry_dequeue timer_queue_cancel
    timer_call_entry_enqueue_deadline ml_cpu_down timer_queue_shutdown hp_xcall
    notify_boot hp_dispatch timer_queue_expire_local timer_queue_expire
    timer_queue_expire_with_options migrated_callback power_on hp_rejoin
    local_callback hp_check_local timer_call_entry_dequeue_async
""".split())
TIMES = 'start due notified sgi ppi drained off on cookie joined local_due local_irq'.split()


HANDOFF = ('entered miss armed replaced exited held blocked published '
           'acquired edited fired done').split()


def fields(count,method,hz):
    if count not in (2,4,8) or method not in ('hvc','smc') or hz not in (19200000,62500000):
        raise ValueError('Invalid hotplug profile')
    data = dict(magic=0x43325148504c0004,cpus=count,psci=range(2,0x80000000),
                cntfrq=hz,cycles=CYCLES)
    # One SGI per serial transfer or batch, then at most one PPI per future deadline.
    n = (count-1)*SERIAL + (CYCLES-SERIAL)
    for i in range(count):
        cpu = dict(affinity=i,entry=1 if method=='hvc' else 2,final=int(i!=0),
                   irq=CYCLES if i else range(n+1,n+count+3))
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
    moved=2*(count-1)
    for name in ('start due canceled locked seed published first returned last').split():
        data['live.'+name]=range(1,1<<64)
    for name in ('initial','after_sgi'):
        data['live.'+name]=range(moved-1,moved+1)
    data.update({'live.skips':1,'live.detached':1,'live.writers':(1<<count)-2,
                 'live.deliveries':range(1,1<<(4*moved))})
    for i in range(1,count):
        data[f'live.cpu{i}.tickets']=range(1<<16)
    for name in ('sgi','ppi','drained'):
        data['live.'+name]=range(1<<64)
    for g in (1,2):
        for name in HANDOFF:
            data[f'handoff{g}.{name}']=0 if g==1 and name=='fired' else range(1,1<<64)
        data[f'handoff{g}.sequence']=1 if g==1 else 14
    data['end']=0x48504c20454e4400
    return data


def ticket_order(record,count,g):
    n=count-1
    order=[None]*(2*n)
    for i in range(1,count):
        key=f'cpu{i}.{g}' if g!='live' else f'live.cpu{i}'
        pair=record[key+'.tickets']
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


def verify_live(record,count,hz,previous):
    r={key[5:]:v for key,v in record.items() if key.startswith('live.')}
    n=count-1
    ticket_order(record,count,'live')
    times=[previous]+[r[k] for k in 'start canceled locked seed published first returned sgi drained'.split()]
    if times!=sorted(times) or r['due']-r['start']!=hz//40:
        raise ValueError('Live scan timing')
    # All second timers precede every first timer. CPU 1 owns the last one.
    codes=list(range(2,2*n+1,2))+list(range(2*n-1,0,-2))
    if f"{r['deliveries']:x}"!=''.join(f'{code:x}' for code in codes):
        raise ValueError('Mixed deadline order')
    last=r['last']
    if last<max(r['due'],r['first']) or last>r['drained']:
        raise ValueError('Live final deadline')
    if r['initial']==2*n:
        valid=r['after_sgi']==2*n and not r['ppi'] and last<=r['returned']
        stage='in_scan'
    elif r['after_sgi']==2*n:
        valid=not r['ppi'] and r['sgi']<=last
        stage='at_sgi'
    else:
        valid=r['sgi']<r['due']<=r['ppi']<=last
        stage='at_ppi'
    if record['cpu0.entry']==1:
        valid=valid and (stage=='in_scan' if hz==19200000 else r['sgi']>=r['due'])
    if not valid:
        raise ValueError('Live scan or IRQ order')
    return Counter({stage:1,'remote_cancel':1,'in_scan_writers':n,'moved':2*n})


def verify_handoffs(record):
    for g in (1,2):
        stamps=[record[f'cpu1.{g}.start']]
        stamps.extend(record[f'handoff{g}.{field}'] for field in HANDOFF
                      if field!='fired' or g==2)
        stamps.append(record[f'cpu1.{g}.notified'])
        if stamps!=sorted(stamps):
            raise ValueError(f'Handoff {g} callback, lock or shutdown order')
    # These two queue transfers are counted separately from ordinary timers.
    return Counter(inflight_misses=2,contended=2,canceled_after_move=1,replacement_fires=1)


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
    stats.update(verify_handoffs(record))
    stats.update(verify_live(record,count,hz,last))
    expected=stats['immediate']+2*stats['deferred']+1+stats['at_ppi']
    if record['cpu0.irq']!=expected:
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


def handoff_trace(g):
    # CPU 0 runs the original callback while CPU 1 cancels and re-registers.
    for name in LEAVE[:2]+['handoff_edit']:
        yield 1,name
    for name in ENTER+SERVICE[3:]+['timer_call_entry_dequeue','handoff_callback']:
        yield 0,name
    for name in ['timer_call_cancel']+ENTER*2+LEAVE[2:]+DRAIN[:2]+['hp_moving']:
        yield 1,name
    # Both paths block on the same call lock after the source dequeue.
    for name in (['timer_call_cancel'] if g==1 else ENTER[:2])+['hp_contended']:
        yield 0,name
    yield 1,'timer_call_entry_enqueue_deadline'
    yield 1,'hp_publish'
    if g==1:
        tail=['timer_call_entry_dequeue','timer_queue_cancel','timer_call_cancel']+SERVICE[3:]
    else:
        tail=ENTER[2:]+SERVICE[3:]+['timer_call_entry_dequeue','handoff_callback']
    for name in tail:
        yield 0,name
    for name in DRAIN*2+NOTIFY:
        yield 1,name


def serial_trace(record,count):
    # CPU 0 starts each secondary in order. Other cores wait for a request.
    for i in range(count):
        for event in BOOT+['hp_init']:
            yield i,event
    for g in range(1,SERIAL+1):
        for i in range(1,count):
            yield 0,'restart_cpu'
            if i==1:
                yield from handoff_trace(g)
            else:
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
    verify_live_trace(record,count,list(stream))


def live_paths(record,count):
    fired=['timer_call_entry_dequeue','live_callback']
    initial=record['live.initial']
    after=record['live.after_sgi']
    boot=(['hp_live_begin']+ENTER+['hp_live_scan','timer_call_cancel','edit_queued',
          'check_detached','timer_queue_cancel','timer_call_cancel']+SERVICE[3:]+
          ['hp_live_locked','timer_call_entry_dequeue','seed_callback']+fired*initial+
          SERVICE+fired*(after-initial))
    if record['live.ppi']:
        boot+=SERVICE+fired
    paths=[boot]
    for i in range(1,count):
        collision=['scan_locked','timer_call_entry_dequeue_async'] if i==1 else []
        paths.append(['hp_live_depart']+ENTER*(2+int(i==1))+['ml_cpu_down','timer_queue_shutdown']+
                     collision+BATCH_DRAIN*2+['hp_xcall','hp_live_signal'])
    return paths


def verify_live_trace(record,count,events):
    paths=live_paths(record,count)
    for i,path in enumerate(paths):
        actual=[name for cpu,name in events if cpu==i]
        if actual!=path:
            k=next((j for j,pair in enumerate(zip(path,actual)) if pair[0]!=pair[1]),
                   min(len(path),len(actual)))
            raise ValueError(f'Live CPU {i} event {k} expected {path[k:k+3]}, got {actual[k:k+3]}')
    if len(events)!=sum(map(len,paths)):
        raise ValueError('Live trace contains an unknown CPU')
    def pos(i,name):
        return events.index((i,name))
    # Neither valid totals nor independent per-CPU paths prove a collision.
    if not (pos(1,'scan_locked')<pos(0,'timer_call_cancel')<pos(0,'edit_queued')<
            pos(1,'timer_call_entry_dequeue_async')<pos(0,'check_detached')):
        raise ValueError('Shutdown cancellation order')
    writers=range(1,count)
    if pos(0,'timer_call_entry_enqueue_deadline')>=min(pos(i,'hp_live_depart') for i in writers):
        raise ValueError('Shutdown before seed registration')
    tickets=[pos(i,'hp_ticket') for i in writers]
    seed=pos(0,'timer_call_entry_dequeue')
    if not pos(0,'hp_live_locked')<min(tickets)<=max(tickets)<seed:
        raise ValueError('Writers did not queue during scan')
    inserts=[i for j,(i,fn) in enumerate(events)
             if i and fn=='timer_call_entry_enqueue_deadline' and j>tickets[i-1]]
    if inserts!=ticket_order(record,count,'live'):
        raise ValueError('Live insertion order')
    if not (max(pos(i,'hp_live_signal') for i in writers)<pos(0,'live_callback')):
        raise ValueError('Dispatch before publication')
    if any(i and fn=='timer_call_entry_enqueue_deadline' and tickets[i-1]<j<seed
           for j,(i,fn) in enumerate(events)):
        raise ValueError('Insert while scanner holds lock')
