"""Replay timer-driven run-queue operations independently of the QEMU guest."""
from collections import deque
from dataclasses import dataclass

QUANTA = 4
CSW = 'sched_traditional_processor_csw_check'
SYMBOLS = {'low_compute','slice_prepare','slice_expire',CSW,'receive_timer',
           'partner','slice_offer','slice_balance','slice_take','run_queue_enqueue',
           'run_queue_dequeue','resume_frame','resumed'}
MASK = (1<<64)-1


def fields(n,method,hz):
    count = 2*QUANTA*n
    data = dict(magic=0x4332515449430001,cpus=n,psci=range(2,0x80000000),cntfrq=hz,
                issued=count,served=count)
    for r in range(QUANTA):
        data[f'first{r}'] = range(1,n+1)
        ticks = hz//(500 if r%2 else 1000)
        for i in range(n):
            values = dict(route=range(10<<32),ticks=ticks,elapsed=range(ticks,1<<64),
                          counter=range(1,1<<64))
            data.update({f'r{r}.cpu{i}.{key}':v for key,v in values.items()})
    for i in range(n):
        cpu = dict(affinity=i,entry_el=2 if method=='smc' else 1,irq=QUANTA,eoi=QUANTA,
                   restored=QUANTA,offline=int(i!=0))
        data.update({f'cpu{i}.{key}':v for key,v in cpu.items()})
        job = dict(phase=3*QUANTA,moves=range(1,QUANTA),visited=range(1,1<<n),history=range(1<<64))
        data.update({f'job{i}.{key}':v for key,v in job.items()})
    data['end'] = 0x54494320454e4400
    return data


@dataclass(frozen=True)
class Sample:
    before: int
    after: int
    offer: int
    pull: int
    target: int
    transfer: int
    pc: int

    @classmethod
    def decode(cls,word):
        return cls(word&15,word>>4&15,word>>8&15,word>>12&15,
                   word>>16&255,word>>24&255,word>>32)


def ticket_order(row,key):
    tickets = [getattr(s,key) for s in row]
    if sorted(tickets)!=list(range(len(row))):
        raise ValueError(f'Duplicate or invalid {key} ticket')
    return sorted(range(len(row)),key=tickets.__getitem__)


def verify(record,n):
    current = list(range(n))
    history = [0]*n
    visits = [1<<i for i in current]
    moves = [0]*n
    rows = []
    for r in range(QUANTA):
        hot = record[f'first{r}']-1
        row = [Sample.decode(record[f'r{r}.cpu{i}.route']) for i in range(n)]
        rows.append(row)
        if [s.before for s in row]!=current:
            raise ValueError(f'Round {r}: interrupted job mismatch')
        queues = [deque() for _ in range(n)]
        for i in ticket_order(row,'offer'):
            target = (i,hot,(hot+i%(n//2))%n,(i+1)%n)[r]
            if row[i].target!=target:
                raise ValueError(f'Round {r}: bad initial queue for CPU {i}')
            queues[target].append(current[i])
        for i in ticket_order(row,'pull'):
            transfer = 0
            if not queues[i]:
                depth = max(map(len,queues))
                donor = next(j for j,q in enumerate(queues) if len(q)==depth)
                if depth<2:
                    raise ValueError('No surplus work')
                transfer = ((donor+1)<<4)|depth
                queues[i].append(queues[donor].popleft())
            if row[i].transfer!=transfer:
                raise ValueError(f'Round {r}: donor or depth mismatch on CPU {i}')
        if any(len(q)!=1 for q in queues):
            raise ValueError('Unbalanced queues')
        assigned = [q[0] for q in queues]
        if [s.after for s in row]!=assigned:
            raise ValueError(f'Round {r}: wrong FIFO dispatch')
        for src,job in enumerate(current):
            dest = assigned.index(job)
            moves[job] += dest!=src
            visits[job] |= 1<<dest
            # PC 0 and the enable ISB precede ADD. From PC 5 onward,
            # LDAR has already seen the old release flag for this iteration.
            count = record[f'r{r}.cpu{src}.counter'] + int(row[src].pc in (0,5,6,7,8,9))
            history[job] = (257*history[job]+(count^(dest<<8)^r)) & MASK
        current = assigned
    for j in range(n):
        for field,values in [('moves',moves),('visited',visits),('history',history)]:
            if record[f'job{j}.{field}']!=values[j]:
                raise ValueError(f'Job {j} {field} mismatch')
    return rows


def path(rows,i):
    yield from ('install_cpu','machine_load_context','idle','Switch_context','relay')
    for r,row in enumerate(rows):
        yield from ('slice_prepare','run_queue_enqueue',CSW,'low_compute','IRQ','receive_timer',
                    'slice_expire',CSW,'run_queue_dequeue','Switch_context')
        if not r:
            yield 'partner'
        yield from ('slice_offer','run_queue_enqueue','slice_balance')
        if row[i].transfer:
            yield from ('run_queue_dequeue','run_queue_enqueue')
        yield from ('slice_take','run_queue_dequeue','Switch_context','resume_frame','resumed')
    yield 'Switch_context'


def verify_trace(events,rows):
    n = len(rows[0])
    positions = [{} for _ in range(n)]
    for k,(i,name) in enumerate(events):
        if i<0 or i>=n:
            raise ValueError('Unknown time-slice CPU')
        positions[i].setdefault(name,[]).append(k)
    for i in range(n):
        if [name for cpu,name in events if cpu==i]!=list(path(rows,i)):
            raise ValueError(f'CPU {i} timer trace order')
    for r,row in enumerate(rows):
        for event,key in [('slice_offer','offer'),('slice_balance','pull')]:
            actual = sorted(range(n),key=lambda i: positions[i][event][r])
            if actual!=ticket_order(row,key):
                raise ValueError(f'Round {r}: {event} trace disagrees with tickets')
        # A transferable context cannot be published before Switch_context
        # saved its stack. No new time slice can begin before all returns.
        phases = [[p['Switch_context'][1+2*r] for p in positions]]
        for name in ('slice_offer','slice_balance','slice_take'):
            phases.append([p[name][r] for p in positions])
        if any(max(a)>=min(b) for a,b in zip(phases,phases[1:])):
            raise ValueError(f'Round {r}: overlapping queue phases')
        if r and max(p['resumed'][r-1] for p in positions)>=min(p['slice_prepare'][r] for p in positions):
            raise ValueError(f'Round {r}: premature rearm')
