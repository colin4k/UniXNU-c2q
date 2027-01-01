"""Replay the continuous scheduler's serialized decisions and per-CPU traces."""
from collections import Counter, deque
from dataclasses import dataclass
import re

OPS = '- ARRIVE PICK TICK YIELD RESUME SLEEP WAKE DONE PARK NOTIFY SIGNAL ARM FIRE BURST'.split()
CSW = 'sched_traditional_processor_csw_check'
SERIAL = {'stream_enqueue','stream_expire','stream_detach','run_queue_enqueue','run_queue_dequeue',CSW}
SYMBOLS = SERIAL | {'stream_irq','low_compute','returned'}
STEPS = 3


@dataclass(frozen=True)
class Event:
    time: int
    op: str
    cpu: int
    job: int
    arg: int


def decode(text,n,method,hz):
    lines = text.splitlines()
    if lines and re.fullmatch('bad[0-9a-f]{13}',lines[-1]):
        code = int(lines[-1],16)
        raise ValueError(f'Stream failure CPU {code>>32&255} line/vector {code&65535}')
    if len(lines)<6 or any(not re.fullmatch('[0-9a-f]{16}',line) for line in lines):
        raise ValueError('Malformed stream report')
    words = [int(s,16) for s in lines]
    magic,count,psci,rate,length = words[:5]
    if (magic!=0x433251464c4f0001 or count!=n or not 2<=psci<2**31 or rate!=hz
            or not 0<length<=2048 or len(words)!=6+2*length+3*n or words[-1]!=0x464c4f20454e4400):
        raise ValueError('Stream header, length or trailer')
    events = []
    for k in range(5,5+2*length,2):
        time,word = words[k:k+2]
        op = word>>56
        if not 0<op<len(OPS):
            raise ValueError('Unknown stream event')
        events.append(Event(time,OPS[op],word>>48&255,word>>40&255,word&((1<<40)-1)))
    irqs = Counter(e.cpu for e in events if e.op in ('TICK','SIGNAL','FIRE'))
    tail = words[5+2*length:-1]
    for i in range(n):
        if tail[3*i:3*i+3]!=[2 if method=='smc' else 1,irqs[i],int(i!=0)]:
            raise ValueError(f'CPU {i} entry, IRQ count or shutdown')
    return events


def replay(events,n,hz):
    """Use FIFO queues and virtual timestamps, independent of guest counters."""
    quantum = hz//1000
    queues = [deque() for _ in range(n)]
    current = [None]*n
    state = ['new']*(2*n)
    steps = [0]*(2*n)
    history = [0]*(2*n)
    source,expected,deadline,begin = {},{},{},{}
    parked,notified = set(),set()
    stats = Counter()
    alarm = later = None
    last = arrivals = 0
    for k,e in enumerate(events):
        now,op,i,j,a = e.time,e.op,e.cpu,e.job,e.arg

        def require(ok,reason):
            if not ok:
                raise ValueError(f'Event {k} {op} CPU {i} job {j}: {reason}')

        require(0<=i<n and 0<=j<2*n and now>=last,'identity or clock')
        last = now
        require(i not in parked and (i not in notified or op=='SIGNAL'),'CPU still parked')
        require(not alarm or i!=alarm[0] or op=='FIRE','alarm still pending')
        if op in ('SIGNAL','PARK','NOTIFY','ARM','FIRE'):
            require(j==0 and (not a or op=='NOTIFY'),'control fields')
        if op in ('BURST','TICK','YIELD','RESUME','SLEEP','DONE'):
            require(current[i]==j,'wrong active job')
        if op=='ARRIVE':
            require(j==arrivals and state[j]=='new','arrival order')
            if j==0:
                require(i==a==0 and parked==set(range(1,n)),'startup')
            elif j<=n:
                require(later is not None and i==a==0 and current[i]==0,'first burst')
            else:
                require(later is not None and now>=later and a==n-1,'late arrival deadline')
            arrivals += 1
            if arrivals==2*n:
                later = None
            state[j]='ready'
            queues[a].append(j)
        elif op=='BURST':
            require(i==j==a==0 and arrivals==1 and later is None and now>=begin[j]+quantum,'burst')
            later = now+2*quantum
        elif op=='PICK':
            src = i if queues[i] else max(range(n),key=lambda p:len(queues[p]))
            q = queues[src]
            require(current[i] is None and q and a==(len(q)<<4|src),'queue depth or busiest source')
            require(q.popleft()==j and state[j] in ('ready','paused'),'FIFO or duplicate dispatch')
            stats['steals'] += src!=i
            current[i]=j
            if state[j]=='paused':
                state[j]='return'
                stats['irq_moves'] += source[j]!=i
            else:
                if steps[j]:
                    stats['wake_moves'] += source[j]!=i
                state[j]='compute'
                begin[j]=now
            stats['peak'] = max(stats['peak'],sum(x is not None for x in current))
        elif op=='TICK':
            pc,count,preempt = (a>>1)&15,a>>5,a&1
            require(state[j]=='compute' and now>=begin[j]+quantum and count and pc<=9,'timer or frame')
            require(preempt==bool(queues[i]),'preemption decision')
            if j==0 and not steps[j]:
                require(arrivals>=n+1,'missing asynchronous burst')
            expected[j]=count+int(pc==0 or pc>=5)
            source[j]=i
            state[j]='yield' if preempt else 'return'
        elif op=='YIELD':
            require(state[j]=='yield' and a==i,'preempted stack')
            current[i]=None
            queues[i].append(j)
            state[j]='paused'
        elif op=='RESUME':
            require(state[j]=='return' and a==expected[j],'exception return counter')
            history[j]=history[j]*257+(a^(i<<8)^j^steps[j])
            steps[j]+=1
            state[j]='returned'
        elif op in ('SLEEP','DONE'):
            require(state[j]=='returned','invalid suspension')
            current[i]=None
            if op=='SLEEP':
                require(steps[j]<STEPS and a==quantum*(2+(j+steps[j])%5),'sleep interval')
                deadline[j]=now+a
                source[j]=i
                state[j]='asleep'
            else:
                require(steps[j]==STEPS and a==history[j],'completion or stack history')
                state[j]='done'
        elif op=='WAKE':
            require(state[j]=='asleep' and now>=deadline[j] and a==(j+steps[j])%n,'early or stale wake')
            del deadline[j]
            queues[a].append(j)
            state[j]='ready'
        elif op=='PARK':
            require(current[i] is None and not any(queues),'park with work')
            parked.add(i)
        elif op=='NOTIFY':
            require(parked and a==sum(1<<p for p in parked),'wrong SGI mask')
            notified.update(parked)
            parked.clear()
        elif op=='SIGNAL':
            require(i in notified,'unsolicited SGI')
            notified.remove(i)
        elif op=='ARM':
            pending = list(deadline.values())+([later] if later is not None else [])
            require(not alarm and pending and all(x is None for x in current) and not any(queues),'alarm ownership')
            alarm = i,min(pending)
        elif op=='FIRE':
            require(alarm and i==alarm[0] and now>=alarm[1],'alarm deadline')
            alarm = None
        else:
            raise ValueError('Unknown stream operation')
        stats[op]+=1
    if (state!=['done']*(2*n) or any(queues) or parked or notified or alarm or deadline
            or later or any(j is not None for j in current)):
        raise ValueError('Incomplete stream or lost wakeup')
    return stats


def verify_trace(events,trace,n):
    # Lock-protected XNU calls have a total order. Outside that lock only
    # check each CPU's own order, allowing independent arrivals and returns.
    serial = []
    local = [['install_cpu','machine_load_context','idle'] for _ in range(n)]
    phase = ['new']*(2*n)
    for e in events:
        i,j,op = e.cpu,e.job,e.op
        if op in ('YIELD','SLEEP','DONE'):
            serial.append((i,'stream_detach'))
            local[i].append('Switch_context')
        if op in ('ARRIVE','YIELD','WAKE'):
            serial.extend([(i,'stream_enqueue'),(i,'run_queue_enqueue')])
        if op=='PICK':
            serial.extend([(i,'run_queue_dequeue'),(i,CSW)])
            local[i].append('Switch_context')
            if phase[j]=='new':
                local[i].append('relay')
            if phase[j]!='YIELD':
                local[i].append('low_compute')
        if op in ('YIELD','SLEEP'):
            phase[j]=op
        if op in ('TICK','SIGNAL','FIRE'):
            local[i].extend(('IRQ','stream_irq'))
        if op=='TICK':
            serial.extend([(i,'stream_expire'),(i,CSW)])
        if op=='RESUME':
            local[i].append('returned')
    if any(not 0<=i<n for i,_ in trace):
        raise ValueError('Invalid stream trace CPU')
    if [(i,name) for i,name in trace if name in SERIAL]!=serial:
        raise ValueError('XNU queue operation order')
    for i in range(n):
        if [name for cpu,name in trace if cpu==i and name not in SERIAL]!=local[i]:
            raise ValueError(f'CPU {i} stream context or IRQ trace')
