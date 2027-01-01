"""Decode the parallel SMP probe without prescribing a winning CPU."""
CSW = 'sched_traditional_processor_csw_check'
SYMBOLS = {'low_compute','parallel_pull','parallel_empty','parallel_choose','parallel_seed',
           'parallel_restore','high_entry','compute','resumed',CSW,'run_queue_dequeue','run_queue_enqueue'}


def fields(n,method,hz):
    count = n*(n-1)
    data = dict(magic=0x4332515041520001,cpus=n,psci=range(2,0x80000000),cntfrq=hz,
                issued=count,served=count)
    for i in range(n):
        cpu = dict(affinity=i,entry_el=2 if method=='smc' else 1,sent=2*n-1,irq=2*n-1,
                   eoi=2*n-1,preempt=n,restored=n,pulls=n-1,order=range(1,1<<(4*n)),
                   pcs=range(1,1<<9),offline=int(i!=0))
        data.update({f'cpu{i}.{key}':v for key,v in cpu.items()})
        job = dict(phase=3*n,visited=range(1,1<<n),digest=range(1<<64))
        data.update({f'job{i}.{key}':v for key,v in job.items()})
    data['end'] = 0x50415220454e4400
    return data


def verify(record,n):
    """Each row maps a CPU to a job. Recompute the work in job order."""
    tokens = [0x8100+j for j in range(n)]
    masks = [0]*n
    rows = []
    for donor in range(n):
        shift = 4*(n-donor-1)
        row = [((record[f'cpu{i}.order']>>shift)&15)-1 for i in range(n)]
        if sorted(row)!=list(range(n)) or row[donor]!=0:
            raise ValueError(f'Donor {donor}: invalid dispatch {row}')
        rows.append(row)
        for cpu,job in enumerate(row):
            masks[job] |= 1<<cpu
            base = ((donor+1)<<16)|(cpu<<8)
            for k in range(base,base+256):
                tokens[job] = ((tokens[job]^k)*0x100000001b3) & ((1<<64)-1)
    for j in range(n):
        if record[f'job{j}.visited']!=masks[j] or record[f'job{j}.digest']!=tokens[j]:
            raise ValueError(f'Parallel job {j} CPU mask or computation mismatch')
    return rows


def cpu_order(n,cpu):
    yield from ('install_cpu','machine_load_context','idle','Switch_context','relay')
    for donor in range(n):
        if cpu==donor:
            yield from ('parallel_seed','parallel_empty',CSW)
            yield from ['run_queue_enqueue']*n
            yield 'low_compute'
        else:
            yield from ('low_compute','IRQ','receive_sgi','parallel_empty',CSW)
        yield from ('IRQ','receive_sgi')
        if cpu!=donor:
            yield from ('parallel_pull','run_queue_dequeue','run_queue_enqueue')
        yield from ('parallel_choose',CSW,'run_queue_dequeue','Switch_context')
        if not donor:
            yield 'high_entry'
        yield from ('compute','Switch_context','parallel_restore','resumed')
    yield 'Switch_context'


def verify_trace(events,rows):
    """Verify per-CPU paths and cross-CPU dependencies, allowing interleaving."""
    n = len(rows)
    positions = {i:{} for i in range(n)}
    for k,(i,name) in enumerate(events):
        if i not in positions:
            raise ValueError(f'Unknown CPU {i}')
        positions[i].setdefault(name,[]).append(k)
    for i in range(n):
        if [name for cpu,name in events if cpu==i]!=list(cpu_order(n,i)):
            raise ValueError(f'CPU {i} parallel instruction order')
    pulls = [i for i,name in events if name=='parallel_pull']
    for d,row in enumerate(rows):
        start = d*(n-1)
        if [row[i] for i in pulls[start:start+n-1]]!=list(range(n-1,0,-1)):
            raise ValueError(f'Donor {d} ticket order differs from serial dispatch')
        # For every CPU the switches are idle->low, then two per batch,
        # and finally low->idle. No high worker can exit before all start.
        entered = [p['Switch_context'][1+2*d] for p in positions.values()]
        left = [p['Switch_context'][2+2*d] for p in positions.values()]
        work = [p['compute'][d] for p in positions.values()]
        if max(entered)>=min(work) or max(work)>=min(left):
            raise ValueError(f'Donor {d} workers did not overlap')
        for i,p in positions.items():
            if i!=d and not (p['parallel_empty'][d]<positions[d]['parallel_seed'][0]
                             < p['parallel_pull'][d-int(i<d)] < entered[i] < entered[d]):
                raise ValueError(f'CPU {i} invalid pull window for donor {d}')
        if d and max(p['resumed'][d-1] for p in positions.values())>=min(
                p['low_compute'][d] for p in positions.values()):
            raise ValueError('A batch started before all interrupted threads resumed')
