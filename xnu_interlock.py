"""Check two independent passes through each XNU WaitQ lock ordering."""
from collections import Counter
from itertools import zip_longest

EARLY,SAVED,LATE,TIMEOUT,INVERT,RETRY,RACE,COMMIT = range(8)
TRIALS = 16
SYMBOLS = set("""
    inter_arm inter_commit inter_expire inter_signal inter_result
    waitq_assert_wait64 waitq_thread_insert waitq_wakeup64_one_locked
    waitq_select_queue_add waitq_select_queue_flush waitq_lock waitq_unlock
    lock_waiter unlock_waiter thread_timer_expire clear_wait_internal
    waitq_pull_thread_locked waitq_lock_reserve waitq_lock_wait waitq_thread_remove
    thread_go thread_unblock thread_setrun dispatched run_queue_enqueue run_queue_dequeue
""".split())


def fields(n,method,hz):
    pairs = n//2
    result = dict(magic=0x4332514c434b0001,cpus=n,psci=range(2,0x80000000),
                  cntfrq=hz,trials=TRIALS,tickets=range(4*pairs*TRIALS+1))
    for i in range(n):
        values = dict(affinity=i,entry=2 if method=='smc' else 1,offline=int(i!=0),
                      runs=TRIALS,saved=0 if i%2 else TRIALS-TRIALS//8+1)
        result.update({f'cpu{i}.{k}':v for k,v in values.items()})
    for i in range(0,n,2):
        for k in range(TRIALS):
            result[f'cpu{i}.trial{k}'] = range(256)
    result['end'] = 0x4c434b20454e4400
    return result


def decode(value,mode):
    hit,queued,clear = (bool(value & (1<<i)) for i in range(3))
    path = (value>>3)&3
    drop,retake,cancel = (bool(value & (1<<i)) for i in range(5,8))
    if path>2 or drop!=(path==2) or retake!=drop:
        raise ValueError('reservation handoff')
    if mode!=COMMIT and queued!=(mode not in (EARLY,SAVED)):
        raise ValueError('runnable publication')
    if mode!=RACE and hit!=(mode not in (TIMEOUT,RETRY)):
        raise ValueError('wake winner')
    if TIMEOUT<=mode<=RACE:
        # An event can remove this worker from the queue before the timer
        # acquires the thread lock, but still be waiting to flush TH_WAKING.
        if clear==cancel or (cancel and path) or (not hit and not path) or (hit and path==1):
            raise ValueError('expiry path')
        if mode in (INVERT,RETRY) and path!=2:
            raise ValueError('missing forced contention')
    elif clear or path or cancel:
        raise ValueError('unexpected timer')
    return hit,queued,clear,path,cancel


def verify(record,n):
    stats = Counter()
    for i in range(0,n,2):
        for k in range(TRIALS):
            mode = k%8
            try:
                hit,queued,clear,path,cancel = decode(record[f'cpu{i}.trial{k}'],mode)
            except ValueError as exc:
                raise ValueError(f'CPU {i} trial {k}: {exc}') from exc
            stats['waits']+=1
            stats['queued' if queued else 'inline']+=1
            stats['tickets']+=3+bool(path)  # register, peer, duplicate and optional timeout
            stats['deferred']+=path==2
            stats['rechecked_miss']+=path==2 and hit
            stats['rechecked_remove']+=path==2 and not hit
            stats['cancel']+=cancel
            stats['waking']+=clear and not path
            if mode==COMMIT:
                stats['commit_late' if queued else 'commit_early']+=1
            if mode==RACE:
                stats['event_first' if hit else 'timeout_first']+=1
    if record['tickets']!=stats['tickets']:
        raise ValueError('WaitQ ticket accounting')
    return stats


def paths(value,mode):
    hit,queued,clear,path,cancel = decode(value,mode)
    owner = ['inter_arm','waitq_assert_wait64','waitq_lock','lock_waiter',
             'waitq_thread_insert','unlock_waiter','waitq_unlock']
    if mode!=EARLY:
        owner.extend(('Switch_context','inter_commit','lock_waiter','unlock_waiter'))
    wake = ['thread_go','thread_unblock']
    if cancel:
        wake.append('dispatched')
    if queued:
        wake.extend(('thread_setrun','run_queue_enqueue'))
    if TIMEOUT<=mode<=RACE:
        owner.extend(('inter_expire','thread_timer_expire','lock_waiter'))
        if clear:
            owner.append('clear_wait_internal')
        if path:
            owner.extend(('waitq_pull_thread_locked','waitq_lock_reserve'))
            if path==2:
                owner.extend(('unlock_waiter','waitq_lock_wait','lock_waiter'))
            if not hit:
                owner.append('waitq_thread_remove')
            owner.append('waitq_unlock')
        if not hit:
            owner.extend(wake)
        owner.append('unlock_waiter')
    owner.extend(('inter_result','waitq_lock','waitq_wakeup64_one_locked','waitq_unlock'))
    if queued:
        owner.append('run_queue_dequeue')
    if mode!=EARLY:
        owner.append('Switch_context')

    peer = ['inter_signal','waitq_lock','waitq_wakeup64_one_locked']
    if hit:
        peer.extend(('waitq_select_queue_add','lock_waiter'))
        if not queued:
            peer.extend(wake)
        peer.append('unlock_waiter')
    peer.append('waitq_unlock')
    if hit and queued:
        peer.extend(('waitq_select_queue_flush','lock_waiter',*wake,'unlock_waiter'))
    return owner,peer


def verify_trace(record,n,trace):
    expected = [['install_cpu','machine_load_context','idle'] for _ in range(n)]
    for i in range(0,n,2):
        expected[i].extend(('Switch_context','relay'))
        for k in range(TRIALS):
            owner,peer = paths(record[f'cpu{i}.trial{k}'],k%8)
            expected[i].extend(owner)
            expected[i+1].extend(peer)
        expected[i].append('Switch_context')
    actual = [[] for _ in range(n)]
    positions = [[] for _ in range(n)]
    for index,(i,symbol) in enumerate(trace):
        if not 0<=i<n:
            raise ValueError('unexpected CPU')
        actual[i].append(symbol)
        positions[i].append(index)
    for i in range(n):
        for j,(want,got) in enumerate(zip_longest(expected[i],actual[i],fillvalue='<end>')):
            if want!=got:
                raise ValueError(f'CPU {i} call {j}: expected {want}, observed {got}')
    # Per-CPU traces cannot distinguish a signal sent before the switch
    # from one delivered on the idle stack. Check only guaranteed edges.
    for i in range(0,n,2):
        a,b = 5,3  # bootstrap calls on the worker and peer
        for k in range(TRIALS):
            mode = k%8
            owner,peer = paths(record[f'cpu{i}.trial{k}'],mode)
            check_edges(mode,owner,peer,positions[i][a:a+len(owner)],positions[i+1][b:b+len(peer)])
            a+=len(owner)
            b+=len(peer)


def check_edges(mode,owner,peer,x,y):
    def before(left,right):
        if left>=right:
            raise ValueError(f'cross-CPU order for mode {mode}: {left} before {right} required')

    before(x[owner.index('waitq_unlock')],y[0])
    before(y[-1],x[owner.index('inter_result')])
    if mode==SAVED:
        before(x[owner.index('Switch_context')],y[0])
        before(y[-1],x[owner.index('inter_commit')])
    if LATE<=mode<=RACE:
        before(x[owner.index('unlock_waiter',owner.index('inter_commit'))],y[0])
    if mode==TIMEOUT:
        before(x[owner.index('run_queue_enqueue')],y[0])
    if mode in (INVERT,RETRY):
        reserve=owner.index('waitq_lock_reserve')
        before(y[peer.index('waitq_lock')],x[reserve])
        before(x[reserve],y[peer.index('waitq_wakeup64_one_locked')])
        if mode==INVERT:
            before(y[peer.index('lock_waiter')],x[owner.index('unlock_waiter',reserve)])
        before(y[peer.index('waitq_unlock')],x[owner.index('lock_waiter',reserve)])
    if mode==COMMIT and 'thread_setrun' in peer:
        before(x[owner.index('unlock_waiter',owner.index('inter_commit'))],y[peer.index('thread_go')])
