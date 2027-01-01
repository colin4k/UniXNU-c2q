"""Verify WaitQ rearming, migration and IRQ delivery on paired CPUs."""
from collections import Counter
from itertools import zip_longest

CYCLES = 8
BEFORE_SWITCH,BLOCKED,AFTER_EXPIRY,OVERLAP = range(4)
SYMBOLS = set("""
    timer_call_entry_dequeue_async scan_locked edit_queued check_detached scan_complete
    install_conflict edit_conflict replacement_fire shorten_replacement
    rearm_transfer timer_queue_migrate timer_call_enter_with_leeway timer_queue_assign
    timer_call_entry_enqueue_deadline timer_call_entry_dequeue timer_call_cancel
    timer_queue_cancel rearm_next rearm_expire timer_queue_expire timer_queue_expire_with_options
    migrated_fire rearm_register rearm_block rearm_resume rearm_take rearm_deliver
    rearm_claim rearm_event waitq_assert_wait64 waitq_thread_insert
    schedule_call cancel_call thread_timer_expire clear_wait_internal
    waitq_pull_thread_locked waitq_lock_wait waitq_thread_remove waitq_wakeup64_one
    thread_go thread_unblock thread_setrun run_queue_enqueue run_queue_dequeue
""".split())
METRICS = dict(local_rejects=CYCLES, migrated=2*CYCLES, remote_cancels=CYCLES,
               migrated_fires=CYCLES, dispatches=2*CYCLES,
               migrate_skips=CYCLES//2, expire_skips=CYCLES//2, detached=CYCLES,
               canceled=CYCLES//2, rearmed=CYCLES//2, replacements=CYCLES//2)
TIMES = ('start_a','due_a','irq_a','start_b','due_b','irq_b','event','old','expired','back')


def fields(n,method,hz):
    if n not in (2,4,8) or method not in ('hvc','smc') or hz not in (19200000,62500000):
        raise ValueError('Invalid rearm profile')
    data = dict(magic=0x4332515241520003,cpus=n,psci=range(2,0x80000000),cntfrq=hz,
                cycles=CYCLES,tickets=6*CYCLES*(n//2))
    for i in range(n):
        visits = CYCLES+int(i%2==0)
        values = dict(affinity=i,entry=2 if method=='smc' else 1,offline=int(i!=0),
                      runs=visits,restored=visits,irq=2*CYCLES)
        data.update({f'cpu{i}.{k}':v for k,v in values.items()})
    for i in range(0,n,2):
        data.update({f'cpu{i}.{name}':value for name,value in METRICS.items()})
        for k in range(CYCLES):
            row = dict(old_token=2*k+1,new_token=2*k+2)
            row.update(dict.fromkeys(TIMES,range(1,1<<64)))
            row['state'] = range(2,6)
            data.update({f'cpu{i}.cycle{k}.{key}':v for key,v in row.items()})
    data['end'] = 0x52415220454e4400
    return data


def verify(record,n,hz):
    stats = Counter()
    for i in range(0,n,2):
        for name in METRICS:
            stats[name]+=record[f'cpu{i}.{name}']
        last = 0
        for k in range(CYCLES):
            label = f'cpu{i}.cycle{k}.'
            start,due,irq,restart,limit,second,event,old,expired,back = (
                record[label+name] for name in TIMES)
            mode = k%4
            state = record[label+'state']
            if due-start!=hz//1000 or limit-restart!=2*(hz//1000):
                raise ValueError(label+'timer interval')
            if not last<=start<due<=irq<=event<=restart<limit<=second<=expired<=back:
                raise ValueError(label+'migration or timer order')
            # State is (active references before retirement << 1) | armed.
            # The old reference can overlap the XNU callback's lock retry.
            if state not in (2,4,5) or not restart<=old<=back:
                raise ValueError(label+'stale reference')
            if mode in (BEFORE_SWITCH,BLOCKED) and (old>second or state!=5):
                raise ValueError(label+'new wait must remain armed')
            if mode==AFTER_EXPIRY and (old<expired or state!=2):
                raise ValueError(label+'completed timer')
            if mode==OVERLAP:
                if old<second:
                    raise ValueError(label+'before IRQ dispatch')
                stats[{5:'still_armed',4:'clearing',2:'retired'}[state]]+=1
            last=back
            stats['moves']+=2
            stats['stale']+=1
            stats['replays']+=2+2*int(k>0)
    return stats


IRQ = ['IRQ','receive_sgi']
WAKE = ['thread_go','thread_unblock']
PUBLISH = ['thread_setrun','run_queue_enqueue']
RESUME = ['rearm_take','run_queue_dequeue','waitq_wakeup64_one','Switch_context','rearm_resume']
COMMIT = ['Switch_context','rearm_block']
ENTER = ['timer_call_enter_with_leeway','timer_queue_assign','timer_call_entry_enqueue_deadline']
REMOVE = ['timer_call_entry_dequeue']
PREPARE = ['timer_queue_migrate']+ENTER*2+['timer_queue_migrate']+ENTER
MOVE = (REMOVE+['timer_call_entry_enqueue_deadline'])*2
CANCEL = ['timer_call_cancel',*REMOVE,'timer_queue_cancel','timer_call_cancel']
INSTALL = ['install_conflict',*ENTER]
ASYNC = 'timer_call_entry_dequeue_async'
REPLACE = REMOVE+['replacement_fire']
EXPIRE = ['rearm_next']+IRQ+['rearm_expire','timer_queue_expire','timer_queue_expire_with_options']
OLD = IRQ+['rearm_deliver','rearm_deliver']
CURRENT = ['rearm_deliver','thread_timer_expire','clear_wait_internal','waitq_pull_thread_locked',
           'waitq_thread_remove',*WAKE,*PUBLISH,'rearm_deliver']


def paths(k):
    arm = ['rearm_register','waitq_assert_wait64','waitq_thread_insert','schedule_call',*ENTER]
    retry = ['rearm_deliver'] if k else []
    expiry,replace = bool(k&2),bool(k&1)
    edit = (['edit_conflict']+(ENTER[:2] if replace else ['timer_call_cancel'])+
            ['edit_queued','check_detached',ENTER[-1] if replace else 'timer_queue_cancel'])
    a = arm+retry+COMMIT
    b = ['rearm_transfer']+PREPARE
    if expiry:
        b += ['timer_queue_migrate']+MOVE+CANCEL+edit
        a += INSTALL+EXPIRE+['scan_locked',ASYNC]
    else:
        b += INSTALL+['timer_queue_migrate','scan_locked']+MOVE+[ASYNC,'scan_complete']+CANCEL
        a += edit+EXPIRE
        if replace:
            a += REPLACE
    a += REMOVE+['migrated_fire']+REMOVE+['rearm_claim']
    if expiry:
        a.append('scan_complete')
    a += OLD+RESUME
    b += IRQ+['rearm_event','waitq_wakeup64_one',*WAKE,'cancel_call','timer_call_cancel']+PUBLISH+RESUME+arm
    if expiry and replace:
        b += ['shorten_replacement']+ENTER
    b += retry+COMMIT+EXPIRE
    if expiry and replace:
        b += REPLACE
    b += REMOVE+['rearm_claim']+CURRENT
    return a,b


def collision_order(k,owner,peer,x,y):
    # Function entry for edit_conflict can precede scan_locked. Its first
    # XNU operation must wait until the scanner actually owns the queue.
    if k&2:
        scan,edit,s,e = owner,peer,x,y
        # Expiry keeps the queue locked through the next normal pop,
        # then drops the lock immediately before invoking its callback.
        release = scan.index(ASYNC)+1
        if y[peer.index('timer_queue_cancel')+1]>=x[owner.index('install_conflict')]:
            return False
    else:
        scan,edit,s,e = peer,owner,y,x
        release = scan.index(ASYNC)
        # B waits for the editing CPU to finish before remote cancellation.
        if e[edit.index('check_detached')+1]>=s[scan.index('scan_complete')+1]:
            return False
    lock = scan.index('scan_locked')
    return (s[lock]<e[edit.index('edit_conflict')+1] and
            e[edit.index('edit_queued')]<s[lock+1] and
            s[release]<e[edit.index('check_detached')])


def verify_trace(record,n,trace):
    actual = [[] for _ in range(n)]
    positions = [[] for _ in range(n)]
    retries = set()
    for index,(i,name) in enumerate(trace):
        if not 0<=i<n:
            raise ValueError('unexpected CPU')
        if name=='waitq_lock_wait':
            # This branch is optional when another pair owns the FIFO.
            # Keep its location so a callback observed mid-expiry must
            # coincide with a real drop and reacquisition of the lock.
            key = (i,len(actual[i]))
            if n==2 or not i%2 or key in retries or not actual[i] or actual[i][-1]!='waitq_pull_thread_locked':
                raise ValueError(f'CPU {i}: unexpected WaitQ retry')
            retries.add(key)
            continue
        actual[i].append(name)
        positions[i].append(index)
    init = ['install_cpu','machine_load_context','idle']
    begin = init+['Switch_context','relay','rearm_resume']
    cycles = [paths(k) for k in range(CYCLES)]
    for i in range(n):
        expected = list(init if i%2 else begin)
        for pair in cycles:
            expected.extend(pair[i%2])
        if not i%2:
            expected.append('Switch_context')
        for j,(want,got) in enumerate(zip_longest(expected,actual[i],fillvalue='<end>')):
            if want!=got:
                raise ValueError(f'CPU {i} call {j}: expected {want}, observed {got}')

    for i in range(0,n,2):
        a,b = len(begin),len(init)
        for k,(owner,peer) in enumerate(cycles):
            x = positions[i][a:a+len(owner)]
            y = positions[i+1][b:b+len(peer)]
            mode = k%4
            claim = owner.index('rearm_claim')
            old = owner.index('IRQ',claim)
            # The SGI must come from the CPU that claimed the old timer.
            # B may enter rearm_transfer early, but its queue operations
            # must follow A's block and finish before A programs its PPI.
            last_cancel = peer.index('timer_queue_cancel')+1
            valid = (x[owner.index('rearm_block')]<y[1] and
                     y[last_cancel]<x[owner.index('rearm_next')] and
                     x[old-1]<y[peer.index('IRQ')] and y[-1]<x[owner.index('rearm_take')] and
                     collision_order(k,owner,peer,x,y))
            if mode==BEFORE_SWITCH:
                switch = peer.index('rearm_block')-1
                valid &= y[switch-1]<x[old] and x[old+len(OLD)-1]<y[switch]
            elif mode==BLOCKED:
                block = peer.index('rearm_block')
                valid &= y[block]<x[old] and x[old+len(OLD)-1]<y[block+1]
            elif mode==AFTER_EXPIRY:
                valid &= y[-1]<x[old]
            else:
                valid &= y[peer.index('rearm_claim')]<x[old]
                state = record[f'cpu{i}.cycle{k}.state']
                if state==5:
                    valid &= x[old+2]<y[peer.index('clear_wait_internal')]
                if state==4:
                    removal = peer.index('waitq_thread_remove')
                    valid &= (i+1,b+removal) in retries
                    valid &= x[old+2]<y[removal] and x[old+3]>y[removal-1]
                if state==2:
                    valid &= x[old+3]>y[-2]
            if not valid:
                raise ValueError(f'CPU {i} cycle {k}: cross-CPU callback order')
            a+=len(owner)
            b+=len(peer)
