"""QEMU-only ARM64 kernel context checks with the pinned XNU cswitch object."""
import hashlib

DEADLINES = ('ctxcancel','ctxlate','ctxtieevent','ctxtietimeout')
INTERNAL = ('ctxnative','ctxretry')
MESSAGES = ('ctxmsg','ctxfull','ctxshort')
BLOCKING = ('ctxdirect','ctxrequeue')
SENDERS = ('ctxsend','ctxsendshort')
TIMED_IPC = ('ctxrcvearly','ctxrcvlate','ctxrcvtiewin','ctxrcvtielose',
             'ctxsndearly','ctxsndlate','ctxsndtiewin','ctxsndtielose')
IRQ_IPC = tuple(case+'irq' for case in TIMED_IPC)
DUAL = ('ctxdualb','ctxdualc','ctxdualexpireb','ctxdualexpirec',
        'ctxdualnonheadb','ctxdualnonheadc')
CHAIN = ('ctxchain','ctxchainrekey','ctxchainleaf','ctxchainmid')
CONTENTION = ('ctxinvert','ctxinherit','ctxdrop','ctxrestore','ctxurgent')
IRQ_CONTENTION = tuple(case+'irq' for case in CONTENTION)
IPC = ('ctxipc','ctxrights',*MESSAGES,*BLOCKING,*SENDERS,*TIMED_IPC,*IRQ_IPC,*DUAL,*CHAIN,*CONTENTION,*IRQ_CONTENTION)
KWORKERS = ('ctxkthread','ctxkthreadvm','ctxkreap',*INTERNAL,*IPC)
BOOT = ('ctxvmboot','ctxzone','ctxmap','ctxfault','ctxhash','ctxrefault','ctxktask','ctxktaskvm',*KWORKERS)
PMAP = ('ctxpmap','ctxpvalias','ctxpmapstack',*BOOT)
RESIDENT = ('ctxresident','ctxreslow','ctxresstack',*PMAP)
VM_CASES = ('ctxpages','ctxheap','ctxvmstack',*RESIDENT)
CASES = ('ctxpair','ctxirq','ctxwaking','ctxfifo','ctxprio','ctxslice','ctxwake','ctxequal',
         'ctxevent','ctxone','ctxidle',*DEADLINES,'ctxpool',*VM_CASES)
# No external relocations are expected before the first return.
FRAGMENTS = {
    'machine_load_context': (148,'a9cb549399cc7ad32eaa02a66a20dac77e4d7b08e1d593d0337877bd3a419ef6'),
    'Switch_context': (232,'45130948a5dde072842e10760f29fb57c738ed2d8fd3f821b0814cfd3d407d53'),
}


def routines(data):
    from xnu_platform import fragment
    pieces = {}
    for name,(length,digest) in FRAGMENTS.items():
        code = fragment(data,'_'+name,0,[(0,length)],0)
        if hashlib.sha256(code).hexdigest()!=digest:
            raise ValueError('Unexpected switch layout '+name)
        pieces[name] = code
    return pieces


def expected(case,hz):
    from xnu_identify import expected as clocks
    from xnu_timer import RATES
    if case not in CASES or hz not in RATES:
        raise ValueError('Unknown thread context scenario')
    fields = dict(list(clocks('missinghz').items())[:10])
    mode = CASES.index(case)
    if case in VM_CASES:
        workers = case in ('ctxvmstack','ctxresstack','ctxpmapstack',*KWORKERS)
        fields.update(cntfrq=hz,mode=mode,switches=24 if workers else 0,preemptions=0,
                      checks_a=9 if workers else 1,checks_b=8 if workers else 0)
        if case in KWORKERS:
            if case in CONTENTION + IRQ_CONTENTION:
                # A, D and the observed preemption request at the scheduling point.
                receiver,peer,request = {
                    'ctxinvert':(10,20,1), 'ctxinherit':(25,20,0),
                    'ctxdrop':(16,20,1), 'ctxrestore':(29,20,0), 'ctxurgent':(25,47,5),
                }[case.removesuffix('irq')]
                early = 8 if request else 0
                fields.update(switches=80+early,preemptions=early,checks_a=25,checks_b=16,
                              available=32,grabs=42,priorities=100*receiver+peer,
                              request=request)
                if case in IRQ_CONTENTION:
                    # IRQ entries, callbacks, EOIs, verified returns, in-IRQ switches.
                    fields['irq_path'] = 0x0808080800 | (8 if request == 5 else 0)
                else:
                    fields['early_runs'] = early
                fields.update(delivered=96,free_bitmap=0xffffffff,root_fault=5,data_aborts=108)
                return fields
            if case in CHAIN:
                peak = 29 if case == 'ctxchainrekey' else 25
                expired = 8 if case in CHAIN[2:] else 0
                fields.update(switches=72,checks_a=25,checks_b=16,available=32,grabs=42,
                              peak_priority=peak,after_detach=1616 if case == 'ctxchainleaf' else 100*peak+10,
                              timeouts=expired,delivered=96-expired,
                              free_bitmap=0xffffffff,root_fault=5,data_aborts=108)
                return fields
            if case in DUAL:
                expired = 8 if case in DUAL[2:] else 0
                # Suffix identifies the first sender in untimed cases and the
                # removed sender in each timeout case.
                first = 1 if case.endswith('b') else 2
                fields.update(switches=72,checks_a=25,checks_b=16,available=32,grabs=42,
                              first_sender=3-first if expired else first,timeouts=expired,
                              promotions=16-expired,delivered=56-expired,
                              free_bitmap=0xffffffff,root_fault=5,data_aborts=108)
                return fields
            if case in TIMED_IPC + IRQ_IPC:
                base = case.removesuffix('irq')
                expired = 8 if base.endswith(('late','tielose')) else 0
                fields.update(switches=40,checks_b=16,available=32,grabs=42,woken=8-expired,
                              timeouts=expired)
                if case in IRQ_IPC:
                    fields.update(timer_irqs=16 if base.endswith('late') else 8)
                else:
                    fields.update(retries=expired)
                fields.update(delivered=48 if case.startswith('ctxsnd') else 8,
                              free_bitmap=0xffffffff,root_fault=5,data_aborts=108)
                return fields
            if case in SENDERS:
                fields.update(switches=40,checks_b=16,available=32,grabs=42,waits=8,resumes=8,
                              reserved_timeouts=8,no_waiter=8 if case=='ctxsendshort' else 0,
                              free_bitmap=0xffffffff,root_fault=5,data_aborts=108)
                return fields
            if case in BLOCKING:
                fields.update(switches=40,checks_b=16,available=32,grabs=42,waits=8,resumes=8,
                              direct=8 if case=='ctxdirect' else 0,retries=8 if case=='ctxrequeue' else 0,
                              free_bitmap=0xffffffff,root_fault=5,data_aborts=108)
                return fields
            if case in MESSAGES:
                posted = {'ctxmsg':16,'ctxfull':40,'ctxshort':24}[case]
                fields.update(available=32,grabs=42,posted=posted,delivered=16 if case=='ctxshort' else posted,
                              full_timeouts=8 if case=='ctxfull' else 0,short_reads=16 if case=='ctxshort' else 0,
                              free_bitmap=0xffffffff,root_fault=5,data_aborts=108)
                return fields
            if case in IPC:
                fields.update(available=32,grabs=42,receives=8,sends=8 if case=='ctxrights' else 0,
                              denied=0 if case=='ctxrights' else 8,stale=15,
                              free_bitmap=0xffffffff,root_fault=5,data_aborts=108)
                return fields
            if case in INTERNAL:
                fields.update(available=32,grabs=43,serviced=2,map_reads=5 if case=='ctxretry' else 4,
                              write_error=2,gap_error=1,free_bitmap=0xffffffff,root_fault=5,data_aborts=113)
                return fields
            if case == 'ctxkreap':
                fields.update(available=32,grabs=42,terminations=16,deallocations=16,
                              peak_held=2,rollup=1736,free_bitmap=0xffffffff,root_fault=5,data_aborts=108)
                return fields
            fault = case == 'ctxkthreadvm'
            fields.update(available=32,grabs=43 if fault else 42,bound=16,reaped=16,
                          peak_refs=4,clamped=8,free_bitmap=0xffffffff,root_fault=5,
                          data_aborts=113 if fault else 108)
            return fields
        if case in BOOT:
            grabs = {'ctxfault':7,'ctxhash':19,'ctxrefault':7,'ctxktask':10,'ctxktaskvm':11}
            aborts = {'ctxfault':11,'ctxrefault':13,'ctxktask':12,'ctxktaskvm':17}
            fields.update(available=32,grabs=grabs.get(case,6))
            if case == 'ctxvmboot':
                fields.update(zones=5,entries=2,early_regions=3,object_bytes=8192)
            elif case == 'ctxzone':
                fields.update(capacity=220,exhaustions=4,reuses=4,inline_zones=2)
            elif case == 'ctxmap':
                fields.update(links=12,unlinks=12,boundary_lookups=416,peak_holes=4)
            elif case == 'ctxfault':
                fields.update(serviced=1,zero_fills=1,write_syndrome=0x4f,installs=5)
            elif case == 'ctxhash':
                fields.update(chain=13,hash_lookups=13,list_hits=10,internal_remaining=0)
            elif case == 'ctxktask':
                fields.update(tasks=1,initial_refs=2,priority=81,max_priority=95)
            elif case in ('ctxrefault','ctxktaskvm'):
                fields.update(serviced=2,zero_fills=1,write_syndrome=0x4f,installs=10 if case=='ctxktaskvm' else 6)
            fields.update(free_bitmap=0xffffffff,root_fault=5,data_aborts=aborts.get(case,8))
            return fields
        if case in ('ctxpmap','ctxpvalias'):
            alias = case == 'ctxpvalias'
            fields.update(available=32,grabs=5 if alias else 4)
            if alias:
                fields.update(pv_nodes=1)
            else:
                fields.update(write_fault=15)
            fields.update(enters=4,flushes=2 if alias else 4,flush_pages=5 if alias else 4,
                          free_bitmap=0xffffffff,root_fault=5,data_aborts=6 if alias else 2)
            return fields
        if case in ('ctxresident','ctxreslow'):
            low = 4 if case == 'ctxreslow' else 0
            fields.update(stolen=2,buckets=64,descriptors=32,ordinary=32-low,low=low,
                          grabs=32-low,releases=32-low,exhausted=1,wired=2)
            return fields
        if case == 'ctxpages':
            fields.update(data_frames=30,write_fault=15,zero_reuse=1,maps=3,unmaps=3,guards=0)
        elif case == 'ctxheap':
            fields.update(rolled_back=1,scattered_pages=3,reused_pages=2,maps=9,unmaps=9,guards=16)
        elif case in ('ctxresstack','ctxpmapstack'):
            fields.update(available=32,grabs=34,live_stacks=16,maps=32,unmaps=32,guards=64)
        else:
            fields.update(checks_c=8,created=16,live_stacks=16,maps=32,unmaps=32,guards=64)
        # Every unmap and guard is accessed. One extra store targets an RO leaf.
        fields.update(free_bitmap=0xffffffff,root_fault=5,
                      data_aborts=fields['unmaps']+fields['guards']+int(case=='ctxpages'))
        return fields
    if case in DEADLINES:
        event_first = case in ('ctxcancel','ctxtieevent')
        # Encode the programmed deadlines of delivered IRQs as milliseconds.
        deadlines = {'ctxcancel':28,'ctxlate':468,'ctxtieevent':48,'ctxtietimeout':48}[case]
        fields.update(cntfrq=hz,mode=mode,switches=5,preemptions=0,checks_a=3,checks_b=1,
                      checks_c=2,dispatches=123131,outcomes=12 if event_first else 22,
                      cancellations=int(event_first),expirations=1 if event_first else 2,
                      misses=int(not event_first),irq_deadlines=deadlines,pending_active=0,
                      interrupts=0x1b1b1b if case=='ctxlate' else 0x1b1b)
        return fields
    if case == 'ctxpool':
        fields.update(cntfrq=hz,mode=mode,switches=24,preemptions=0,checks_a=9,checks_b=8,
                      checks_c=8,created=16,retired=16,reclaimed=16,exhausted=8,
                      rejected=16,free_bitmap=3,pending_active=0,interrupts=0)
        return fields
    if case in ('ctxevent','ctxone','ctxidle'):
        # B can be selected ahead of A only when their 64-bit events differ.
        separate = case == 'ctxevent'
        idle = case == 'ctxidle'
        order = '12321' if separate else '123121'
        fields.update(cntfrq=hz,mode=mode,switches=len(order)-1,preemptions=0,
                      checks_a=order.count('1'),checks_b=order.count('2'),checks_c=order.count('3'),
                      dispatches=int(order),blocked=2,wake_order=21 if separate else 12,
                      misses=2,retired=1 if idle else 2,idle_runs=int(idle),
                      pending_active=0,interrupts=0x1b1b if idle else 0)
        return fields
    if case in ('ctxwake','ctxequal'):
        wake = case == 'ctxwake'
        fields.update(cntfrq=hz,mode=mode,switches=2,preemptions=1,checks_a=2,checks_b=1,
                      returns=3,resumed=2,owners=112,dispatches=121,
                      queue_levels=0x14462f if wake else 0x2f2f2f,reasons=7,awakened=int(wake),
                      pending_active=0,interrupts=0x1b1b1b)
        return fields
    if case in ('ctxfifo','ctxprio','ctxslice'):
        order = {'ctxfifo':'123'*20+'1', 'ctxprio':'13123121', 'ctxslice':'123'*3+'1'}[case]
        sliced = case == 'ctxslice'
        priority = case == 'ctxprio'
        fields.update(cntfrq=hz,mode=mode,switches=len(order)-1,
                      preemptions=6 if sliced else 0,
                      checks_a=order.count('1'),checks_b=order.count('2'),checks_c=order.count('3'),
                      dispatches=int(order) % (1<<64),ready=0 if priority else 2)
        if sliced:
            fields.update(owners=123123,returns=6,reasons=0x777777,resumed=3)
        else:
            fields.update(blocked=4 if priority else 0,awakened=2 if priority else 0,
                          removed=int(priority),highq_plus_one=0 if priority else 32)
        fields.update(pending_active=0,interrupts=0x1b1b1b1b1b1b if sliced else 0)
        return fields
    fields.update(cntfrq=hz,mode=mode,switches=4 if mode else 64,
                  preemptions=2 if mode else 0,checks_a=3 if mode else 33,
                  checks_b=2 if mode else 32,returns=3 if mode else 0,
                  resumed=2 if mode else 0,owners=112 if mode else 0,
                  order=3142 if mode else 0,callbacks=4 if mode else 0,
                  reasons=0x75 if mode else 0,deferred=int(mode==2),
                  pending_active=0,interrupts=0x1b1b1b if mode else 0)
    return fields


def verify(text,case,hz):
    from xnu_cold import parse_record
    fields = expected(case,hz)
    for key,value in parse_record(text,fields):
        if value!=fields[key]:
            raise ValueError(f'{case} unexpected {key} {value:#x}, expected {fields[key]:#x}')
