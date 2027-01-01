import unittest
from collections import Counter

import xnu_hotplug as hp
import xnu_smp as smp


HZ = 19200000
# SMC captures with deterministic handoff and final shutdown samples. Second deadline needs a separate timer interrupt.
WORDS = [
    0x43325148504c0004,2,65537,HZ,4,0,2,0,8,1,2,1,4,
    125986,125986,153079,157578,0,168206,170159,170438,115201,179199,198399,201591,21,1,1,0,
    207154,399154,209746,210638,404277,405725,405778,405783,180737,409795,428995,430422,21,2,1,0,
    432494,432494,436449,486600,0,488293,437586,488619,246273,493308,512508,521783,21,3,1,0,256,
    525260,909260,526614,555076,914185,915650,554623,915667,311809,920778,939978,941364,21,4,1,0,256,
    0x21,0x21,
    2000000,2480000,2000010,2000020,2000030,2000040,2000050,2000060,2480010,
    1,1,1,1,2,0x21,0x100,2000070,2480000,2480020,
    126000,126010,126020,126030,126040,126050,126060,126070,126080,126090,0,126100,1,
    207200,207210,207220,207230,207240,207250,207260,207270,207280,207290,207300,207310,14,
    0x48504c20454e4400,
]


# Four-vCPU capture with concurrent shutdown and interleaved queue transfers.
QUAD = [
    0x43325148504c0004,4,65537,HZ,4,0,2,0,14,1,2,1,4,2,2,1,4,3,2,1,4,
    124562,124562,163538,167916,0,178006,178728,179027,115201,188010,207210,210858,21,1,1,0,
    274974,466974,276064,314487,495946,497507,497573,497578,180737,511173,530373,547717,21,2,1,0,
    1042054,1042054,1057873,1083758,0,1085808,1070858,1086116,246273,1101880,1121080,1122604,21,3,1,0,768,
    1128382,1512382,1129968,1133304,1518087,1519691,1133054,1519711,311809,1535255,1554455,1556607,21,4,1,0,1025,
    215339,215339,216561,217446,0,217698,217710,217715,115202,220404,239604,241131,21,1,1,0,
    550141,742141,552054,554717,749085,749750,749821,749827,180738,755165,774365,778108,21,2,1,0,
    1042054,1042054,1057694,1083758,0,1085808,1071772,1089938,246274,1099539,1118739,1121354,21,3,1,0,1282,
    1128382,1512382,1130025,1133304,1518087,1519691,1133073,1520053,311810,1535202,1554402,1556852,21,4,1,0,1282,
    242721,242721,244880,246218,0,246505,246529,246532,115203,249642,268842,270910,21,1,1,0,
    796776,988776,803768,804863,995618,996238,996328,996333,180739,1001451,1020651,1025649,21,2,1,0,
    1042054,1042054,1057579,1083758,0,1085808,1072439,1092871,246275,1099595,1118795,1122054,21,3,1,0,1025,
    1128382,1512382,1129966,1133304,1518087,1519691,1133090,1520283,311811,1535186,1554386,1556993,21,4,1,0,768,
    0x462351,0x426315,
    2000000,2480000,2000010,2000020,2000030,2000040,2000050,2000060,2480010,
    5,5,1,1,14,0x246531,0x502,0x401,0x300,2000070,2480000,2480020,
    126000,126010,126020,126030,126040,126050,126060,126070,126080,126090,0,126100,1,
    275200,275210,275220,275230,275240,275250,275260,275270,275280,275290,275300,275310,14,
    0x48504c20454e4400,
]


def sample(count=2,**changes):
    schema=hp.fields(count,'smc',HZ)
    data=dict(zip(schema,WORDS if count==2 else QUAD,strict=True))
    data.update(changes)
    return smp.read_record(''.join(f'{value:016x}\n' for value in data.values()),schema)


def trace(record,count):
    yield from hp.serial_trace(record,count)
    for g in (3,4):
        yield 0,'restart_batch'
        order=hp.ticket_order(record,count,g)
        # Interleave to the first ticket, then run the owners in ticket order.
        pos=hp.BATCH_DEPART.index('hp_ticket')+1
        for i in range(1,count):
            for name in hp.BATCH_DEPART[:pos]:
                yield i,name
        for i in order[:count-1]:
            for name in hp.BATCH_DEPART[pos:pos+len(hp.BATCH_DRAIN)]:
                yield i,name
        for i in order[count-1:]:
            for name in hp.BATCH_DEPART[pos+len(hp.BATCH_DRAIN):]:
                yield i,name
        yield 0,'hp_batch_check'
        scans=2 if record[f'cpu1.{g}.ppi'] else 1
        for name in hp.SERVICE*scans+['timer_call_entry_dequeue','migrated_callback']*(2*(count-1)):
            yield 0,name
        for i in range(1,count):
            yield 0,'power_on'
            for name in hp.BOOT+['hp_arrive']:
                yield i,name
        for i in reversed(range(1,count)):
            for name in hp.JOIN[len(hp.BOOT):]:
                yield i,name


    paths=hp.live_paths(record,count)
    def until(i,name=None):
        while paths[i]:
            fn=paths[i].pop(0)
            yield i,fn
            if fn==name:
                return
    yield from until(0,'hp_live_scan')
    yield from until(1,'scan_locked')
    yield from until(0,'edit_queued')
    yield from until(1,'timer_call_entry_dequeue_async')
    yield from until(0,'hp_live_locked')
    for i in range(1,count):
        yield from until(i,'hp_ticket')
    yield from until(0,'seed_callback')
    for i in hp.ticket_order(record,count,'live'):
        yield from until(i,'hp_ticket')
    yield from until(0)


class Hotplug(unittest.TestCase):
    def test_capture(self):
        self.assertEqual(hp.verify(sample(),2,HZ),Counter(
            restarts=4,moved=10,local=4,at_ppi=1,in_scan_writers=1,remote_cancel=1,
            deferred=2,immediate=2,batches=2,batch_restarts=2,waiters=0,
            inflight_misses=2,contended=2,canceled_after_move=1,replacement_fires=1))

    def test_preempted_before_second_sgi(self):
        # The host can delay a vCPU until the forwarded deadline has elapsed.
        record=sample(**{'cpu1.2.sgi':sample()['cpu1.2.due'],'cpu1.2.ppi':0,'cpu0.irq':7})
        self.assertEqual(hp.verify(record,2,HZ)['immediate'],3)
        with self.assertRaisesRegex(ValueError,'IRQ total'):
            hp.verify(sample(**{'cpu1.2.ppi':0}),2,HZ)

    def test_bad_reports(self):
        for key in ('magic','cycles','cpu0.entry','cpu1.affinity','cpu1.irq','cpu1.final',
                    'cpu1.1.cookie','cpu1.2.order','cpu1.2.fires','cpu1.1.offline','cpu1.2.online',
                    'cpu1.1.due','cpu1.2.local_due','end'):
            with self.subTest(key=key),self.assertRaises(ValueError):
                hp.verify(sample(**{key:sample()[key]+1}),2,HZ)

    def test_bad_timing(self):
        for key,value in [('1.ppi',130000),('1.sgi',110000),('2.ppi',200000),('2.drained',200000),
                          ('2.local_irq',400000),('1.on',140000),('2.joined',350000),
                          ('3.off',sample()['cpu1.3.sgi']+1),('4.ppi',sample()['cpu1.4.due']-1)]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                hp.verify(sample(**{'cpu1.'+key:value}),2,HZ)
        with self.assertRaises(ValueError):
            hp.verify(sample(**{'cpu1.2.start':160000,'cpu1.2.due':352000}),2,HZ)

    def test_cross_core_order(self):
        record=sample()
        events=list(trace(record,2))
        for name in ('notify_boot','power_on','hp_check_local'):
            j=next(k for k,(_,fn) in enumerate(events) if fn==name)
            self.assertNotEqual(events[j][0],events[j+1][0])
            with self.subTest(name=name),self.assertRaises(ValueError):
                hp.verify_trace(record,2,events[:j]+events[j:j+2][::-1]+events[j+2:])

    def test_missing_duplicate_wrong_cpu(self):
        record=sample()
        events=list(trace(record,2))
        hp.verify_trace(record,2,events)
        for j,(i,fn) in enumerate(events):
            for replacement in ([],[(i,fn)]*2,[(i^1,fn)]):
                with self.subTest(j=j,fn=fn),self.assertRaises(ValueError):
                    hp.verify_trace(record,2,events[:j]+replacement+events[j+1:])

    def test_batch(self):
        data=sample(4)
        self.assertEqual(hp.verify(data,4,HZ)['waiters'],4)
        hp.verify_trace(data,4,trace(data,4))
        for key,val in [('cpu1.3.tickets',data['cpu2.3.tickets']),('cpu2.4.tickets',0),
                        ('batch3.deliveries',0x113456),('cpu1.4.order',33-data['cpu1.4.order']),
                        ('cpu2.4.sgi',data['cpu2.4.sgi']+1),('cpu1.3.on',data['cpu2.3.joined']+1)]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                hp.verify(sample(4,**{key:val}),4,HZ)

    def test_batch_interleaving(self):
        record=sample(4)
        events=list(trace(record,4))
        start=events.index((0,'restart_batch'))
        def swap(a,b,reason):
            bad=events.copy()
            bad[a],bad[b]=bad[b],bad[a]
            with self.assertRaisesRegex(ValueError,reason):
                hp.verify_trace(record,4,bad)
        j=events.index((3,'hp_ticket'),start)
        swap(j,j+1,'ticket rendezvous')
        j=events.index((3,'hp_arrive'),start)
        # Move CPU 2's first rejoin ahead of CPU 3's arrival without
        # changing either CPU's individual trace.
        bad=events.copy()
        bad.insert(j,bad.pop(events.index((2,'hp_rejoin'),start)))
        with self.assertRaisesRegex(ValueError,'Rejoin before'):
            hp.verify_trace(record,4,bad)
        j=events.index((0,'power_on'),start)
        swap(j,j+1,'Entry before')
        # Preserve the ticket permutation but assign it to different sources.
        record['cpu1.3.tickets'],record['cpu2.3.tickets']=record['cpu2.3.tickets'],record['cpu1.3.tickets']
        with self.assertRaisesRegex(ValueError,'ticket order'):
            hp.verify_trace(record,4,events)

    def test_live_deadline_paths(self):
        for stage,changes in [
            ('at_ppi',{}),
            ('at_sgi',{'live.sgi':2480000,'live.ppi':0,'live.after_sgi':6,'cpu0.irq':13}),
            ('in_scan',{'live.returned':2480011,'live.sgi':2480012,'live.ppi':0,
                        'live.initial':6,'live.after_sgi':6,'cpu0.irq':13}),
        ]:
            data=sample(4,**changes)
            self.assertEqual(hp.verify(data,4,HZ)[stage],1)
            hp.verify_trace(data,4,trace(data,4))

    def test_live_corruption(self):
        for key,value in [('writers',12),('skips',0),('detached',2),('deliveries',0x246513),
                          ('initial',4),('initial',6),('after_sgi',6),('due',2480001),
                          ('seed',2000010),('first',2000020),('last',2479999),
                          ('cpu2.tickets',0x502),('ppi',2479999),('drained',2480001)]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                hp.verify(sample(4,**{'live.'+key:value}),4,HZ)

    def test_live_interleaving(self):
        record=sample(4)
        events=list(trace(record,4))
        start=events.index((0,'hp_live_begin'))
        # Keep each CPU's local path intact, violate just the inter-core ordering.
        for event,before,reason in [
            ((1,'timer_call_entry_dequeue_async'),(0,'edit_queued'),'cancellation order'),
            ((0,'timer_call_entry_dequeue'),(3,'hp_ticket'),'queue during scan'),
            ((0,'live_callback'),(1,'hp_live_signal'),'before publication'),
        ]:
            bad=events.copy()
            j=bad.index(event,start)
            if event[1]=='live_callback':
                group=bad[j-1:j+1]
                del bad[j-1:j+1]
            else:
                group=[bad.pop(j)]
            k=bad.index(before,start)
            bad[k:k]=group
            with self.subTest(event=event),self.assertRaisesRegex(ValueError,reason):
                hp.verify_trace(record,4,bad)

    def test_handoff_reports(self):
        for g,field,value in [
            (1,'entered',125000),(1,'exited',126015),(1,'blocked',126075),
            (1,'acquired',126065),(1,'fired',126099),(1,'sequence',14),
            (2,'published',207245),(2,'fired',207285),(2,'fired',0),
            (2,'done',209747),(2,'sequence',13),
        ]:
            with self.subTest(g=g,field=field),self.assertRaises(ValueError):
                hp.verify(sample(**{f'handoff{g}.{field}':value}),2,HZ)

    def test_handoff_edges(self):
        data=sample()
        events=list(trace(data,2))
        # Preserve each CPU's own calls, including their total number.
        for k,(cpu,fn) in enumerate(events):
            if fn in ('hp_moving','hp_contended','hp_publish','handoff_callback'):
                self.assertNotEqual(cpu,events[k+1][0])
                bad=events.copy()
                bad[k:k+2]=bad[k:k+2][::-1]
                with self.subTest(k=k,fn=fn),self.assertRaises(ValueError):
                    hp.verify_trace(data,2,bad)

    def test_aborted_translation_block(self):
        points={0x40084ca4:'seed_callback',0x40086298:'hp_ticket'}
        attempt='Trace 0: 0x1780 [00004000/0000000040084ca4/00000021/ff028200] seed_callback'
        stop='Stopped execution of TB chain before 0x1780 [0000000040084ca4] seed_callback'
        peer='Trace 3: 0x2680 [00004000/0000000040086298/00000021/ff028200] hp_ticket'
        def parse(*lines):
            return smp.trace_events('\n'.join(lines),points)
        first=(0,'seed_callback')
        other=(3,'hp_ticket')
        self.assertEqual(parse(attempt,stop,peer,attempt),[other,first])
        self.assertEqual(parse(attempt,attempt),[first,first])
        self.assertEqual(parse(attempt,peer,stop,attempt),[first,other,first])
        self.assertEqual(parse(attempt,stop.replace('1780','2780'),attempt),[first,first])
        self.assertEqual(parse(attempt,stop.replace('4ca4','4ca8'),attempt),[first,first])
        self.assertEqual(parse(attempt,stop),[])

    def test_wrong_profile(self):
        with self.assertRaises(ValueError):
            smp.boot(2,'smc',rearm=True,hotplug=True)
        for args in [(1,'smc',HZ),(2,'other',HZ),(4,'hvc',0)]:
            with self.assertRaises(ValueError):
                hp.fields(*args)
