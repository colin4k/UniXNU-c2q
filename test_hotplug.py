import unittest
from collections import Counter

import xnu_hotplug as hp
import xnu_smp as smp


HZ = 19200000
# Two-vCPU SMC capture. Second deadline needs a separate timer interrupt.
WORDS = [
    0x43325148504c0001,2,65537,HZ,2,0,2,0,3,1,2,1,2,
    87265,87265,117138,121942,0,133592,143020,143307,115201,153379,172579,176279,21,1,1,0,
    186980,378980,187937,188798,420292,421776,421837,421848,180737,426391,445591,448183,21,2,1,0,
    0x48504c20454e4400,
]


def sample(**changes):
    schema=hp.fields(2,'smc',HZ)
    data=dict(zip(schema,WORDS,strict=True))
    data.update(changes)
    return smp.read_record(''.join(f'{value:016x}\n' for value in data.values()),schema)


class Hotplug(unittest.TestCase):
    def test_capture(self):
        self.assertEqual(hp.verify(sample(),2,HZ),Counter(restarts=2,moved=4,local=2,deferred=1,immediate=1))

    def test_preempted_before_second_sgi(self):
        # The host can delay a vCPU until the forwarded deadline has elapsed.
        record=sample(**{'cpu1.2.sgi':400000,'cpu1.2.ppi':0,'cpu0.irq':2})
        self.assertEqual(hp.verify(record,2,HZ)['immediate'],2)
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
                          ('2.local_irq',440000),('1.on',140000),('2.joined',420000)]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                hp.verify(sample(**{'cpu1.'+key:value}),2,HZ)
        with self.assertRaises(ValueError):
            hp.verify(sample(**{'cpu1.2.start':175000,'cpu1.2.due':367000}),2,HZ)

    def test_cross_core_order(self):
        record=sample()
        events=list(hp.expected_trace(record,2))
        for name in ('notify_boot','power_on','hp_check_local'):
            j=next(k for k,(_,fn) in enumerate(events) if fn==name)
            self.assertNotEqual(events[j][0],events[j+1][0])
            with self.subTest(name=name),self.assertRaises(ValueError):
                hp.verify_trace(record,2,events[:j]+events[j:j+2][::-1]+events[j+2:])

    def test_missing_duplicate_wrong_cpu(self):
        record=sample()
        events=list(hp.expected_trace(record,2))
        hp.verify_trace(record,2,events)
        for j,(i,fn) in enumerate(events):
            for replacement in ([],[(i,fn)]*2,[(i^1,fn)]):
                with self.subTest(j=j,fn=fn),self.assertRaises(ValueError):
                    hp.verify_trace(record,2,events[:j]+replacement+events[j+1:])

    def test_wrong_profile(self):
        with self.assertRaises(ValueError):
            smp.boot(2,'smc',rearm=True,hotplug=True)
        for args in [(1,'smc',HZ),(2,'other',HZ),(4,'hvc',0)]:
            with self.assertRaises(ValueError):
                hp.fields(*args)
