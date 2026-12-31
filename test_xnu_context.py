import unittest

from xnu_cold import OBJS
from xnu_context import CASES, routines, verify
from xnu_objects import inspect_object, metadata
from xnu_timer import RATES


def record(case,hz):
    # Wire records include the baseline c2q ADT and the independent guest clock.
    header = [0xfffffff00803b000,0xfffffff00800c000,13680,8,1,0,19200000,0,0,0x17000000,hz]
    if case=='ctxpair':
        return header + [0,64,0,33,32,0,0,0,0,0,0,0,0,0]
    if case=='ctxfifo':
        return header + [3,60,0,21,20,20,0x51f84ff3b31f84ff,2,0,0,0,32,0,0]
    if case=='ctxprio':
        return header + [4,7,0,4,2,2,13123121,0,4,2,1,0,0,0]
    if case=='ctxslice':
        return header + [5,9,6,4,3,3,1231231231,2,123123,6,0x777777,3,0,0x1b1b1b1b1b1b]
    waking = int(case=='ctxwaking')
    return header + [1+waking,4,2,3,2,3,2,112,3142,4,0x75,waking,0,0x1b1b1b]


def serial(words):
    return ''.join(f'{word:016x}\n' for word in words)+'COLD END\n'


class ThreadContext(unittest.TestCase):
    def test_all_fields(self):
        for case in CASES:
            for hz in RATES:
                words = record(case,hz)
                self.assertEqual(len(words),25)
                verify(serial(words),case,hz)
                for i in range(len(words)):
                    changed = words.copy()
                    changed[i] ^= 1
                    with self.subTest(case=case,hz=hz,index=i),self.assertRaises(ValueError):
                        verify(serial(changed),case,hz)
                for invalid in (serial(words[:-1]),serial(words+[0]),serial(words)[:-5]):
                    with self.assertRaises(ValueError):
                        verify(invalid,case,hz)

    def test_wrong_case(self):
        data = serial(record('ctxirq',19200000))
        for case,hz in [('ctxirq',62500000),('ctxirq',0),('ctxpair',19200000),
                        ('ctxwaking',19200000),('irqrun',19200000)]:
            with self.assertRaises(ValueError):
                verify(data,case,hz)

    def test_scheduling_evidence(self):
        for index,value,field in [(13,0,'preemptions'),(16,2,'returns'),(17,1,'resumed'),
                                  (18,121,'owners'),(21,0x57,'reasons'),(22,0,'deferred')]:
            words = record('ctxwaking',19200000)
            words[index] = value
            with self.assertRaisesRegex(ValueError,field):
                verify(serial(words),'ctxwaking',19200000)

    def test_run_queue_evidence(self):
        # Same visit counts with different order must fail independently of totals.
        for case,index,value,field in [
                ('ctxprio',17,12132131,'dispatches'),('ctxprio',18,1,'ready'),
                ('ctxprio',20,1,'awakened'),('ctxprio',21,0,'removed'),
                ('ctxfifo',22,0,'highq_plus_one'),('ctxslice',19,123132,'owners'),
                ('ctxslice',20,5,'returns'),('ctxslice',21,0x777757,'reasons')]:
            words = record(case,19200000)
            words[index] = value
            with self.subTest(case=case,index=index),self.assertRaisesRegex(ValueError,field):
                verify(serial(words),case,19200000)

    @unittest.skipUnless((OBJS/'cswitch.o').exists(),'run diagnostic_sources.py --entry')
    def test_object_integrity(self):
        data = bytearray((OBJS/'cswitch.o').read_bytes())
        parts = routines(data)
        self.assertEqual([len(parts[n]) for n in ('machine_load_context','Switch_context')],[148,232])
        section = metadata(data)[0][0]
        for name in parts:
            _,_,start,_ = inspect_object(data,'_'+name)
            self.assertEqual(parts[name][-4:],bytes.fromhex('c0035fd6'))
            changed = data.copy()
            changed[section[4]+start+4] ^= 1
            with self.assertRaisesRegex(ValueError,name):
                routines(changed)
