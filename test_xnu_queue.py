import unittest

from xnu_queue import CASES, part, verify
from xnu_timer import RATES


def record(case,hz):
    # Independent guest wire format, with the 19.2 MHz ADT even at 62.5 MHz.
    mode,depth,ids,callbacks,order,first = {
        'irqqueue': (0,3,0x1b1b,3,312,31),
        'irqcancel': (1,2,0x1b1b,2,32,3),
        'irqrun': (2,3,0x1b1b1b,4,3142,31),
    }[case]
    second = (hz//1000)*(4 if mode==2 else 8)
    return [0xfffffff00803b000,0xfffffff00800c000,13680,8,1,0,19200000,0,0,
            0x17000000,hz,mode,depth,1,0,3 if mode==2 else 2,callbacks,order,
            first,second,second-hz//500-25,0xffffffffffffffff,0x7fffffff,0,ids]


def serial(words):
    return ''.join(f'{word:016x}\n' for word in words)+'COLD END\n'


class QueueTests(unittest.TestCase):
    def test_records(self):
        for case in CASES:
            for rate in RATES:
                words = record(case,rate)
                verify(serial(words),case,rate)
                for i in range(25):
                    bad = words.copy()
                    bad[i] = 0 if i==20 else bad[i]^1
                    with self.subTest(case=case,rate=rate,index=i),self.assertRaises(ValueError):
                        verify(serial(bad),case,rate)
                for bad in [words[1:],words+[0],words[:-1]]:
                    with self.assertRaises(ValueError):
                        verify(serial(bad),case,rate)

    def test_wrong_deadline_and_irq(self):
        for case in CASES:
            for hz in RATES:
                words = record(case,hz)
                limit = words[19] - hz//500
                for value in (10,limit):
                    words[20] = value
                    verify(serial(words),case,hz)
                for value in (9,limit+1):
                    words[20] = value
                    with self.assertRaisesRegex(ValueError,'rearmed'):
                        verify(serial(words),case,hz)
                with self.assertRaisesRegex(ValueError,'interrupts'):
                    verify(serial(record(case,hz)[:-1]+[0x1e1e]),case,hz)

    def test_callback_order(self):
        for name,order in [('irqqueue',132),('irqcancel',312),('irqrun',3124)]:
            words = record(name,19200000)
            words[17] = order
            with self.assertRaisesRegex(ValueError,'order'):
                verify(serial(words),name,19200000)

    def test_reject_mixed_scenarios(self):
        data = serial(record('irqqueue',19200000))
        for name,hz in [('irqqueue',62500000),('irqcancel',19200000),('irqrun',19200000),
                        ('irq',19200000),('irqqueue',0)]:
            with self.assertRaises(ValueError):
                verify(data,name,hz)

    def test_source_boundaries(self):
        self.assertEqual(part('abXcdYef','X','Y'),'Xcd')
        for text in ('X','Y','YX'):
            with self.assertRaises(ValueError):
                part(text,'X','Y')
