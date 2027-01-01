import unittest

from test_xnu_smp import record
import xnu_smp as smp
import xnu_timeslice as ts

# Dual-core SMC trace with one same-core pull and one cross-core pull.
CAPTURE = [
    0x4332515449430001,2,0x10001,19200000,16,16,
    2,0x600000100,0x4b00,0x25df0,0x69252,0x600011011,0x4b00,0x25d7a,2,
    1,0x600000100,0x9600,0x9ce9,0x3592a,0x612001011,0x9600,0x1c6b0,0x3eb77,
    2,0x622011110,0x4b00,0x5801,0x1b63c,0x600010001,0x4b00,0x51c5,0x159a0,
    1,0x200010101,0x9600,0x1e5f9,0xcedea,0x600001010,0x9600,0x27dd1,0x30938,
    0,2,4,4,4,0,12,2,3,0x6a97f5237f6,
    1,2,4,4,4,1,12,2,3,0x4f9c5d008,0x54494320454e4400,
]


def parse(words):
    return ts.verify(smp.read_record(record(words),ts.fields(2,'smc',19200000)),2)


def events_for_capture():
    events = []
    def add(i,*names):
        events.extend((i,name) for name in names)
    for i in (0,1):
        add(i,'install_cpu','machine_load_context','idle','Switch_context','relay')
    for r in range(4):
        for i in (0,1):
            add(i,'slice_prepare','run_queue_enqueue',ts.CSW,'low_compute','IRQ','receive_timer',
                'slice_expire',ts.CSW,'run_queue_dequeue','Switch_context')
            if not r:
                add(i,'partner')
        for i in (1,0):
            add(i,'slice_offer','run_queue_enqueue')
        for i in ((1,0) if r==2 else (0,1)):
            add(i,'slice_balance')
            if (r,i) in ((1,1),(2,0)):
                add(i,'run_queue_dequeue','run_queue_enqueue')
        for i in (1,0):
            add(i,'slice_take','run_queue_dequeue','Switch_context','resume_frame','resumed')
    for i in (0,1):
        add(i,'Switch_context')
    return events


class Timeslice(unittest.TestCase):
    def test_return_and_accounting(self):
        rows = parse(CAPTURE)
        self.assertEqual([[s.after for s in row] for row in rows],[[0,1],[0,1],[1,0],[0,1]])
        self.assertEqual([s.transfer for row in rows for s in row if s.transfer],[0x12,0x22])
        for words in (CAPTURE[:-1],CAPTURE+CAPTURE):
            with self.assertRaises(ValueError):
                parse(words)
        for idx in (0,1,2,3,4,5,6,8,9,10,15,*range(42,len(CAPTURE))):
            bad = CAPTURE.copy()
            bad[idx] = 0 if idx in (2,6,9,15) else bad[idx]^1
            with self.subTest(field=idx),self.assertRaises(ValueError):
                parse(bad)

    def test_route(self):
        for shift,reason in ((0,'interrupted'),(4,'FIFO'),(8,'offer'),(12,'pull'),
                             (16,'initial queue'),(24,'donor'),(28,'donor'),(35,'route')):
            bad = CAPTURE.copy()
            bad[20] ^= 1<<shift
            with self.subTest(bit=shift),self.assertRaisesRegex(ValueError,reason):
                parse(bad)
        # Change the interrupted ADD phase while preserving the dispatch.
        bad = CAPTURE.copy()
        bad[7] = (bad[7]&0xffffffff)|(2<<32)
        with self.assertRaisesRegex(ValueError,'history'):
            parse(bad)

    def test_trace(self):
        rows = parse(CAPTURE)
        events = events_for_capture()
        ts.verify_trace(events,rows)
        for name in {e for _,e in events}:
            k = next(k for k,(_,e) in enumerate(events) if e==name)
            for replacement in ([],[events[k]]*2,[(1-events[k][0],name)]):
                with self.subTest(event=name,replacement=replacement),self.assertRaises(ValueError):
                    ts.verify_trace(events[:k]+replacement+events[k+1:],rows)
        k = events.index((1,'slice_offer'))
        changed = events[:k]+events[k+2:k+4]+events[k:k+2]+events[k+4:]
        with self.assertRaisesRegex(ValueError,'tickets'):
            ts.verify_trace(changed,rows)
        # Local paths still match, but one saved stack was published early.
        changed = events.copy()
        k = changed.index((1,'slice_offer'))
        j = changed.index((0,'partner'))-1
        changed[j:k+2] = changed[j+2:k+2]+changed[j:j+2]
        with self.assertRaisesRegex(ValueError,'overlapping queue phases'):
            ts.verify_trace(changed,rows)
