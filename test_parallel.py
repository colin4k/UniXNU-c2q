import unittest

from test_xnu_smp import record
import xnu_smp as smp
import xnu_parallel as par


# Two-core SMC capture. CPU 0 keeps job 0, then pulls job 1 on the next round.
DUAL = [0x4332515041520001,2,0x10001,19200000,2,2,
        0,2,3,3,3,2,2,1,0x12,0x41,0,6,3,0x20b666a50dfd5900,
        1,2,3,3,3,2,2,1,0x21,0x05,1,6,3,0x532970ffc5269701,
        0x50415220454e4400]


def fixture(rows):
    # A legal interleaving for testing both local and cross-CPU order checks.
    n = len(rows)
    out = []
    def add(i,*names):
        out.extend((i,name) for name in names)
    for i in range(n):
        add(i,'install_cpu','machine_load_context','idle','Switch_context','relay')
    for d,row in enumerate(rows):
        peers = sorted((p for p in range(n) if p!=d),key=row.__getitem__,reverse=True)
        for i in peers:
            add(i,'low_compute','IRQ','receive_sgi','parallel_empty',par.CSW)
        add(d,'parallel_seed','parallel_empty',par.CSW,*(['run_queue_enqueue']*n),'low_compute')
        for i in peers+[d]:
            add(i,'IRQ','receive_sgi')
            if i!=d:
                add(i,'parallel_pull','run_queue_dequeue','run_queue_enqueue')
            add(i,'parallel_choose',par.CSW,'run_queue_dequeue','Switch_context')
            if d==0:
                add(i,'high_entry')
        for i in range(n):
            add(i,'compute')
        for i in range(n):
            add(i,'Switch_context','parallel_restore','resumed')
    for i in range(n):
        add(i,'Switch_context')
    return out


class Parallel(unittest.TestCase):
    def test_capture(self):
        def check(data):
            fields = par.fields(2,'smc',19200000)
            return par.verify(smp.read_record(record(data),fields),2)
        self.assertEqual(check(DUAL),[[0,1],[1,0]])
        for i in range(len(DUAL)):
            bad = DUAL.copy()
            bad[i] = 0 if i in (2,15,29) else bad[i]^1
            with self.subTest(index=i),self.assertRaises(ValueError):
                check(bad)
        for data in (DUAL[:-1],DUAL+DUAL):
            with self.assertRaises(ValueError):
                check(data)
        swapped = DUAL.copy()
        swapped[14],swapped[28] = swapped[28],swapped[14]
        with self.assertRaisesRegex(ValueError,'dispatch'):
            check(swapped)

    def test_parallel_order(self):
        rows = [[0,3,1,2],[2,0,1,3],[3,1,0,2],[2,3,1,0]]
        events = fixture(rows)
        par.verify_trace(events,rows)
        self.assertEqual(sum(name=='IRQ' for _,name in events),28)
        self.assertEqual(sum(name=='Switch_context' for _,name in events),40)
        for name in {e for _,e in events}:
            k = next(k for k,(_,e) in enumerate(events) if e==name)
            for replacement in ([],[events[k]]*2,[((events[k][0]+1)%4,name)]):
                with self.subTest(event=name,replacement=replacement),self.assertRaises(ValueError):
                    par.verify_trace(events[:k]+replacement+events[k+1:],rows)
        with self.assertRaisesRegex(ValueError,'ticket'):
            par.verify_trace(events,[[0,1,3,2]]+rows[1:])

    def test_serialized_workers_rejected(self):
        rows = [[0,1],[1,0]]
        events = fixture(rows)
        par.verify_trace(events,rows)
        k = events.index((1,'compute'))
        # The first worker returns before the second computes. Each local
        # trace is still correct, as are the counts and assignment matrix.
        events[k],events[k+1] = events[k+1],events[k]
        with self.assertRaisesRegex(ValueError,'overlap'):
            par.verify_trace(events,rows)

    def test_wrong_image(self):
        with self.assertRaises(ValueError):
            smp.boot(2,'smc',migrate=True,parallel=True)
