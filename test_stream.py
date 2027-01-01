import unittest
from dataclasses import replace

import xnu_smp as smp
import xnu_stream as st


# 2 CPUs, 19.2 MHz SMC. Timestamps are relative to the first event.
# tick  operation  CPU  job  payload
CAPTURE = """
      0 PARK    1 0 0
  27654 ARRIVE  0 0 0
 212744 PICK    0 0 16
 694070 BURST   0 0 0
 694994 ARRIVE  0 1 0
 697259 ARRIVE  0 2 0
 697997 NOTIFY  0 0 2
 701274 TICK    0 0 5070285
 705381 YIELD   0 0 0
 706928 PICK    0 1 48
 740352 SIGNAL  1 0 0
 746075 ARRIVE  1 3 1
 747031 PICK    1 3 17
 770292 TICK    0 1 2040109
 770507 YIELD   0 1 0
 770608 PICK    0 2 48
 890835 TICK    1 3 10910636
 903156 RESUME  1 3 340958
 904927 SLEEP   1 3 115200
 906922 PICK    1 0 32
 908721 RESUME  1 0 158447
 908766 SLEEP   1 0 57600
 909148 PICK    1 1 16
 909322 RESUME  1 1 63754
 909352 SLEEP   1 1 76800
 909860 PARK    1 0 0
 973274 WAKE    0 0 1
 974515 NOTIFY  0 0 2
 975414 TICK    0 2 4792524
 975715 RESUME  0 2 149767
 975851 SLEEP   0 2 96000
 976283 PICK    0 0 17
 976510 SIGNAL  1 0 0
 976672 PARK    1 0 0
1015322 WAKE    0 1 0
1015837 NOTIFY  0 0 2
1016389 TICK    0 0 2553505
1016538 YIELD   0 0 0
1016625 PICK    0 1 32
1017809 SIGNAL  1 0 0
1018008 PICK    1 0 16
1018812 RESUME  1 0 79798
1018981 SLEEP   1 0 76800
1019004 PARK    1 0 0
1147051 WAKE    0 0 0
1148656 WAKE    0 2 1
1149673 WAKE    0 3 0
1149949 NOTIFY  0 0 2
1150608 TICK    0 1 2387181
1150837 YIELD   0 1 0
1152186 PICK    0 0 48
1152314 SIGNAL  1 0 0
1152610 PICK    1 2 17
1175420 TICK    1 2 2892332
1175689 RESUME  1 2 90386
1175803 SLEEP   1 2 115200
1175905 PICK    1 3 32
1196138 TICK    0 0 2876269
1196291 YIELD   0 0 0
1196360 PICK    0 1 32
1197055 RESUME  0 1 74600
1197092 SLEEP   0 1 96000
1197142 PICK    0 0 16
1198051 RESUME  0 0 89884
1224669 DONE    0 0 10502706884
1225401 PARK    0 0 0
1273268 TICK    1 3 4569548
1274449 RESUME  1 3 142799
1274599 SLEEP   1 3 38400
1277097 ARM     1 0 0
1324181 FIRE    1 0 0
1324706 WAKE    1 1 1
1324742 WAKE    1 2 0
1324797 WAKE    1 3 1
1324821 NOTIFY  1 0 1
1326118 PICK    1 1 33
1333518 SIGNAL  0 0 0
1333744 PICK    0 2 16
1347272 TICK    1 1 3733001
1347443 YIELD   1 1 1
1347527 PICK    1 3 33
1370678 TICK    1 3 3485133
1370817 YIELD   1 3 1
1370879 PICK    1 1 33
1371160 RESUME  1 1 116656
1371208 DONE    1 1 4213334054
1371252 PICK    1 3 17
1371347 RESUME  1 3 108911
1371370 DONE    1 3 22539702040
1371404 PARK    1 0 0
1378701 TICK    0 2 1702188
1378833 RESUME  0 2 53194
1378913 DONE    0 2 9915044832
1380393 NOTIFY  0 0 2
2216243 SIGNAL  1 0 0
"""


def sample():
    return [st.Event(int(t),op,int(i),int(j),int(a))
            for t,op,i,j,a in map(str.split,CAPTURE.strip().splitlines())]


class Stream(unittest.TestCase):
    def test_replay(self):
        counts = st.replay(sample(),2,19200000)
        self.assertEqual([counts[k] for k in ('ARRIVE','PICK','TICK','YIELD','RESUME','DONE')],
                         [4,19,12,7,12,4])
        self.assertEqual([counts[k] for k in ('SLEEP','WAKE','SIGNAL','FIRE','steals','irq_moves')],
                         [8,8,6,1,5,3])

    def test_missed_deadline_and_corruption(self):
        events = sample()
        for op,change in [('ARRIVE',dict(job=1)),('TICK',dict(arg=0)),('RESUME',dict(arg=1)),
                          ('PICK',dict(arg=17)),('YIELD',dict(cpu=1)),('NOTIFY',dict(arg=1)),
                          ('DONE',dict(arg=0)),('SLEEP',dict(arg=10)),('SIGNAL',dict(cpu=0))]:
            k = next(i for i,e in enumerate(events) if e.op==op)
            with self.subTest(op=op),self.assertRaises(ValueError):
                st.replay(events[:k]+[replace(events[k],**change)]+events[k+1:],2,19200000)
        for op in ('WAKE','FIRE'):
            k = next(i for i,e in enumerate(events) if e.op==op)
            with self.subTest(op=op),self.assertRaisesRegex(ValueError,'early|deadline'):
                st.replay(events[:k]+[replace(events[k],time=events[k-1].time)]+events[k+1:],2,19200000)
        with self.assertRaisesRegex(ValueError,'lost wakeup'):
            st.replay(events[:-1],2,19200000)
        k = next(i for i,e in enumerate(events) if e.op=='WAKE')
        with self.assertRaisesRegex(ValueError,'stale'):
            st.replay(events[:k+1]+events[k:],2,19200000)

    def test_serial(self):
        data = sample()
        values = [0x433251464c4f0001,2,0x10001,19200000,len(data)]
        for e in data:
            values.extend((e.time,st.OPS.index(e.op)<<56|e.cpu<<48|e.job<<40|e.arg))
        for i in range(2):
            irq = sum(e.cpu==i and e.op in ('TICK','SIGNAL','FIRE') for e in data)
            values.extend((2,irq,i))
        values.append(0x464c4f20454e4400)
        def decode(words):
            return st.decode(''.join(f'{n:016x}\n' for n in words),2,'smc',19200000)
        self.assertEqual(decode(values),data)
        for k in (0,1,2,3,4,6,-1,-2,-3,-4):
            bad = values.copy()
            bad[k] = 0
            with self.subTest(index=k),self.assertRaises(ValueError):
                decode(bad)
        with self.assertRaisesRegex(ValueError,'CPU 3'):
            st.decode('bad000030000004d\n',4,'hvc',19200000)

    def test_trace(self):
        # Preempt a thread and return from its IRQ on another CPU.
        events = [st.Event(k,op,i,0,0) for k,(op,i) in enumerate([
            ('ARRIVE',0),('PICK',0),('TICK',0),('YIELD',0),('PICK',1),('RESUME',1)])]
        trace = [(i,name) for i in range(2) for name in ('install_cpu','machine_load_context','idle')]
        trace += [(0,name) for name in ('stream_enqueue','run_queue_enqueue','run_queue_dequeue',
                  st.CSW,'Switch_context','relay','low_compute','IRQ','stream_irq','stream_expire',
                  st.CSW,'Switch_context','stream_detach','stream_enqueue','run_queue_enqueue')]
        trace += [(1,name) for name in ('run_queue_dequeue',st.CSW,'Switch_context','returned')]
        st.verify_trace(events,trace,2)
        for k,(cpu,name) in enumerate(trace):
            for replacement in ([],[(1-cpu,name)],[(cpu,name)]*2):
                with self.subTest(index=k),self.assertRaises(ValueError):
                    st.verify_trace(events,trace[:k]+replacement+trace[k+1:],2)
        with self.assertRaises(ValueError):
            smp.boot(2,'smc',timeslice=True,stream=True)
