import unittest
from dataclasses import replace

import xnu_smp as smp
import xnu_stream as st


# Dual-core HVC capture. Relative tick, operation, CPU, worker, argument.
HZ = 62500000
CAPTURE = """
       0 PARK       1 0 0
   40585 ARRIVE     0 0 0
  337838 PICK       0 0 16
  864812 BURST      0 0 0
  870775 ARRIVE     0 1 0
  876635 ARRIVE     0 2 0
  879173 NOTIFY     0 0 2
  890008 TICK       0 0 122305
  895843 SIGNAL     1 0 0
  907740 YIELD      0 0 0
  925889 PICK       1 1 48
  928059 PICK       0 2 32
 1607995 ARRIVE     0 3 1
 1613062 TICK       0 2 646097
 1613770 TICK       1 1 679217
 1614750 YIELD      0 2 0
 1615747 YIELD      1 1 1
 1617150 PICK       0 0 32
 1617920 PICK       1 3 33
 3109512 RESUME     0 0 3823
 3141121 PREPARE    0 0 0
 3212300 TICK       1 3 854897
 3219042 SLEEP      0 0 0
 3228279 YIELD      1 3 1
 3233690 PICK       0 2 16
 3321173 PULSE      1 0 1
 3326309 DUPLICATE  1 0 0
 3595452 WAKE       1 0 1
 3599452 PICK       1 1 49
 3602798 RESUME     0 2 20191
 3603279 PREPARE    0 2 0
 3607517 RESUME     1 1 21226
 3607709 PREPARE    1 1 0
 3614171 SLEEP      0 2 0
 3614766 SLEEP      1 1 0
 3624042 PULSE      0 1 1
 3625134 DUPLICATE  0 1 0
 3626293 WAKE       0 1 0
 3627417 PICK       0 1 16
 3636621 PULSE      1 2 1
 3637938 DUPLICATE  1 2 0
 3638820 WAKE       1 2 1
 3639635 PICK       1 3 49
 3641491 RESUME     1 3 26716
 3641586 PREPARE    1 3 0
 3644428 SLEEP      1 3 0
 3645372 PICK       1 0 33
 3705714 PULSE      0 3 1
 3706538 DUPLICATE  0 3 0
 3707415 WAKE       0 3 0
 3707946 TICK       0 1 80873
 3710954 YIELD      0 1 0
 3715141 PICK       0 3 32
 3719770 TICK       1 0 54341
 3720873 YIELD      1 0 1
 3721618 PICK       1 2 33
 4344155 TICK       1 2 425797
 4346491 YIELD      1 2 1
 4348573 PICK       1 0 33
 4351182 RESUME     1 0 1698
 4356902 PREPARE    1 0 250000
 4370295 SLEEP      1 0 0
 4372551 PICK       1 2 17
 4373858 RESUME     1 2 13306
 4373954 PREPARE    1 2 375000
 4377247 SLEEP      1 2 0
 4378151 PICK       1 1 16
 4379334 RESUME     1 1 2527
 4379422 PREPARE    1 1 312500
 4382204 SLEEP      1 1 0
 4384070 PARK       1 0 0
 4594106 TICK       0 3 599568
 4595906 RESUME     0 3 18737
 4596174 PREPARE    0 3 125000
 4602927 SLEEP      0 3 0
 4617883 ARM        0 0 0
 4632435 FIRE       0 0 0
 4650927 PULSE      0 0 1
 4656056 NOTIFY     0 0 2
 4661810 ARM        0 0 0
 4670182 SIGNAL     1 0 0
 4680491 EXPIRE     1 0 0
 4683612 WAKE       1 0 0
 4685035 PICK       1 0 16
 5100110 FIRE       0 0 0
 5105331 INVITE     0 1 0
 5112394 PULSE      0 2 1
 5127103 EXPIRE     0 3 1
 5129257 PARK       0 0 0
 5349505 EXPIRE     1 1 1
 5350143 EXPIRE     1 2 0
 5351666 WAKE       1 2 0
 5353200 PULSE      1 3 0
 5353825 WAKE       1 3 1
 5353994 NOTIFY     1 0 1
 5356969 TICK       1 0 590673
 5361563 YIELD      1 0 1
 5363426 PICK       1 3 33
 5363659 SIGNAL     0 0 0
 5365745 PULSE      0 1 0
 5366797 WAKE       0 1 1
 5367871 PICK       0 2 16
 5440239 TICK       1 3 86885
 5441032 TICK       0 2 99272
 5441724 YIELD      1 3 1
 5442696 PICK       1 0 49
 5444342 RESUME     1 0 18459
 5452303 DONE       1 0 253026475
 5455763 PICK       1 1 33
 5840683 RESUME     0 2 3102
 5843100 DONE       0 2 1336819956
 5845129 PICK       0 3 17
 5847926 RESUME     0 3 2715
 5848349 DONE       0 3 1786490412
 5848659 PARK       0 0 0
 6104606 TICK       1 1 385164
 6107355 RESUME     1 1 12037
 6119140 DONE       1 1 1419526096
 6125314 NOTIFY     1 0 1
 6132962 SIGNAL     0 0 0
"""


def sample():
    return [st.Event(int(t),op,int(i),int(j),int(a))
            for t,op,i,j,a in map(str.split,CAPTURE.strip().splitlines())]


def replay(rows):
    return st.replay(rows,2,HZ,smpwait=True)


class SmpWait(unittest.TestCase):
    def test_both_orders(self):
        stats=replay(sample())
        self.assertEqual([stats[k] for k in ('PREPARE','SLEEP','PULSE','WAKE')],[8]*4)
        self.assertEqual([stats[k] for k in ('EXPIRE','DUPLICATE','DONE')],[4]*3)
        self.assertEqual([stats[k] for k in ('free_event_wins','free_timeout_wins')],[1,1])
        self.assertEqual(stats['event_wins'],stats['timeout_wins'])
        with self.assertRaises(ValueError):
            st.replay(sample(),2,HZ)
        with self.assertRaises(ValueError):
            smp.boot(2,'smc',stream=True,smpwait=True)

    def test_wrong_role_or_result(self):
        rows=sample()
        for k,e in enumerate(rows):
            if e.op not in ('PREPARE','DUPLICATE','EXPIRE','PULSE','SLEEP','WAKE','INVITE'):
                continue
            for change in (dict(arg=e.arg^1),dict(cpu=e.cpu^1)):
                with self.subTest(k=k,change=change),self.assertRaises(ValueError):
                    replay(rows[:k]+[replace(e,**change)]+rows[k+1:])

    def test_missing_and_repeated(self):
        rows=sample()
        for k,e in enumerate(rows):
            if e.op in ('PREPARE','SLEEP','WAKE','PULSE','EXPIRE','DUPLICATE'):
                for copies in (0,2):
                    with self.subTest(k=k,copies=copies),self.assertRaises(ValueError):
                        replay(rows[:k]+[e]*copies+rows[k+1:])

    def test_deadline(self):
        rows=sample()
        k=next(i for i,e in enumerate(rows) if e.op=='PREPARE' and e.job==2 and e.arg)
        block=rows[k+1]
        self.assertEqual(block.op,'SLEEP')
        for cpu,op in [(block.cpu,'EXPIRE'),(1-block.cpu,'PULSE')]:
            early=st.Event(block.time,op,cpu,block.job,1)
            with self.subTest(op=op),self.assertRaisesRegex(ValueError,'early contender'):
                replay(rows[:k+2]+[early]+rows[k+2:])

    def test_expiry_trace(self):
        rows=[st.Event(0,'PREPARE',0,0,HZ//250),st.Event(0,'SLEEP',0,0,0),
              st.Event(1,'EXPIRE',0,0,1),st.Event(1,'PULSE',1,0,0),st.Event(1,'WAKE',1,0,0)]
        trace=[(i,name) for i in range(2) for name in ('install_cpu','machine_load_context','idle')]
        trace += [(0,name) for name in ('waitq_assert_wait64','waitq_thread_insert','waitq_wakeup64_one',
                                       'Switch_context','stream_detach','fifo_block','thread_timer_expire',
                                       'clear_wait_internal','waitq_pull_thread_locked','thread_go',
                                       'thread_unblock','thread_setrun')]
        trace += [(1,name) for name in ('waitq_wakeup64_one','fifo_check','stream_enqueue','run_queue_enqueue')]
        st.verify_trace(rows,trace,2,smpwait=True)
        for name in ('waitq_pull_thread_locked','thread_setrun','clear_wait_internal'):
            corrupt=[item for item in trace if item[1]!=name]
            with self.subTest(name=name),self.assertRaises(ValueError):
                st.verify_trace(rows,corrupt,2,smpwait=True)

    def test_callback_trace(self):
        # Event wins after the timeout has already been dispatched.
        rows=[st.Event(0,'PREPARE',0,0,HZ//250),st.Event(0,'SLEEP',0,0,0),
              st.Event(1,'PULSE',1,0,1),st.Event(1,'EXPIRE',0,0,0),st.Event(1,'WAKE',0,0,0)]
        trace=[(i,name) for i in range(2) for name in ('install_cpu','machine_load_context','idle')]
        trace += [(0,name) for name in ('waitq_assert_wait64','waitq_thread_insert','waitq_wakeup64_one',
                                       'Switch_context','stream_detach','fifo_block')]
        trace += [(1,name) for name in ('waitq_wakeup64_one','thread_go','thread_unblock',
                                       'late_cancel','thread_setrun')]
        trace += [(0,name) for name in ('thread_timer_expire','fifo_check','stream_enqueue','run_queue_enqueue')]
        st.verify_trace(rows,trace,2,smpwait=True)
        for k,(cpu,name) in enumerate(trace):
            if name in st.WAIT_SYMBOLS:
                for changes in ([],[(1-cpu,name)],[(cpu,name)]*2):
                    with self.subTest(k=k,changes=changes),self.assertRaises(ValueError):
                        st.verify_trace(rows,trace[:k]+changes+trace[k+1:],2,smpwait=True)
