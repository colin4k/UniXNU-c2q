import unittest
from collections import Counter

import xnu_rearm as model
import xnu_smp as smp


HZ = 19200000

# QEMU dual-core SMC capture. Columns match model.fields.
ROWS = [
    [1,2,771590,790790,841607,915828,954228,979433,900617,925537,990442,1006130,5],
    [3,4,1006358,1025558,1027661,1030636,1069036,1223943,1030201,1097264,1225406,1228105,5],
    [5,6,1228140,1247340,1250000,1253184,1291584,1295443,1252741,1300522,1296396,1329280,2],
    [7,8,1329306,1348506,1350902,1353935,1392335,1395804,1353559,1400415,1398488,1400973,2],
    [9,10,1400990,1420190,1436270,1441092,1479492,1498125,1440689,1459151,1499861,1500862,5],
    [11,12,1500883,1520083,1564349,1567150,1605550,1666806,1566750,1593481,1667938,1721079,5],
    [13,14,1721113,1740313,1743450,1756334,1794734,1797562,1755774,1858270,1798484,1859097,2],
    [15,16,1859123,1878323,1889617,1904746,1943146,1979975,1904277,1987665,1981295,1988285,2],
]


def sample(**changes):
    words = [0x4332515241520001,2,0x10001,HZ,8,48,0,2,0,9,9,16,1,2,1,8,8,16]
    words += [v for row in ROWS for v in row]+[0x52415220454e4400]
    fields = model.fields(2,'smc',HZ)
    report = dict(zip(fields,words,strict=True))
    report.update(changes)
    return smp.read_record(''.join(f'{v:016x}\n' for v in report.values()),fields)


def trace():
    calls = []
    def add(i,names):
        calls.extend((i,name) for name in names.split())
    for cpu in (0,1):
        add(cpu,'install_cpu machine_load_context idle')
    add(0,'Switch_context relay rearm_resume')
    for k in range(8):
        arm = 'rearm_register waitq_assert_wait64 waitq_thread_insert schedule_call'
        if k:
            arm += ' rearm_deliver'
        add(0,arm+' Switch_context rearm_block IRQ receive_sgi rearm_claim')
        add(1,'IRQ receive_sgi rearm_event waitq_wakeup64_one thread_go thread_unblock '
              'cancel_call thread_setrun run_queue_enqueue rearm_take run_queue_dequeue '
              'waitq_wakeup64_one Switch_context rearm_resume')
        add(1,arm)
        old = 'IRQ receive_sgi rearm_deliver rearm_deliver'
        if k%4==0:
            add(0,old)
        add(1,'Switch_context rearm_block')
        if k%4==1:
            add(0,old)
        add(1,'IRQ receive_sgi rearm_claim rearm_deliver thread_timer_expire clear_wait_internal '
              'waitq_pull_thread_locked waitq_thread_remove thread_go thread_unblock thread_setrun '
              'run_queue_enqueue rearm_deliver')
        if k%4>=2:
            add(0,old)
        add(0,'rearm_take run_queue_dequeue waitq_wakeup64_one Switch_context rearm_resume')
    add(0,'Switch_context')
    return calls


class Rearm(unittest.TestCase):
    def test_capture(self):
        self.assertEqual(model.verify(sample(),2,HZ),Counter(moves=16,stale=8,replays=30,retired=2))
        model.verify_trace(sample(),2,trace())

    def test_wrong_identity_or_generation(self):
        for name in ['cpu0.runs','cpu1.irq','cpu1.entry','tickets','cpu0.cycle0.old_token',
                     'cpu0.cycle7.new_token','cpu0.cycle3.due_b','cpu0.cycle1.due_a']:
            with self.subTest(name=name),self.assertRaises(ValueError):
                model.verify(sample(**{name:sample()[name]+1}),2,HZ)
        with self.assertRaises(ValueError):
            smp.boot(2,'hvc',rearm=True,interlock=True)

    def test_wrong_window(self):
        for k,key,value in [(0,'irq_a',790789),(0,'state',2),(1,'old',1223944),
                            (2,'state',5),(2,'old',1296395),(3,'old',1395803),
                            (3,'state',3),(4,'back',1500884),(6,'irq_b',1794733)]:
            with self.subTest(k=k,key=key),self.assertRaises(ValueError):
                model.verify(sample(**{f'cpu0.cycle{k}.{key}':value}),2,HZ)

    def test_missing_or_repeated_dispatch(self):
        record,calls = sample(),trace()
        for symbol in ('thread_timer_expire','rearm_deliver','rearm_claim','IRQ','cancel_call',
                       'thread_setrun','run_queue_dequeue','Switch_context','rearm_resume'):
            k = next(i for i,(_,name) in enumerate(calls) if name==symbol)
            for copies in (0,2):
                with self.subTest(symbol=symbol,copies=copies),self.assertRaises(ValueError):
                    model.verify_trace(record,2,calls[:k]+[calls[k]]*copies+calls[k+1:])

    def test_early_callback_crosses_switch(self):
        calls = trace()
        start = calls.index((0,'IRQ'),calls.index((1,'schedule_call')))
        calls.insert(start,calls.pop(start+4))
        with self.assertRaisesRegex(ValueError,'cross-CPU'):
            model.verify_trace(sample(),2,calls)

    def test_expiry_overlap_requires_lock_retry(self):
        record = sample(**{'cpu0.cycle3.state':4})
        with self.assertRaisesRegex(ValueError,'cross-CPU'):
            model.verify_trace(record,2,trace())
        calls = trace()
        k = calls.index((1,'waitq_thread_remove'))
        calls.insert(k,(1,'waitq_lock_wait'))
        with self.assertRaisesRegex(ValueError,'retry'):
            model.verify_trace(sample(),2,calls)

    def test_stale_inside_lock_retry(self):
        # The timer releases the worker lock while waiting for a busy FIFO.
        # Slot retirement can then run between reserve and removal.
        record = sample()
        record.update({key.replace('cpu0.', 'cpu2.'):v for key,v in record.items()
                       if key.startswith('cpu0.cycle')})
        record['cpu0.cycle3.state']=4
        calls = trace()
        other = [(i+2,name) for i,name in calls]
        removals = [j for j,item in enumerate(calls) if item==(1,'waitq_thread_remove')]
        j=removals[3]
        old=calls.index((0,'IRQ'),j)
        delivery=calls[old:old+4]
        del calls[old:old+4]
        calls[j:j]=delivery
        with self.assertRaisesRegex(ValueError,'cross-CPU'):
            model.verify_trace(record,4,calls+other)
        calls.insert(j,(1,'waitq_lock_wait'))
        model.verify_trace(record,4,calls+other)
        calls.insert(j,(1,'waitq_lock_wait'))
        with self.assertRaisesRegex(ValueError,'retry'):
            model.verify_trace(record,4,calls+other)
