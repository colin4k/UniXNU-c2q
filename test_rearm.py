import unittest
from collections import Counter

import xnu_rearm as model
import xnu_smp as smp


HZ = 19200000

# QEMU dual-core SMC capture. Columns match model.fields.
ROWS = [
    [1,2,84812,104012,206798,266853,305253,308285,252160,277122,324664,328846,5],
    [3,4,329071,348271,353210,358463,396863,401336,357718,361928,406342,409120,5],
    [5,6,409149,428349,431091,436538,474938,477846,435805,485339,481674,486278,2],
    [7,8,486295,505495,509668,516380,554780,558337,515244,564762,563419,565692,2],
    [9,10,565725,584925,589463,597146,635546,637834,596038,599923,640499,641607,5],
    [11,12,641629,660829,663388,671054,709454,712238,669955,674690,715049,717466,5],
    [13,14,717493,736693,738920,743854,782254,785111,742776,790026,788092,791376,2],
    [15,16,791403,810603,814223,818569,856969,862595,817723,867544,867617,869191,2],
]


def sample(**changes):
    words = [0x4332515241520002,2,0x10001,HZ,8,48,0,2,0,9,9,16,1,2,1,8,8,16,8,16,8,8,16]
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
    enter = ' timer_call_enter_with_leeway timer_queue_assign timer_call_entry_enqueue_deadline'
    expire = 'rearm_next IRQ receive_sgi rearm_expire timer_queue_expire timer_queue_expire_with_options '
    for k in range(8):
        arm = 'rearm_register waitq_assert_wait64 waitq_thread_insert schedule_call'+enter
        if k:
            arm += ' rearm_deliver'
        add(0,arm+' Switch_context rearm_block')
        add(1,'rearm_transfer timer_queue_migrate'+enter*2+' timer_queue_migrate'+enter+' timer_queue_migrate')
        add(1,'timer_call_entry_dequeue timer_call_entry_enqueue_deadline '*2)
        add(1,'timer_call_cancel timer_call_entry_dequeue timer_queue_cancel timer_call_cancel')
        add(0,expire+'timer_call_entry_dequeue migrated_fire timer_call_entry_dequeue rearm_claim')
        add(1,'IRQ receive_sgi rearm_event waitq_wakeup64_one thread_go thread_unblock '
              'cancel_call timer_call_cancel thread_setrun run_queue_enqueue rearm_take run_queue_dequeue '
              'waitq_wakeup64_one Switch_context rearm_resume')
        add(1,arm)
        old = 'IRQ receive_sgi rearm_deliver rearm_deliver'
        if k%4==0:
            add(0,old)
        add(1,'Switch_context rearm_block')
        if k%4==1:
            add(0,old)
        add(1,expire+'timer_call_entry_dequeue rearm_claim rearm_deliver thread_timer_expire clear_wait_internal '
              'waitq_pull_thread_locked waitq_thread_remove thread_go thread_unblock thread_setrun '
              'run_queue_enqueue rearm_deliver')
        if k%4>=2:
            add(0,old)
        add(0,'rearm_take run_queue_dequeue waitq_wakeup64_one Switch_context rearm_resume')
    add(0,'Switch_context')
    return calls


class Rearm(unittest.TestCase):
    def test_capture(self):
        self.assertEqual(model.verify(sample(),2,HZ),Counter(moves=16,stale=8,replays=30,retired=2,
                         local_rejects=8,migrated=16,remote_cancels=8,migrated_fires=8,dispatches=16))
        model.verify_trace(sample(),2,trace())

    def test_wrong_identity_or_generation(self):
        for name in ['cpu0.runs','cpu1.irq','cpu1.entry','tickets','cpu0.cycle0.old_token',
                     'cpu0.cycle7.new_token','cpu0.cycle3.due_b','cpu0.cycle1.due_a']:
            with self.subTest(name=name),self.assertRaises(ValueError):
                model.verify(sample(**{name:sample()[name]+1}),2,HZ)
        with self.assertRaises(ValueError):
            smp.boot(2,'hvc',rearm=True,interlock=True)

    def test_timer_report(self):
        for field in ['magic','cpu0.local_rejects','cpu0.migrated','cpu0.remote_cancels',
                      'cpu0.migrated_fires','cpu0.dispatches']:
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'Unexpected'):
                sample(**{field:sample()[field]-1})

    def test_remote_cancel_before_expiry(self):
        calls = trace()
        j = calls.index((0,'rearm_next'))
        calls.insert(j-1,calls.pop(j))
        with self.assertRaisesRegex(ValueError,'cross-CPU'):
            model.verify_trace(sample(),2,calls)

    def test_source_waits_for_destination(self):
        calls = trace()
        j = calls.index((0,'rearm_block'))
        calls.insert(j+2,calls.pop(j))
        with self.assertRaisesRegex(ValueError,'cross-CPU'):
            model.verify_trace(sample(),2,calls)

    def test_wrong_target(self):
        calls = trace()
        j = calls.index((0,'migrated_fire'))
        calls[j] = (1,'migrated_fire')
        with self.assertRaises(ValueError):
            model.verify_trace(sample(),2,calls)

    def test_wrong_window(self):
        for k,key,value in [(0,'irq_a',ROWS[0][3]-1),(0,'state',2),
                            (1,'old',ROWS[1][7]+1),(2,'state',5),(2,'old',ROWS[2][10]-1),
                            (3,'old',ROWS[3][7]-1),(3,'state',3),(4,'back',ROWS[5][2]+1),
                            (6,'irq_b',ROWS[6][6]-1)]:
            with self.subTest(k=k,key=key),self.assertRaises(ValueError):
                model.verify(sample(**{f'cpu0.cycle{k}.{key}':value}),2,HZ)

    def test_missing_or_repeated_dispatch(self):
        record,calls = sample(),trace()
        for symbol in ('thread_timer_expire','rearm_deliver','rearm_claim','IRQ','cancel_call',
                       'thread_setrun','run_queue_dequeue','Switch_context','rearm_resume',
                       'rearm_next','timer_queue_migrate','timer_call_cancel','timer_queue_cancel','migrated_fire',
                       'timer_call_entry_dequeue','timer_queue_expire','timer_queue_assign'):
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
