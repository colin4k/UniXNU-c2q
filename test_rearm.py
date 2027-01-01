import unittest
from collections import Counter

import xnu_rearm as model
import xnu_smp as smp


HZ = 19200000

# QEMU dual-core SMC capture. Columns match model.fields.
ROWS = [
    [1,2,140515,159715,572618,709297,747697,751723,697570,717111,775840,780055,5],
    [3,4,780256,799456,811631,872909,911309,930514,870730,886430,941746,953878,5],
    [5,6,953899,973099,974796,1020794,1059194,1062066,1019426,1071097,1065034,1072295,2],
    [7,8,1072316,1091516,1093123,1107793,1146193,1148723,1106729,1153439,1153510,1154777,2],
    [9,10,1154796,1173996,1180780,1185725,1224125,1225955,1184942,1187818,1228198,1231904,5],
    [11,12,1231925,1251125,1252533,1256685,1295085,1296799,1255967,1259948,1299047,1300156,5],
    [13,14,1300174,1319374,1320980,1329257,1367657,1369936,1328526,1373458,1371823,1374239,2],
    [15,16,1374257,1393457,1395373,1399107,1437507,1439503,1398452,1445857,1443463,1446686,2],
]


def sample(**changes):
    words = [0x4332515241520003,2,0x10001,HZ,8,48,0,2,0,9,9,16,1,2,1,8,8,16,8,16,8,8,16,4,4,8,4,4,4]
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
        replay = ' rearm_deliver' if k else ''
        scanner,editor = (0,1) if k&2 else (1,0)
        add(0,arm+replay+' Switch_context rearm_block')
        add(1,'rearm_transfer timer_queue_migrate'+enter*2+' timer_queue_migrate'+enter)
        moves = 'timer_call_entry_dequeue timer_call_entry_enqueue_deadline '*2
        cancel = 'timer_call_cancel timer_call_entry_dequeue timer_queue_cancel timer_call_cancel'
        if scanner==0:
            add(1,'timer_queue_migrate '+moves+cancel)
            add(0,'install_conflict'+enter+' '+expire)
        else:
            add(1,'install_conflict'+enter+' timer_queue_migrate')
        add(scanner,'scan_locked')
        add(editor,'edit_conflict')
        add(editor,'timer_call_enter_with_leeway timer_queue_assign' if k&1 else 'timer_call_cancel')
        add(editor,'edit_queued')
        if scanner==1:
            add(1,moves)
        add(scanner,'timer_call_entry_dequeue_async')
        if scanner==0:
            add(0,'timer_call_entry_dequeue migrated_fire')
        add(editor,'check_detached')
        add(editor,'timer_call_entry_enqueue_deadline' if k&1 else 'timer_queue_cancel')
        if scanner==1:
            add(1,'scan_complete '+cancel)
            add(0,expire)
            if k&1:
                add(0,'timer_call_entry_dequeue replacement_fire')
            add(0,'timer_call_entry_dequeue migrated_fire')
        add(0,'timer_call_entry_dequeue rearm_claim')
        if scanner==0:
            add(0,'scan_complete')
        add(1,'IRQ receive_sgi rearm_event waitq_wakeup64_one thread_go thread_unblock '
              'cancel_call timer_call_cancel thread_setrun run_queue_enqueue rearm_take run_queue_dequeue '
              'waitq_wakeup64_one Switch_context rearm_resume')
        add(1,arm)
        if k%4==3:
            add(1,'shorten_replacement'+enter)
        add(1,replay)
        old = 'IRQ receive_sgi rearm_deliver rearm_deliver'
        if k%4==0:
            add(0,old)
        add(1,'Switch_context rearm_block')
        if k%4==1:
            add(0,old)
        add(1,expire)
        if k%4==3:
            add(1,'timer_call_entry_dequeue replacement_fire')
        add(1,'timer_call_entry_dequeue rearm_claim rearm_deliver thread_timer_expire clear_wait_internal '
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
                         local_rejects=8,migrated=16,remote_cancels=8,migrated_fires=8,dispatches=16,
                         migrate_skips=4,expire_skips=4,detached=8,canceled=4,rearmed=4,replacements=4))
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
                      'cpu0.migrated_fires','cpu0.dispatches','cpu0.migrate_skips','cpu0.expire_skips',
                      'cpu0.detached','cpu0.canceled','cpu0.rearmed','cpu0.replacements']:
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

    def test_inverted_lock_order(self):
        # Keep each CPU's local path valid while breaking one cross-core edge.
        for cycle in range(8):
            for first,last in [('scan_locked','edit_queued'),
                               ('edit_queued','timer_call_entry_dequeue_async'),
                               ('timer_call_entry_dequeue_async','check_detached')]:
                calls = trace()
                a,b = ([j for j,(_,name) in enumerate(calls) if name==symbol][cycle]
                       for symbol in (first,last))
                self.assertLess(a,b)
                # Normal entries between the two events belong to the scanner
                # during migration. Preserve them in their original positions.
                if first in ('scan_locked','edit_queued'):
                    calls.insert(b,calls.pop(a))
                else:
                    calls.insert(a,calls.pop(b))
                with self.subTest(cycle=cycle,edge=first),self.assertRaisesRegex(ValueError,'cross-CPU'):
                    model.verify_trace(sample(),2,calls)

    def test_lock_held_through_regular_pop(self):
        for k in range(8):
            calls=trace()
            if k&2:
                j=[i for i,(_,name) in enumerate(calls) if name=='check_detached'][k]
                # Move the check ahead of the pop but after the async detach.
                calls.insert(j-2,calls.pop(j))
            else:
                j=[i for i,(_,name) in enumerate(calls) if name=='edit_queued'][k]
                # Cross the first migration pop without crossing the async detach.
                calls.insert(j+1,calls.pop(j))
            with self.subTest(cycle=k),self.assertRaisesRegex(ValueError,'cross-CPU'):
                model.verify_trace(sample(),2,calls)

    def test_replacement_owner(self):
        for i in (0,1):
            calls=trace()
            j=calls.index((i,'replacement_fire'))
            calls[j]=(i^1,'replacement_fire')
            with self.assertRaises(ValueError):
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
                       'scan_locked','edit_queued','timer_call_entry_dequeue_async','check_detached',
                       'scan_complete','replacement_fire','shorten_replacement','rearm_next','timer_queue_migrate','timer_call_cancel','timer_queue_cancel','migrated_fire',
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
