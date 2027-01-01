import unittest

from xnu_cold import OBJS
from xnu_context import CASES, routines, verify
from xnu_objects import inspect_object, metadata
from xnu_timer import RATES


def record(case,hz):
    # Wire records include the baseline c2q ADT and the independent guest clock.
    header = [0xfffffff00803b000,0xfffffff00800c000,13680,8,1,0,19200000,0,0,0x17000000,hz]
    if case=='ctxcancel':
        return header + [11,5,0,3,1,2,123131,12,1,1,0,28,0,0x1b1b]
    if case=='ctxlate':
        return header + [12,5,0,3,1,2,123131,22,0,2,1,468,0,0x1b1b1b]
    if case=='ctxtieevent':
        return header + [13,5,0,3,1,2,123131,12,1,1,0,48,0,0x1b1b]
    if case=='ctxtietimeout':
        return header + [14,5,0,3,1,2,123131,22,0,2,1,48,0,0x1b1b]
    if case=='ctxhash':
        return header + [29,0,0,1,0,32,19,13,13,10,0,0xffffffff,5,8]
    if case=='ctxrefault':
        return header + [30,0,0,1,0,32,7,2,1,79,6,0xffffffff,5,13]
    competition = {
        'ctxinvert':(73,88,8,1020,1), 'ctxinherit':(74,80,0,2520,0),
        'ctxdrop':(75,88,8,1620,1), 'ctxrestore':(76,80,0,2920,0),
        'ctxurgent':(77,88,8,2547,5),
    }
    interrupt_competition = {
        'ctxinvertirq':(78,88,8,1020,1), 'ctxinheritirq':(79,80,0,2520,0),
        'ctxdropirq':(80,88,8,1620,1), 'ctxrestoreirq':(81,80,0,2920,0),
        'ctxurgentirq':(82,88,8,2547,5),
    }
    if case in interrupt_competition:
        mode,switches,early,priorities,request = interrupt_competition[case]
        path = 0x0808080808 if case == 'ctxurgentirq' else 0x0808080800
        return header + [mode,switches,early,25,16,32,42,priorities,request,path,96,0xffffffff,5,108]
    if case in competition:
        mode,switches,early,priorities,request = competition[case]
        return header + [mode,switches,early,25,16,32,42,priorities,request,early,96,0xffffffff,5,108]
    chain = {
        'ctxchain':(69,25,2510,0,96), 'ctxchainrekey':(70,29,2910,0,96),
        'ctxchainleaf':(71,25,1616,8,88), 'ctxchainmid':(72,25,2510,8,88),
    }
    if case in chain:
        mode,peak,remaining,timeouts,delivered = chain[case]
        return header + [mode,72,0,25,16,32,42,peak,remaining,timeouts,delivered,0xffffffff,5,108]
    dual = {
        'ctxdualb':(63,1,0,16,56), 'ctxdualc':(64,2,0,16,56),
        'ctxdualexpireb':(65,2,8,8,48), 'ctxdualexpirec':(66,1,8,8,48),
        'ctxdualnonheadb':(67,2,8,8,48), 'ctxdualnonheadc':(68,1,8,8,48),
    }
    if case in dual:
        mode,first,expired,boosts,delivered = dual[case]
        return header + [mode,72,0,25,16,32,42,first,expired,boosts,delivered,0xffffffff,5,108]
    timed = {
        'ctxrcvearly':(47,8,0,8), 'ctxrcvlate':(48,0,8,8),
        'ctxrcvtiewin':(49,8,0,8), 'ctxrcvtielose':(50,0,8,8),
        'ctxsndearly':(51,8,0,48), 'ctxsndlate':(52,0,8,48),
        'ctxsndtiewin':(53,8,0,48), 'ctxsndtielose':(54,0,8,48),
    }
    if case.endswith('irq') and case[:-3] in timed:
        mode,woken,expired,delivered = timed[case[:-3]]
        irqs = 16 if mode in (48,52) else 8
        return header + [mode+8,40,0,9,16,32,42,woken,expired,irqs,delivered,0xffffffff,5,108]
    if case in timed:
        mode,woken,expired,delivered = timed[case]
        return header + [mode,40,0,9,16,32,42,woken,expired,expired,delivered,0xffffffff,5,108]
    if case=='ctxsend':
        return header + [45,40,0,9,16,32,42,8,8,8,0,0xffffffff,5,108]
    if case=='ctxsendshort':
        return header + [46,40,0,9,16,32,42,8,8,8,8,0xffffffff,5,108]
    if case=='ctxdirect':
        return header + [43,40,0,9,16,32,42,8,8,8,0,0xffffffff,5,108]
    if case=='ctxrequeue':
        return header + [44,40,0,9,16,32,42,8,8,0,8,0xffffffff,5,108]
    if case=='ctxmsg':
        return header + [40,24,0,9,8,32,42,16,16,0,0,0xffffffff,5,108]
    if case=='ctxfull':
        return header + [41,24,0,9,8,32,42,40,40,8,0,0xffffffff,5,108]
    if case=='ctxshort':
        return header + [42,24,0,9,8,32,42,24,16,0,16,0xffffffff,5,108]
    if case=='ctxipc':
        return header + [38,24,0,9,8,32,42,8,0,8,15,0xffffffff,5,108]
    if case=='ctxrights':
        return header + [39,24,0,9,8,32,42,8,8,0,15,0xffffffff,5,108]
    if case=='ctxnative':
        return header + [36,24,0,9,8,32,43,2,4,2,1,0xffffffff,5,113]
    if case=='ctxretry':
        return header + [37,24,0,9,8,32,43,2,5,2,1,0xffffffff,5,113]
    if case=='ctxkreap':
        return header + [35,24,0,9,8,32,42,16,16,2,1736,0xffffffff,5,108]
    if case=='ctxkthread':
        return header + [33,24,0,9,8,32,42,16,16,4,8,0xffffffff,5,108]
    if case=='ctxkthreadvm':
        return header + [34,24,0,9,8,32,43,16,16,4,8,0xffffffff,5,113]
    if case=='ctxktask':
        return header + [31,0,0,1,0,32,10,1,2,81,95,0xffffffff,5,12]
    if case=='ctxktaskvm':
        return header + [32,0,0,1,0,32,11,2,1,79,10,0xffffffff,5,17]
    if case=='ctxzone':
        return header + [26,0,0,1,0,32,6,220,4,4,2,0xffffffff,5,8]
    if case=='ctxmap':
        return header + [27,0,0,1,0,32,6,12,12,416,4,0xffffffff,5,8]
    if case=='ctxfault':
        return header + [28,0,0,1,0,32,7,1,1,79,5,0xffffffff,5,11]
    if case=='ctxvmboot':
        return header + [25,0,0,1,0,32,6,5,2,3,8192,0xffffffff,5,8]
    if case=='ctxpmap':
        return header + [22,0,0,1,0,32,4,15,4,4,4,0xffffffff,5,2]
    if case=='ctxpvalias':
        return header + [23,0,0,1,0,32,5,1,4,2,5,0xffffffff,5,6]
    if case=='ctxpmapstack':
        return header + [24,24,0,9,8,32,34,16,32,32,64,0xffffffff,5,96]
    if case=='ctxresident':
        return header + [19,0,0,1,0,2,64,32,32,0,32,32,1,2]
    if case=='ctxreslow':
        return header + [20,0,0,1,0,2,64,32,28,4,28,28,1,2]
    if case=='ctxresstack':
        return header + [21,24,0,9,8,32,34,16,32,32,64,0xffffffff,5,96]
    if case=='ctxpages':
        return header + [16,0,0,1,0,30,15,1,3,3,0,0xffffffff,5,4]
    if case=='ctxheap':
        return header + [17,0,0,1,0,1,3,2,9,9,16,0xffffffff,5,25]
    if case=='ctxvmstack':
        return header + [18,24,0,9,8,8,16,16,32,32,64,0xffffffff,5,96]
    if case=='ctxpool':
        return header + [15,24,0,9,8,8,16,16,16,8,16,3,0,0]
    if case=='ctxevent':
        return header + [8,4,0,2,2,1,12321,2,21,2,2,0,0,0]
    if case=='ctxone':
        return header + [9,5,0,3,2,1,123121,2,12,2,2,0,0,0]
    if case=='ctxidle':
        return header + [10,5,0,3,2,1,123121,2,12,2,1,1,0,0x1b1b]
    if case=='ctxpair':
        return header + [0,64,0,33,32,0,0,0,0,0,0,0,0,0]
    if case=='ctxwake':
        return header + [6,2,1,2,1,3,2,112,121,0x14462f,7,1,0,0x1b1b1b]
    if case=='ctxequal':
        return header + [7,2,1,2,1,3,2,112,121,0x2f2f2f,7,0,0,0x1b1b1b]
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

    def test_traditional_scheduler_decisions(self):
        for case in ('ctxwake','ctxequal'):
            for index,value,field in [(13,2,'preemptions'),(18,122,'owners'),(19,131,'dispatches'),
                                      (20,0x14142f,'queue_levels'),(21,5,'reasons')]:
                words = record(case,62500000)
                words[index] = value
                with self.subTest(case=case,index=index),self.assertRaisesRegex(ValueError,field):
                    verify(serial(words),case,62500000)
        # Even with the mode corrected, identical switch counts cannot hide a different queue.
        words = record('ctxequal',62500000)
        words[11] = 6
        with self.assertRaisesRegex(ValueError,'queue_levels'):
            verify(serial(words),'ctxwake',62500000)

    def test_waitq_evidence(self):
        for case,index,value,field in [
                ('ctxevent',19,12,'wake_order'),('ctxone',19,21,'wake_order'),
                ('ctxone',20,1,'misses'),('ctxidle',21,2,'retired'),
                ('ctxidle',22,0,'idle_runs'),('ctxidle',24,0x1b,'interrupts')]:
            words = record(case,19200000)
            words[index] = value
            with self.subTest(case=case,index=index),self.assertRaisesRegex(ValueError,field):
                verify(serial(words),case,19200000)

    def test_deadline_and_reuse_evidence(self):
        for case,index,value,field in [
                ('ctxcancel',22,48,'irq_deadlines'),('ctxlate',21,0,'misses'),
                ('ctxtieevent',18,22,'outcomes'),('ctxtietimeout',19,1,'cancellations'),
                ('ctxlate',20,1,'expirations'),('ctxcancel',24,0x1b1b1b,'interrupts')]:
            words = record(case,19200000)
            words[index] = value
            with self.subTest(case=case,index=index),self.assertRaisesRegex(ValueError,field):
                verify(serial(words),case,19200000)

    def test_worker_lifetime_evidence(self):
        for index,value,field in [(19,15,'reclaimed'),(20,0,'exhausted'),(21,0,'rejected'),
                                  (22,1,'free_bitmap')]:
            words = record('ctxpool',62500000)
            words[index] = value
            with self.subTest(index=index),self.assertRaisesRegex(ValueError,field):
                verify(serial(words),'ctxpool',62500000)

    def test_zone_and_map_evidence(self):
        for case,index,value,field in [
                ('ctxzone',18,219,'capacity'),('ctxzone',19,0,'exhaustions'),
                ('ctxzone',20,0,'reuses'),('ctxzone',21,4,'inline_zones'),
                ('ctxmap',18,6,'links'),('ctxmap',19,6,'unlinks'),
                ('ctxmap',20,208,'boundary_lookups'),('ctxmap',21,1,'peak_holes')]:
            words = record(case,19200000)
            words[index] = value
            with self.subTest(case=case,index=index),self.assertRaisesRegex(ValueError,field):
                verify(serial(words),case,19200000)

    def test_hash_and_refault_evidence(self):
        for case,index,value,field in [
                ('ctxhash',18,12,'chain'),('ctxhash',19,0,'hash_lookups'),
                ('ctxhash',20,9,'list_hits'),('ctxhash',21,1,'internal_remaining'),
                ('ctxrefault',17,8,'grabs'),('ctxrefault',18,1,'serviced'),
                ('ctxrefault',19,2,'zero_fills'),('ctxrefault',21,5,'installs')]:
            words = record(case,19200000)
            words[index] = value
            with self.subTest(case=case,index=index),self.assertRaisesRegex(ValueError,field):
                verify(serial(words),case,19200000)

    def test_worker_ownership(self):
        for case in ('ctxkthread','ctxkthreadvm'):
            for index,value,field in [(12,23,'switches'),(18,15,'bound'),(19,14,'reaped'),
                                      (20,3,'peak_refs'),(21,0,'clamped'),(22,0,'free_bitmap')]:
                words = record(case,19200000)
                words[index] = value
                with self.subTest(case=case,index=index),self.assertRaisesRegex(ValueError,field):
                    verify(serial(words),case,19200000)

    def test_message_evidence(self):
        for case in ('ctxmsg','ctxfull','ctxshort'):
            for hz in RATES:
                for index,field in enumerate(('posted','delivered','full_timeouts','short_reads'),18):
                    words = record(case,hz)
                    words[index] ^= 1
                    with self.subTest(case=case,hz=hz,field=field),self.assertRaisesRegex(ValueError,field):
                        verify(serial(words),case,hz)

    def test_ipc_trace_rejects_reordered_or_duplicate_callbacks(self):
        from trace_ipc import round_events, verify_events
        case = 'ctxsndtielose'
        events = round_events(case)*8
        verify_events(case,events)
        pos = events.index('peer_fire')
        with self.assertRaises(ValueError):
            verify_events(case,events[:pos]+events[pos-1:])
        events[pos],events[pos-2] = events[pos-2],events[pos]
        with self.assertRaises(ValueError):
            verify_events(case,events)

    def test_dual_sender_selection_and_priority_restore(self):
        from trace_ipc import round_events, verify_events
        from xnu_context import DUAL
        for case in DUAL:
            events = round_events(case)*8
            verify_events(case,events)
            for event in ('turnstile_update_thread_promotion_locked','thread_remove_turnstile_promotion',
                          'sched_thread_unpromote_reason','dual_removed'):
                altered = events.copy()
                altered.remove(event)
                with self.assertRaises(ValueError):
                    verify_events(case,altered)
            for hz in RATES:
                words = record(case,hz)
                words[18] = 3-words[18]
                with self.assertRaisesRegex(ValueError,'first_sender'):
                    verify(serial(words),case,hz)
        # Equal final counts can hide an incorrect priority drop on non-head expiry.
        for sender in 'bc':
            head = 'ctxdualexpire'+sender
            tail = 'ctxdualnonhead'+sender
            with self.assertRaises(ValueError):
                verify_events(tail,round_events(head)*8)
            with self.assertRaises(ValueError):
                verify_events(head,round_events(tail)*8)

    def test_irq_arrival_evidence(self):
        from xnu_context import IRQ_CONTENTION
        for case in IRQ_CONTENTION:
            for hz in RATES:
                fields = record(case,hz)
                direct = record(case.removesuffix('irq'),hz)
                self.assertEqual(fields[12:20],direct[12:20])
                self.assertEqual(fields[21:],direct[21:])
                for byte in range(5):
                    wrong = fields.copy()
                    wrong[20] ^= 8 << (8*byte)
                    with self.assertRaisesRegex(ValueError,'irq_path'):
                        verify(serial(wrong),case,hz)

    def test_interrupt_during_receiver_work(self):
        from trace_ipc import round_events, verify_events
        from xnu_context import IRQ_CONTENTION
        for case in IRQ_CONTENTION:
            seq = round_events(case)
            self.assertNotIn('ipc_wait_irq',seq)
            self.assertEqual(seq.count('check_work_frame'),2)
            self.assertLess(seq.index('receiver_work'),seq.index('port_timer_irq'))
            self.assertLess(seq.index('arrival_fire'),seq.index('enqueue_competitor'))
            self.assertLess(seq.index('arrival_return'),seq.index('chain_receive'))
            d = seq.index('competitor_entry')
            if case == 'ctxurgentirq':
                self.assertLess(seq.index('thread_preempted_in_kernel'),d)
                self.assertLess(d,seq.index('ctx_returned'))
            elif case in ('ctxinvertirq','ctxdropirq'):
                self.assertLess(seq.index('arrival_return'),d)
                self.assertLess(d,seq.index('chain_receive'))
            else:
                self.assertGreater(d,max(i for i,v in enumerate(seq) if v == 'ipc_mqueue_post'))
            verify_events(case,seq*8)
            with self.assertRaises(ValueError):
                verify_events(case,round_events(case.removesuffix('irq'))*8)
            # A valid total cannot conceal a switch on the wrong side of ERET.
            broken = seq*8
            k = seq.index('arrival_return')
            broken[d],broken[k] = broken[k],broken[d]
            with self.assertRaises(ValueError):
                verify_events(case,broken)
            for name in ('arrival_fire','check_work_frame','arrival_exit','port_irq_complete','arrival_return'):
                broken = seq*8
                broken.remove(name)
                with self.assertRaises(ValueError):
                    verify_events(case,broken)

    def test_receiver_preemption_order(self):
        from trace_ipc import round_events, verify_events
        from xnu_context import CONTENTION
        from itertools import permutations
        for case in CONTENTION:
            events = round_events(case)*8
            verify_events(case,events)
            stats = record(case,19200000)
            self.assertEqual(events.count('Switch_context'),stats[12])
            self.assertEqual(events.count('thread_block_reason'),stats[13])
            self.assertEqual(events.count('ipc_mqueue_post'),stats[21])
            self.assertEqual(events.count('ipc_port_release_send'),stats[21])
            self.assertEqual(events.count('competitor_entry'),8)
            self.assertEqual(events.index('competitor_entry') < events.index('chain_receive'),bool(stats[20]))
            # Preserve counts, but run D on the wrong side of the first receive.
            broken = events.copy()
            i,j = broken.index('chain_receive'),broken.index('competitor_entry')
            broken[i],broken[j] = broken[j],broken[i]
            with self.assertRaises(ValueError):
                verify_events(case,broken)
        for expected,wrong in permutations(CONTENTION,2):
            with self.assertRaises(ValueError):
                verify_events(expected,round_events(wrong)*8)

    def test_urgent_preemption_path(self):
        from trace_ipc import round_events, verify_events
        events = round_events('ctxurgent')*8
        for name in ('sched_traditional_processor_csw_check','thread_preempted_in_kernel',
                     'ast_taken_kernel','contention_pick','Switch_context','contention_finish'):
            broken = events.copy()
            broken.remove(name)
            with self.assertRaises(ValueError):
                verify_events('ctxurgent',broken)
        with self.assertRaises(ValueError):
            verify_events('ctxinvert',events)

    def test_two_port_dependency_evidence(self):
        from trace_ipc import round_events, verify_events
        from xnu_context import CHAIN
        for case in CHAIN:
            events = round_events(case)*8
            verify_events(case,events)
            for name in ('chain_attach','chain_propagate','thread_update_turnstile_promotion_locked',
                         'chain_detach','thread_remove_turnstile_promotion','chain_close'):
                broken = events.copy()
                broken.remove(name)
                with self.assertRaises(ValueError):
                    verify_events(case,broken)
        # Both timeout modes have the same delivery count. They must differ
        # in the observed C/A priorities and the second propagation step.
        for expected,wrong in [('ctxchainmid','ctxchainleaf'),('ctxchainleaf','ctxchainmid')]:
            with self.assertRaises(ValueError):
                verify_events(expected,round_events(wrong)*8)
            for hz in RATES:
                words = record(expected,hz)
                words[19] = record(wrong,hz)[19]
                with self.assertRaisesRegex(ValueError,'after_detach'):
                    verify(serial(words),expected,hz)
        with self.assertRaises(ValueError):
            verify_events('ctxchainrekey',round_events('ctxchain')*8)

    def test_ipc_irq_source_and_return(self):
        from trace_ipc import round_events, verify_events
        from xnu_context import IRQ_IPC
        for case in IRQ_IPC:
            events = round_events(case)*8
            verify_events(case,events)
            for event in ('ipc_wait_irq','port_timer_irq','ctx_returned'):
                broken = events.copy()
                broken.remove(event)
                with self.assertRaises(ValueError):
                    verify_events(case,broken)
            with self.assertRaises(ValueError):
                verify_events(case,round_events(case[:-3])*8)
            for hz in RATES:
                with self.assertRaisesRegex(ValueError,'mode'):
                    verify(serial(record(case[:-3],hz)),case,hz)
                words = record(case,hz)
                words[20] = 0
                with self.assertRaisesRegex(ValueError,'timer_irqs'):
                    verify(serial(words),case,hz)

    def test_ipc_ties_cannot_swap_outcomes(self):
        for prefix in ('ctxrcv','ctxsnd'):
            for hz in RATES:
                win,lose = prefix+'tiewin',prefix+'tielose'
                words = record(win,hz)
                words[18:21] = record(lose,hz)[18:21]
                with self.assertRaisesRegex(ValueError,'woken'):
                    verify(serial(words),win,hz)

    def test_sender_reservation(self):
        for case in ('ctxsend','ctxsendshort'):
            for hz in RATES:
                for index,field in enumerate(('waits','resumes','reserved_timeouts','no_waiter'),18):
                    words = record(case,hz)
                    words[index] ^= 1
                    with self.subTest(case=case,hz=hz,field=field),self.assertRaisesRegex(ValueError,field):
                        verify(serial(words),case,hz)

    def test_blocking_receiver(self):
        for case in ('ctxdirect','ctxrequeue'):
            for hz in RATES:
                for index,field in enumerate(('waits','resumes','direct','retries'),18):
                    words = record(case,hz)
                    words[index] ^= 1
                    with self.subTest(case=case,hz=hz,field=field),self.assertRaisesRegex(ValueError,field):
                        verify(serial(words),case,hz)

    def test_full_queue_cannot_count_timed_out_sends(self):
        words = record('ctxfull',19200000)
        words[18] += words[20]
        with self.assertRaisesRegex(ValueError,'posted'):
            verify(serial(words),'ctxfull',19200000)

    def test_short_read_cannot_count_consumed_messages_as_delivered(self):
        words = record('ctxshort',62500000)
        words[19] = words[18]
        with self.assertRaisesRegex(ValueError,'delivered'):
            verify(serial(words),'ctxshort',62500000)

    def test_ipc_rights_and_reuse(self):
        for case in ('ctxipc','ctxrights'):
            for hz in RATES:
                for index,field in enumerate(('receives','sends','denied','stale'),18):
                    words = record(case,hz)
                    words[index] ^= 1
                    with self.subTest(case=case,hz=hz,field=field),self.assertRaisesRegex(ValueError,field):
                        verify(serial(words),case,hz)

    def test_ipc_receive_only_cannot_report_send_success(self):
        for hz in RATES:
            words = record('ctxrights',hz)
            words[11] = CASES.index('ctxipc')
            with self.assertRaisesRegex(ValueError,'sends'):
                verify(serial(words),'ctxipc',hz)

    def test_internal_fault_evidence(self):
        for case in ('ctxnative','ctxretry'):
            for index,value,field in [(18,1,'serviced'),(20,0,'write_error'),(21,2,'gap_error')]:
                words = record(case,19200000)
                words[index] = value
                with self.subTest(case=case,index=index),self.assertRaisesRegex(ValueError,field):
                    verify(serial(words),case,19200000)

    def test_upgrade_retry_count(self):
        for hz in RATES:
            for case,count in [('ctxnative',5),('ctxretry',4)]:
                words = record(case,hz)
                words[19] = count
                with self.subTest(hz=hz,case=case),self.assertRaisesRegex(ValueError,'map_reads'):
                    verify(serial(words),case,hz)

    def test_deferred_deallocation(self):
        for hz in RATES:
            for index,value,field in [(18,15,'terminations'),(19,0,'deallocations'),
                                      (20,1,'peak_held'),(21,163,'rollup')]:
                words = record('ctxkreap',hz)
                words[index] = value
                with self.subTest(hz=hz,index=index),self.assertRaisesRegex(ValueError,field):
                    verify(serial(words),'ctxkreap',hz)

    def test_worker_fault_record(self):
        for index,field in [(17,'grabs'),(24,'data_aborts')]:
            words = record('ctxkthreadvm',62500000)
            words[index] = record('ctxkthread',62500000)[index]
            with self.subTest(index=index),self.assertRaisesRegex(ValueError,field):
                verify(serial(words),'ctxkthreadvm',62500000)

    def test_kernel_task_evidence(self):
        for case,index,value,field in [
                ('ctxktask',18,2,'tasks'),('ctxktask',19,0,'initial_refs'),
                ('ctxktask',20,31,'priority'),('ctxktask',21,63,'max_priority'),
                ('ctxktaskvm',17,12,'grabs'),('ctxktaskvm',18,1,'serviced'),
                ('ctxktaskvm',19,2,'zero_fills'),('ctxktaskvm',24,12,'data_aborts')]:
            words = record(case,62500000)
            words[index] = value
            with self.subTest(case=case,index=index),self.assertRaisesRegex(ValueError,field):
                verify(serial(words),case,62500000)

    def test_demand_fault_evidence(self):
        for index,value,field in [(17,6,'grabs'),(18,2,'serviced'),(19,0,'zero_fills'),
                                  (20,7,'write_syndrome'),(21,4,'installs'),
                                  (22,0xfffffffe,'free_bitmap'),(24,8,'data_aborts')]:
            words = record('ctxfault',62500000)
            words[index] = value
            with self.subTest(index=index),self.assertRaisesRegex(ValueError,field):
                verify(serial(words),'ctxfault',62500000)

    def test_bootstrap_evidence(self):
        for index,value,field in [(18,4,'zones'),(19,0,'entries'),(20,2,'early_regions'),
                                  (21,4097,'object_bytes'),(24,4,'data_aborts')]:
            words = record('ctxvmboot',62500000)
            words[index] = value
            with self.subTest(index=index),self.assertRaisesRegex(ValueError,field):
                verify(serial(words),'ctxvmboot',62500000)

    def test_pmap_evidence(self):
        for case,index,value,field in [
                ('ctxpmap',18,7,'write_fault'),('ctxpmap',20,3,'flushes'),
                ('ctxpvalias',17,6,'grabs'),('ctxpvalias',18,0,'pv_nodes'),
                ('ctxpvalias',21,4,'flush_pages'),('ctxpvalias',24,5,'data_aborts'),
                ('ctxpmapstack',17,32,'grabs'),('ctxpmapstack',20,31,'unmaps')]:
            words = record(case,19200000)
            words[index] = value
            with self.subTest(case=case,index=index),self.assertRaisesRegex(ValueError,field):
                verify(serial(words),case,19200000)

    def test_resident_evidence(self):
        for case,index,value,field in [
                ('ctxresident',16,1,'stolen'),('ctxresident',17,32,'buckets'),
                ('ctxresident',18,34,'descriptors'),('ctxreslow',19,32,'ordinary'),
                ('ctxreslow',20,0,'low'),('ctxreslow',22,27,'releases'),
                ('ctxreslow',23,0,'exhausted'),('ctxresstack',16,31,'available'),
                ('ctxresstack',17,32,'grabs'),('ctxresstack',18,15,'live_stacks')]:
            words = record(case,62500000)
            words[index] = value
            with self.subTest(case=case,index=index),self.assertRaisesRegex(ValueError,field):
                verify(serial(words),case,62500000)

    def test_vm_evidence(self):
        for case,index,value,field in [
                ('ctxpages',17,7,'write_fault'),('ctxpages',18,0,'zero_reuse'),
                ('ctxheap',16,0,'rolled_back'),('ctxheap',22,0xfffffffc,'free_bitmap'),
                ('ctxvmstack',18,8,'live_stacks'),('ctxvmstack',20,30,'unmaps'),
                ('ctxvmstack',23,7,'root_fault'),('ctxvmstack',24,64,'data_aborts')]:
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
