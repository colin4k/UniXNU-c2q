import unittest

import xnu_interlock as locks
import xnu_smp as smp


# Dual-core SMC capture. Two passes, one byte per trial.
SAMPLE = bytes.fromhex('01 01 03 0e 77 76 77 03 01 01 03 0e 77 76 77 03')


def sample():
    data = [0x4332514c434b0001,2,0x10001,19200000,16,56,0,2,0,16,15,1,2,1,16,0,
            *SAMPLE,0x4c434b20454e4400]
    return ''.join(f'{v:016x}\n' for v in data)


class Interlock(unittest.TestCase):
    def test_valid(self):
        record = smp.read_record(sample(),locks.fields(2,'smc',19200000))
        stats = locks.verify(record,2)
        self.assertEqual([stats[k] for k in ('waits','queued','inline','deferred')],[16,12,4,6])
        self.assertEqual([stats[k] for k in ('rechecked_miss','rechecked_remove')],[4,2])
        with self.assertRaises(ValueError):
            smp.boot(2,'smc',interlock=True,smpwait=True)

    def test_every_flag_combination(self):
        allowed = [{1},{1},{3},{14,118},{119},{118},{7,14,118,119,131},{1,3}]
        for mode,expected in enumerate(allowed):
            actual = set()
            for value in range(256):
                try:
                    locks.decode(value,mode)
                except ValueError:
                    continue
                actual.add(value)
            self.assertEqual(actual,expected,mode)

    def test_corrupt(self):
        fields = locks.fields(2,'smc',19200000)
        for index in (0,1,2,3,4,5,7,9,10,11,12,13,14,15,16,20,21,-1):
            words = sample().splitlines()
            words[index] = '0'*16 if index==2 else f'{int(words[index],16)^1:016x}'
            with self.subTest(index=index),self.assertRaises(ValueError):
                locks.verify(smp.read_record('\n'.join(words),fields),2)

    def test_handoff_calls(self):
        owner,peer = locks.paths(0x77,locks.INVERT)
        start = owner.index('waitq_pull_thread_locked')
        self.assertEqual(owner[start:start+7],['waitq_pull_thread_locked','waitq_lock_reserve',
                         'unlock_waiter','waitq_lock_wait','lock_waiter','waitq_unlock','unlock_waiter'])
        self.assertNotIn('thread_go',owner)
        self.assertEqual(peer.count('thread_setrun'),1)
        owner,peer = locks.paths(0x76,locks.RETRY)
        self.assertIn('waitq_thread_remove',owner)
        self.assertEqual(owner.count('thread_setrun'),1)
        self.assertNotIn('thread_go',peer)

    def test_cross_core_order(self):
        # Both local histories still match when an entire peer operation
        # moves before the context switch or after commit.
        owner,peer = locks.paths(1,locks.SAVED)
        position = owner.index('inter_commit')
        def place(at):
            x = [i if i<at else i+len(peer) for i in range(len(owner))]
            y = list(range(at,at+len(peer)))
            locks.check_edges(locks.SAVED,owner,peer,x,y)
        place(position)
        for at in (position-1,position+1):
            with self.assertRaisesRegex(ValueError,'cross-CPU'):
                place(at)

    def test_inline_and_expiry(self):
        owner,peer = locks.paths(1,locks.EARLY)
        self.assertNotIn('Switch_context',owner)
        self.assertNotIn('thread_setrun',peer)
        self.assertNotIn('waitq_select_queue_flush',peer)
        self.assertLess(peer.index('thread_go'),peer.index('waitq_unlock'))
        for value in (7,131):
            owner,peer = locks.paths(value,locks.RACE)
            self.assertEqual('clear_wait_internal' in owner,value==7)
            self.assertEqual('dispatched' in peer,value==131)
            self.assertNotIn('waitq_pull_thread_locked',owner)
