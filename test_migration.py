import unittest

from test_xnu_smp import record, trace_text
import xnu_smp as smp


# Captured 2-vCPU HVC report. Each worker changes CPU three times.
DUAL = [0x4332514d49470001,2,0x10001,19200000,
        0,1,0x22,2,2,2,4,4,0x2121,1,0,12,0x4947d3b4c0ab68f8,3,3,
        1,1,0x11,2,2,2,4,4,0x2121,1,1,12,0x31fb8ba96d08e799,3,3,
        0x4d494720454e4400]


def report(winners):
    size = len(winners)
    data = smp.migration_expected(size,'smc',62500000)
    data['psci'] = 0x10001
    senders = [n for pair in winners for n in (pair>>4,pair&15)]
    for i,pair in enumerate(winners):
        data[f'cpu{i}.senders'] = pair
        data[f'cpu{i}.sent'] = senders.count(i+1)
    return data


class Migration(unittest.TestCase):
    def test_serial(self):
        def check(values):
            smp.verify(record(values),2,'hvc',19200000,migrate=True)
        check(DUAL)
        for i in range(len(DUAL)):
            bad = DUAL.copy()
            bad[i] = 0 if i==2 else bad[i]^1
            with self.subTest(index=i),self.assertRaises(ValueError):
                check(bad)
        for bad in (DUAL[:-1],DUAL+DUAL,DUAL[:4]+DUAL[19:34]+DUAL[4:19]+DUAL[-1:]):
            with self.assertRaises(ValueError):
                check(bad)

    def test_arbitration(self):
        def check(data):
            smp.verify(record(data.values()),4,'smc',62500000,migrate=True)
        for winners in ([0x23,0x14,0x42,0x12],[0x44,0x44,0x44,0x11]):
            check(report(winners))
        data = report([0x23,0x14,0x42,0x12])
        data['cpu0.sent'] += 1
        data['cpu1.sent'] -= 1
        with self.assertRaisesRegex(ValueError,'accounting'):
            check(data)
        for bad in (0x13,0x21,0x25,0x20):
            with self.assertRaises(ValueError):
                check(report([bad,0x14,0x42,0x12]))

    def test_trace(self):
        events = []
        for cpu,name in smp.migration_order(4):
            for i in sorted(cpu,reverse=True) if isinstance(cpu,set) else [cpu]:
                events.append((i,name))
        addresses = {name:4*k for k,name in enumerate(sorted({n for _,n in events}))}
        points = {pc:name for name,pc in addresses.items()}
        def check(items):
            smp.verify_trace(trace_text(items,addresses),points,4,migrate=True)
        check(events)
        self.assertEqual([cpu for cpu,n in events if n=='IRQ'],list(range(4))*2)
        self.assertEqual([cpu for cpu,n in events if n=='relay'],[0]*4)
        self.assertEqual([cpu for cpu,n in events if n=='migration_gap'],list(range(4)))
        self.assertEqual(sum(n=='Switch_context' for _,n in events),64)
        for name in addresses.keys()|{'IRQ'}:
            k = next(k for k,(_,n) in enumerate(events) if n==name)
            for replacement in ([],[events[k]]*2,[((events[k][0]+1)%4,name)]):
                with self.subTest(event=name,replacement=replacement),self.assertRaises(ValueError):
                    check(events[:k]+replacement+events[k+1:])
        k = events.index((0,'migration_gap'))
        with self.assertRaises(ValueError):
            check(events[:k]+events[k:k+2][::-1]+events[k+2:])
        with self.assertRaises(ValueError):
            check(events+events[-1:])
