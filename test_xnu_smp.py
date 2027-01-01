import json
from pathlib import Path
import struct
import unittest

from test_xnu_timer import virt
import xnu_smp as smp


def machine(count,method):
    tree = virt()
    tree['/psci'] = dict(compatible=b'arm,psci-0.2\0',method=method.encode()+b'\0',
                         cpu_on=struct.pack('>I',0xc4000003),cpu_off=struct.pack('>I',0x84000002))
    tree['/cpus'] = {'#address-cells':struct.pack('>I',1),'#size-cells':bytes(4)}
    for cpu in range(count):
        tree[f'/cpus/cpu@{cpu}'] = {'device_type':b'cpu\0','enable-method':b'psci\0',
                                    'reg':struct.pack('>I',cpu)}
    tree['/memory@40000000'] = dict(reg=struct.pack('>QQ',0x40000000,512<<20))
    tree['/pl011@9000000'] = dict(compatible=b'arm,pl011\0',reg=struct.pack('>QQ',0x9000000,4096))
    return tree


def record(values):
    return ''.join(f'{n:016x}\n' for n in values)


def trace_text(events,addresses):
    lines = []
    for cpu,name in events:
        if name == 'IRQ':
            lines.append(f'Taking exception 5 [IRQ] on CPU {cpu}')
        else:
            lines.append(f'Trace {cpu}: 0x99 [00004000/{addresses[name]:016x}/00000421/ff028200]')
    return '\n'.join(lines)


class SMP(unittest.TestCase):
    def test_conduits_and_cpu_windows(self):
        for count in smp.SIZES:
            for method in smp.METHODS:
                smp.check_virt(machine(count,method),count,method)
        for node,key,bad in (
                ('/psci','method',b'smc\0'),('/psci','cpu_on',bytes(4)),
                ('/psci','cpu_off',bytes(4)),('/cpus/cpu@3','reg',bytes(4)),
                ('/cpus/cpu@1','enable-method',b'spin-table\0'),('/cpus/cpu@7','status',b'disabled\0'),
                ('/pl011@9000000','reg',bytes(16)),('/memory@40000000','reg',bytes(16)),
                ('/intc@8000000','reg',struct.pack('>4Q',0x8000000,65536,0x80a0000,7*0x20000)),
                ('/intc@8000000','redistributor-stride',struct.pack('>Q',0x40000))):
            tree = machine(8,'hvc')
            tree[node][key] = bad
            with self.subTest(node=node,key=key),self.assertRaises(ValueError):
                smp.check_virt(tree,8,'hvc')
        with self.assertRaises(ValueError):
            smp.check_virt(machine(4,'smc'),8,'smc')

    def test_board_is_not_virt(self):
        facts = json.loads((Path(__file__).parent/'rev07c-core.json').read_text())
        self.assertEqual(facts['cpu_affinity'],[n<<8 for n in range(8)])
        self.assertEqual(facts['psci'],'smc')
        tree = machine(8,'smc')
        for n,affinity in enumerate(facts['cpu_affinity']):
            tree[f'/cpus/cpu@{n}']['reg'] = struct.pack('>I',affinity)
        with self.assertRaisesRegex(ValueError,'affinity'):
            smp.check_virt(tree,8,'smc')

    def test_two_cpu_serial(self):
        # Captured dual-core record. Pin both cumulative token values.
        values = [0x433251534d500001,2,0x10001,19200000,
                  0,1,0xc200,0,2,8,8,8,8,8,0x87d71bc069c5367c,0,
                  1,1,0xc201,1,1,8,8,8,8,8,0xed610f0bedb54f94,1,0x534d5020454e4400]
        smp.verify(record(values),2,'hvc',19200000)
        for i in range(len(values)):
            wrong = values.copy()
            wrong[i] = 0xffffffff if i == 2 else wrong[i]^1
            with self.subTest(index=i),self.assertRaises(ValueError):
                smp.verify(record(wrong),2,'hvc',19200000)
        for wrong in (record(values[:-1]),record(values*2),'invalid\n'):
            with self.assertRaises(ValueError):
                smp.verify(wrong,2,'hvc',19200000)
        with self.assertRaisesRegex(ValueError,'CPU 3 at line/vector 77'):
            smp.verify('bad000030000004d\n',4,'smc',19200000)

    def test_sgi_order_and_context(self):
        expected = list(smp.trace_order(4))
        self.assertEqual([i for i,e in expected if e=='IRQ'],[1,2,3,0,3,2,1,0]*4)
        self.assertEqual(sum(e=='Switch_context' for i,e in expected),64)
        addresses = {n:4*k for k,n in enumerate(sorted({e for i,e in expected}))}
        points = {v:k for k,v in addresses.items()}
        def check(events):
            smp.verify_trace(trace_text(events,addresses),points,4)
        check(expected)
        for name in ('install_cpu','machine_load_context','IRQ','receive_sgi','Switch_context','relay'):
            index = next(i for i,(_,event) in enumerate(expected) if event == name)
            for replacement in ([],[expected[index]]*2,[(7,name)]):
                with self.subTest(event=name,replacement=replacement),self.assertRaises(ValueError):
                    check(expected[:index]+replacement+expected[index+1:])
        # Swapping two recipients preserves aggregate counts.
        scrambled = expected.copy()
        first,second = [i for i,(_,e) in enumerate(expected) if e=='IRQ'][:2]
        scrambled[first],scrambled[second] = scrambled[second],scrambled[first]
        with self.assertRaises(ValueError):
            check(scrambled)
