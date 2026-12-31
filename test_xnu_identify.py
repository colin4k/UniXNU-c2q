import struct
import unittest

from adt_check import read_adt
from xnu_identify import ROOT, SAMPLES, clock_tree, expected, verify
from xnu_platform import BASE, platform_args


class Identification(unittest.TestCase):
    def test_outcomes(self):
        for label in SAMPLES:
            fields = expected(label)
            self.assertEqual(len(fields),25)
            if label in ('clock32','clock64'):
                self.assertEqual(fields['called'],1)
                pair = (fields['cpu_num'],fields['dec_den'])
                self.assertEqual(pair,(24,4) if label=='clock32' else (30,5))
                self.assertEqual(fields['cpu_den'],2)
            else:
                self.assertFalse(any(list(fields.values())[10:]))
        self.assertGreater(expected('widebus')['bus'],0xffffffff)
        self.assertEqual(expected('badwidth')['bus'],0)

    def test_serial_integrity(self):
        for label in SAMPLES:
            fields = expected(label)
            def record():
                return ''.join(f'{v:016x}\n' for v in fields.values())+'COLD END\n'
            verify(record(),label)
            for bad in (record()[:-5],record()[17:],record()+'0\n'):
                with self.assertRaises(ValueError):
                    verify(bad,label)
            for k in fields:
                fields[k] ^= 1
                with self.subTest(case=label,field=k),self.assertRaisesRegex(ValueError,k):
                    verify(record(),label)
                fields[k] ^= 1

    def test_argument_sizes(self):
        for name in SAMPLES:
            size = expected(name)['length']
            args = platform_args(bytes(size),identify=True)
            self.assertEqual(struct.unpack_from('<Q',args,32)[0],0x40070000)
            self.assertEqual(struct.unpack_from('<QI',args,96),(BASE+0xc000,size))
        for size in (13679,13681,13761,16384):
            with self.assertRaises(ValueError):
                platform_args(bytes(size),identify=True)
        with self.assertRaises(ValueError):
            platform_args(bytes(13760))

    @unittest.skipUnless((ROOT/'out/integration/mock.adt').exists(),'requires mock ADT')
    def test_only_boot_cpu_changed(self):
        original = (ROOT/'out/integration/mock.adt').read_bytes()
        self.assertEqual(clock_tree(original,'missinghz'),original)
        for label,(bus,cpu,width) in SAMPLES.items():
            if label=='missinghz':
                continue
            variant = clock_tree(original,label)
            self.assertEqual(len(variant),expected(label)['length'])
            tree = read_adt(variant)
            node = tree['/device-tree/cpus/cpu0']
            self.assertEqual(node.pop('bus-frequency'),bus.to_bytes(width,'little'))
            self.assertEqual(node.pop('clock-frequency'),cpu.to_bytes(width,'little'))
            self.assertEqual(tree,read_adt(original))
            with self.assertRaises(ValueError):
                clock_tree(variant,label)
