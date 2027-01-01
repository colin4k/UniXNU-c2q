import json
import struct
import unittest
from pathlib import Path
from check_map import check
from reservations import inventory
from build_board import verify

LOG = """MAP v1 count=2 stride=48
MEM 7 80000000 80001000 8
MEM 0 80001000 80002000 0
END pages=1 largest=1"""
RANGES = json.loads(Path('rev07c-reservations.json').read_text())


class Checks(unittest.TestCase):
    def test_overlap_reserved(self):
        result = check(LOG,RANGES)
        self.assertEqual(result['conflicts'][0][0],'hyp_region@80000000')
        self.assertFalse(result['boot_validated'])

    def test_log_failures(self):
        for bad in [LOG[:-1],LOG.replace('count=2','count=1'),LOG+LOG,
                    LOG.replace('MEM 0 80001000','MEM 0 80000000')]:
            with self.assertRaises(ValueError):
                check(bad,RANGES)

    def test_log_messages(self):
        with self.assertRaisesRegex(ValueError, '^Inconsistent summary$'):
            check(LOG + LOG, RANGES)
        with self.assertRaisesRegex(ValueError, '^Expected a single MAP block$'):
            check(LOG + '\n' + LOG, RANGES)
        for end in ('80000000', '10000000000000000', '10000000000001000'):
            with self.subTest(end=end), self.assertRaisesRegex(ValueError, '^Invalid physical range$'):
                check(LOG.replace('80001000 8', end + ' 8'), RANGES)

    def test_inventory(self):
        cell = struct.pack('>I',2)
        tree = {'/':{'#address-cells':cell,'#size-cells':cell},'/reserved-memory':{},
                '/reserved-memory/late':{},'/reserved-memory/off':{'status':b'disabled'},
                '/reserved-memory/a':{'reg':struct.pack('>QQ',4096,8192)}}
        result = inventory(tree)
        self.assertEqual(result['unresolved'],['late'])
        self.assertEqual(result['fixed'][0]['end_exclusive'],'0x3000')

    def test_inventory_invalid_reg(self):
        cell = struct.pack('>I', 2)
        tree = {'/': {'#address-cells': cell, '#size-cells': cell}, '/reserved-memory': {},
                '/reserved-memory/zero': {'reg': struct.pack('>QQ', 4096, 0)},
                '/reserved-memory/overflow': {'reg': struct.pack('>QQ', (1 << 64) - 4096, 8192)},
                '/reserved-memory/ok': {'reg': struct.pack('>QQ', 4096, 8192)}}
        result = inventory(tree)
        self.assertEqual(result['unresolved'], ['overflow', 'zero'])
        self.assertEqual(result['fixed'], [{'node': 'ok', 'start': '0x1000', 'end_exclusive': '0x3000'}])

    @unittest.skipUnless(Path('out/c2q-diagnostic.dtb').exists(),'build_board.py first')
    def test_dtb(self):
        reference = json.loads(Path('rev07c-candidate.json').read_text())
        blob = Path('out/c2q-diagnostic.dtb').read_bytes()
        verify(blob, reference)
        reference['/soc/i2c@994000/touchscreen@48']['reg']='00000049'
        with self.assertRaises(ValueError):
            verify(blob, reference)

@unittest.skipUnless(Path('out/c2q-diagnostic.dtb').exists(), 'build board first')
class CoreTests(unittest.TestCase):
    def test_drift(self):
        from board_scan import nodes
        from core_topology import core, GIC
        tree = nodes(Path('out/c2q-diagnostic.dtb').read_bytes())
        reference = json.loads(Path('rev07c-core.json').read_text())
        self.assertEqual(core(tree), reference)
        for path, prop in [('/timer','clock-frequency'), (GIC,'reg'), ('/timer','interrupts')]:
            changed = dict(tree)
            old = tree[path][prop]
            changed[path] = dict(tree[path])
            changed[path][prop] = old[:-1] + bytes([old[-1] ^ 1])
            if prop == 'interrupts':
                with self.assertRaises(ValueError):
                    core(changed)
            else:
                self.assertNotEqual(core(changed), reference)

    def test_conduit(self):
        from board_scan import nodes
        from core_topology import core
        tree = nodes(Path('out/c2q-diagnostic.dtb').read_bytes())
        tree['/psci']['method'] = b'hvc\0'
        with self.assertRaises(ValueError):
            core(tree)
