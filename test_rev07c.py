import os
import struct
import tempfile
import unittest
from verify_rev07c import Path, merge, select, summarize, json


@unittest.skipUnless(Path('out/fw/boot.img').exists() and Path('out/fw/dtbo.img').exists(), 'private images')
class TestRev(unittest.TestCase):
    def test_selection(self):
        base, overlay = select(Path('out/fw'))
        self.assertIn(b'kona v2.1 SoC', base)
        self.assertIn(b'SM-N9860_REV07C', overlay)

    def test_unknown(self):
        with self.assertRaisesRegex(ValueError,'No unique'):
            select(Path('out/fw'), revision=255)

    @unittest.skipUnless(os.getenv('LIBFDT'), 'set LIBFDT for offline integration')
    def test_merge(self):
        merged = merge(*select(Path('out/fw')), os.environ['LIBFDT'])
        actual = summarize(merged)
        from core_topology import core
        self.assertEqual(core(merged), json.loads(Path("rev07c-core.json").read_text()))
        # A frequency domain selects a controller, not a fixed boot frequency.
        controller = merged['/soc/qcom,cpufreq-hw']
        self.assertIn(b'qcom,cpufreq-hw-epss', controller['compatible'].split(b'\0'))
        self.assertEqual(controller['#freq-domain-cells'], struct.pack('>I',2))
        for index,domain in enumerate((0,0,0,0,1,1,1,2)):
            cpu = merged[f'/cpus/cpu@{index << 8:x}']
            self.assertEqual(cpu['qcom,freq-domain'],controller['phandle']+struct.pack('>II',domain,4))
            self.assertNotIn('bus-frequency',cpu)
            self.assertNotIn('clock-frequency',cpu)
        from reservations import inventory
        from dynamic_regions import constraints
        self.assertEqual(constraints(merged), json.loads(Path("rev07c-dynamic.json").read_text()))
        self.assertEqual(actual, json.loads(Path('rev07c-candidate.json').read_text()))
        self.assertEqual(inventory(merged),json.loads(Path('rev07c-reservations.json').read_text()))


class SyntheticSelection(unittest.TestCase):
    def test_wrong_boot_digest(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / 'boot.img').write_bytes(b'synthetic boot image')
            with self.assertRaisesRegex(ValueError, '^Unexpected image: boot$'):
                select(path)
