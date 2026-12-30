import os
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
        from reservations import inventory
        from dynamic_regions import constraints
        self.assertEqual(constraints(merged), json.loads(Path("rev07c-dynamic.json").read_text()))
        self.assertEqual(actual, json.loads(Path('rev07c-candidate.json').read_text()))
        self.assertEqual(inventory(merged),json.loads(Path('rev07c-reservations.json').read_text()))
