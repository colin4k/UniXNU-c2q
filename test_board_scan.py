import unittest
from board_scan import nodes, scan, Path, json
from test_c2q import TREE


class TestBoardScan(unittest.TestCase):
    def test_root(self):
        self.assertEqual(nodes(TREE), {'/': {}})

    def test_short(self):
        with self.assertRaises(ValueError):
            nodes(TREE[:-1])

    def test_profiles(self):
        data = json.loads(Path('N9860ZCSDHYD1.json').read_text())
        boards = data['dtbo']['trees'][1:]
        self.assertEqual(sorted(x['board_id'][1] for x in boards), [3,6,7,8,9,10])
        for row in boards:
            inputs = row['input']
            self.assertEqual(inputs['qupv3_se5_i2c/touchscreen@48']['irq_gpio_cell'],15)
            self.assertEqual(inputs['qupv3_se13_i2c/wacom@56']['irq_gpio_cell'],59)
            self.assertEqual(inputs['qupv3_se13_i2c/st_fts@49']['status'],['disabled'])
        self.assertTrue(data['recovery']['matches_dtbo_then_boot'])

    @unittest.skipUnless(Path('out/fw/images.zip').exists(), 'local firmware only')
    def test_firmware(self):
        self.assertEqual(scan('out/fw/images.zip'),json.loads(Path('N9860ZCSDHYD1.json').read_text()))
