import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from check_placements import bounds, check


SCRIPT = Path(__file__).with_name('check_placements.py').resolve()
VALID = {
    'adsp_region': [0x400000, 0x1000000],
    'camera_mem_region': [0x180000000, 0x1c0000000],
    'cdsp_region': [0x1000000, 0x1400000],
    'cnss_wlan_region': [0x1400000, 0x3000000],
    'linux,cma': [0x3000000, 0x5000000],
    'mailbox_region': [0x5000000, 0x5020000],
    'mem_dump_region': [0xe000000, 0x10800000],
    'qseecom_region': [0x6000000, 0x7c00000],
    'qseecom_ta_region': [0x8000000, 0xb000000],
    'sdsp_region': [0xb000000, 0xb800000],
    'secure_display_region': [0x11000000, 0x1e800000],
    'sp_region': [0xb800000, 0xc800000],
    'user_contig_region': [0xc800000, 0xd800000],
}


def cli(text, name='input.json'):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / name
        path.write_text(text)
        result = subprocess.run([sys.executable, str(SCRIPT), str(path)],
                                capture_output=True, text=True, cwd=folder)
        return result, folder


class PlacementChecks(unittest.TestCase):
    def test_incomplete(self):
        result = check([[6<<30,8<<30]], {'camera_mem_region':[6<<30,7<<30]})
        self.assertEqual(len(result['unresolved']),12)
        self.assertFalse(result['boot_validated'])

    def test_invalid_camera(self):
        for start in (1<<30, (6<<30)+4096, (7<<30)+(32<<20)):
            with self.assertRaises(ValueError):
                check([[0,9<<30]], {'camera_mem_region':[start,start+(1<<30)]})
        with self.assertRaisesRegex(ValueError, 'Outside bank'):
            check([[6<<30, (6<<30)+1],[7<<30,8<<30]], {'camera_mem_region':[6<<30,7<<30]})

    def test_collisions(self):
        with self.assertRaisesRegex(ValueError,'hyp_region'):
            check([[0,4<<30]], {'adsp_region':[0x80000000,0x80c00000]})
        with self.assertRaisesRegex(ValueError,'Overlap'):
            check([[0,4<<30]], {'adsp_region':[0,12<<20], 'cdsp_region':[0,4<<20]})

    def test_adjacent_banks(self):
        result = check([[6<<30, 7<<30], [7<<30, 8<<30]], {'camera_mem_region': [6<<30, 7<<30]})
        self.assertEqual(result['checked'], 1)
        self.assertEqual(len(result['unresolved']), 12)
        self.assertFalse(result['boot_validated'])

    def test_adjacent_dynamic(self):
        result = check([[0, 9<<30]], {'adsp_region': [0x400000, 0x1000000],
                                      'cdsp_region': [0x1000000, 0x1400000]})
        self.assertEqual(result['checked'], 2)
        self.assertEqual(len(result['unresolved']), 11)

    def test_cross_adjacent_bank(self):
        middle = 13 << 29
        with self.assertRaisesRegex(ValueError, '^Outside bank: camera_mem_region$'):
            check([[6 << 30, middle], [middle, 8 << 30]],
                  {'camera_mem_region': [6 << 30, 7 << 30]})

    def test_bank_gap_not_covered(self):
        with self.assertRaisesRegex(ValueError, '^Outside bank: camera_mem_region$'):
            check([[6<<30, (6<<30)+1], [7<<30, 8<<30]], {'camera_mem_region': [6<<30, 7<<30]})

    def test_bounds(self):
        self.assertEqual(bounds([0, 4096]), (0, 4096))
        self.assertEqual(bounds([1, 2**64]), (1, 2**64))
        for pair in ([1, 1], [0, 0], [2, 1], [2**64, 2**64+1], [True, 4096], [1.0, 4096]):
            with self.subTest(pair=pair), self.assertRaises(ValueError):
                bounds(pair)

    def test_placement_rejections(self):
        for pair in ([6<<30, 6<<30], [6<<30, 2**64+1], [6<<30, 1<<30], [6<<30, (1<<30)-(1<<30)]):
            with self.subTest(pair=pair), self.assertRaises(ValueError):
                check([[0, 9<<30]], {'camera_mem_region': pair})

    def test_cli_success(self):
        text = json.dumps({'banks': [[0, 0x200000000]], 'placements': VALID})
        result, _ = cli(text)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, '')
        self.assertEqual(json.loads(result.stdout), dict(checked=13, unresolved=[], boot_validated=False))

    def test_cli_unresolved(self):
        result, _ = cli(json.dumps({'banks': [[6<<30, 8<<30]],
                                    'placements': {'camera_mem_region': [6<<30, 7<<30]}}))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(len(json.loads(result.stdout)['unresolved']), 12)

    def test_cli_duplicate_keys(self):
        texts = [
            '{"banks": [[0, 8589934592]], "placements": {"camera_mem_region": [6442450944, 7516192768]},'
            ' "marker_top": 1, "marker_top": 2}',
            '{"banks": [[0, 8589934592]], "placements": {"camera_mem_region": [6442450944, 7516192768],'
            ' "camera_mem_region": [6442450944, 7516192768]}}',
        ]
        for text in texts:
            with self.subTest(text=text):
                result, _ = cli(text)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, 'invalid_input\n')

    def test_cli_error_is_sanitized(self):
        text = '{"banks": [[0, 8589934592]], "placements": {"marker_nested": [1, 2]}}'
        result, folder = cli(text, 'marker_path.json')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, 'invalid_input\n')
        for marker in ('marker_nested', 'marker_path', folder):
            self.assertNotIn(marker, result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stderr)
