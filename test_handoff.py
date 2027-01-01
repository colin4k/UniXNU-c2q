import re
import unittest
from check_map import check

LOG = """MAP v1 count=2 stride=48
MEM 7 1000 2000 8
MEM 0 2000 3000 8
END pages=1 largest=1
BANK 1000 2000
FDT END
mode 0/1 32x32 pitch_px=32 format=1
base=0x2000 bytes=4096"""


def run(log):
    return check(log, dict(fixed=[], unresolved=[]), handoff=True)


class Handoff(unittest.TestCase):
    def test_display(self):
        self.assertEqual(run(LOG)['framebuffer']['pitch_bytes'], 128)

    def test_headless(self):
        self.assertIsNone(run(LOG.split('mode')[0]+'GOP unavailable')['framebuffer'])

    def test_adjacent(self):
        self.assertEqual(run(LOG.replace('BANK 1000 2000', 'BANK 1000 800\nBANK 1800 1800'))['bank_bytes'], 8192)

    def test_rejections(self):
        for old, new in [('BANK 1000', 'BANK 1100'), ('FDT END', 'BANK 2000 1000\nFDT END'),
                         ('FDT END', ''), ('format=1', 'format=3'), ('bytes=4096', 'bytes=4095'),
                         ('0x2000', '0x1000'), ('0x2000', '0x2001'), ('0/1', '1/1'),
                         ('pitch_px=32', 'pitch_px=33'), ('BANK 1000', 'BANK ffffffffffffffff')]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                run(LOG.replace(old, new))


class HandoffDetails(unittest.TestCase):
    def test_overlaps(self):
        fixed = [{'node': 'blocked@2000', 'start': '0x2000', 'end_exclusive': '0x3000'}]
        result = check(LOG, dict(fixed=fixed, unresolved=[]), handoff=True)
        self.assertEqual(result['framebuffer']['overlaps'], ['blocked@2000'])

    def test_allowed_inside_ram(self):
        self.assertTrue(run(LOG)['framebuffer']['inside_ram'])

    def test_outside_ram(self):
        result = run(LOG.replace('BANK 1000 2000', 'BANK 1000 1000'))
        self.assertFalse(result['framebuffer']['inside_ram'])
        self.assertEqual(result['bank_bytes'], 4096)

    def test_unavailable_replaces_display(self):
        result = run(LOG.split('mode')[0] + 'GOP unavailable')
        self.assertIsNone(result['framebuffer'])
        self.assertEqual(result['bank_bytes'], 8192)

    def test_truncation_messages(self):
        lines = LOG.splitlines()
        cases = [
            (LOG.replace('BANK 1000 2000', 'BANK 1000 0'), 'Invalid bank'),
            ('\n'.join(lines[:3]), 'Invalid count, stride or truncated log'),
            (LOG.replace('END pages=1 largest=1', 'END pages=1'), 'Inconsistent summary'),
            ('\n'.join(lines[:4]), 'Missing banks or FDT END'),
            ('\n'.join(lines[:5]), 'Missing banks or FDT END'),
            (LOG.replace('BANK 1000 2000', 'BANK 1000'), 'Incomplete FDT'),
            ('\n'.join(lines[:6]), 'Missing or unsupported GOP output'),
            ('\n'.join(lines[:7]), 'Missing or unsupported GOP output'),
            (LOG.replace('bytes=4096', 'bytes=4095'), 'Invalid GOP geometry'),
        ]
        for text, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(
                    ValueError, '^' + re.escape(message) + '$'):
                run(text)
