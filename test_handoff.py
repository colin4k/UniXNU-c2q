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
