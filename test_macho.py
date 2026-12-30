"""Use inert bytes for host parser tests. Only QEMU executes the built fixture."""
import ctypes as c
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from early.pack_fixture import pack


class Segment(c.Structure):
    _fields_ = [('va', c.c_uint64), ('off', c.c_uint64), ('size', c.c_uint64),
                ('prot', c.c_uint)]


class Image(c.Structure):
    _fields_ = [('segments', Segment*2), ('pc', c.c_uint64)]


class MachO(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        so = Path(tmp.name)/'macho.so'
        subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-fPIC',
                        '-shared', 'early/macho.c', '-o', str(so)], check=True)
        cls.parse = c.CDLL(str(so)).parse_image
        cls.parse.argtypes = [c.c_char_p, c.c_size_t, c.POINTER(Image)]
        cls.blob = pack(bytes(16))

    def test_layout(self):
        im = Image()
        self.assertEqual(self.parse(self.blob, len(self.blob), c.byref(im)), 1)
        self.assertEqual(im.pc, 0x100000200)
        self.assertEqual([(s.va, s.off, s.size, s.prot) for s in im.segments],
                         [(0x100000000, 0, 528, 5), (0x100001000, 4096, 8, 3)])

    def test_truncated(self):
        for size in range(len(self.blob)):
            self.assertFalse(self.parse(self.blob, size, c.byref(Image())), size)

    def test_header_and_commands(self):
        for offset in [0,4,8,12,16,20,24,28,32,36,40,56,64,72,88,92,96,100,
                       104,108,112,128,136,144,152,160,164,168,172,176,180,184,188,192,456]:
            bad = bytearray(self.blob)
            bad[offset] ^= 0x40
            self.assertFalse(self.parse(bytes(bad), len(bad), c.byref(Image())), offset)

    def test_reject_bad_entry_ranges_and_permissions(self):
        for offset, value in [(448, 0x100000001), (448, 0x1000001fc),
                              (448, 0x100000210), (448, 0x100001000),
                              (128, 0x100000000), (144, 2**64-1),
                              (80, 2**64-1), (88, 7 | (7 << 32))]:
            bad = bytearray(self.blob)
            struct.pack_into('<Q', bad, offset, value)
            self.assertFalse(self.parse(bytes(bad), len(bad), c.byref(Image())), (offset, value))

    def test_pack_size(self):
        for bad in (b'', bytes(3), bytes(3588)):
            with self.assertRaises(ValueError):
                pack(bad)
