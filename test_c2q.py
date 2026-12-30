import unittest
import tempfile
from inspect_c2q import Path, struct, candidates, inspect

TREE = struct.pack('>10I', 0xd00dfeed,72,56,72,40,17,16,0,0,16) + bytes(16) + struct.pack('>4I',1,0,2,9)


class Test(unittest.TestCase):
    def test_efi(self):
        b = Path('out/c2q.efi').read_bytes()
        off = struct.unpack_from('<I',b,60)[0]
        self.assertEqual(b[off:off+6], b'PE\x00\x00\x64\xaa')
        self.assertEqual(struct.unpack_from('<H',b,off+24)[0],0x20b)
        self.assertEqual(struct.unpack_from('<H',b,off+92)[0],10)
        self.assertGreater(struct.unpack_from('<I',b,off+40)[0],0)

    def test_multiple(self):
        self.assertEqual(list(candidates(b'abcd'+TREE*2)),[(4,TREE),(76,TREE)])

    def test_truncated(self):
        for n in range(len(TREE)):
            self.assertFalse(list(candidates(TREE[:n])))

    def test_invalid_offset(self):
        self.assertFalse(list(candidates(TREE[:8]+bytes(4)+TREE[12:])))

    def test_extract(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d)/'dtbo.img'
            f.write_bytes(TREE)
            out = Path(d)/'result'
            self.assertEqual(inspect(f,'dtbo',out)['trees'][0]['size'],72)
            self.assertEqual((out/'00000000.dtb').read_bytes(), TREE)
            with self.assertRaises(FileExistsError):
                inspect(f,'dtbo',out)

    def test_size(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d)/'dtbo.img'
            with f.open('wb') as h:
                h.truncate(10485761)
            with self.assertRaises(ValueError):
                inspect(f,'dtbo',Path(d)/'result')
