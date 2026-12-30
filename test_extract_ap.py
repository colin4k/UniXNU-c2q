import io
import unittest
from extract_ap import BUILD, LIMITS, Path, extract, tarfile, tempfile, zipfile


class TestAP(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.src = Path(temp.name)/'firmware.zip'
        self.dst = self.src.with_name('images.zip')

    def pack(self, files):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w') as tar:
            for name in files:
                entry = tarfile.TarInfo(name)
                entry.size = 8
                tar.addfile(entry, io.BytesIO(b'\x04\x22\x4d\x18test'))
        with zipfile.ZipFile(self.src,'w',zipfile.ZIP_DEFLATED) as z:
            z.writestr('folder/AP_'+BUILD+'_test.tar.md5', data.getvalue()+b'trailer')

    def test_nested(self):
        self.pack(['super.img','./boot.img.lz4','dtbo.img','recovery.img'])
        extract(self.src,self.dst)
        with zipfile.ZipFile(self.dst) as z:
            self.assertEqual(z.namelist(),['boot.img.lz4','dtbo.img','recovery.img'])
        with self.assertRaises(FileExistsError):
            extract(self.src,self.dst)

    def test_incomplete(self):
        self.pack(['boot.img'])
        with self.assertRaises(ValueError):
            extract(self.src,self.dst)
        self.assertFalse(self.dst.exists())

    def test_duplicate(self):
        self.pack(list(LIMITS)+['boot.img'])
        with self.assertRaises(ValueError):
            extract(self.src,self.dst)
