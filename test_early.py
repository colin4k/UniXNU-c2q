import ctypes
from pathlib import Path
import subprocess
import struct
import tempfile
import unittest
from inspect_c2q import candidates


class Early(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        so = Path(cls.tmp.name)/'fdt.so'
        subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','early/fdt.c','-o',str(so)],check=True)
        cls.read = ctypes.CDLL(str(so)).banks
        cls.read.argtypes = [ctypes.c_char_p,ctypes.c_size_t,ctypes.c_void_p]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def tree(self,reg,status='okay'):
        dts = '''/dts-v1/; / { #address-cells=<2>; #size-cells=<2>;
            memory@80000000 { device_type="memory"; reg=<%s>; status="%s"; }; };''' % (reg,status)
        return subprocess.check_output(['dtc','-I','dts','-O','dtb'],input=dts.encode())

    def test_banks(self):
        data = self.tree('0 0x80000000 0 0x100000 1 0 0 0x4000')
        self.assertEqual(self.read(data,len(data),None),2)
        for n in range(len(data)):
            self.assertLess(self.read(data,n,None),0)

    def test_invalid(self):
        for r in ['0 0 0 0','0xffffffff 0xfffff000 0 0x2000']:
            data = self.tree(r)
            self.assertLess(self.read(data,len(data),None),0)
        data = self.tree('0 0x80000000 0 0x1000','disabled')
        self.assertEqual(self.read(data,len(data),None),0)

    @unittest.skipUnless(Path('out/fw/boot.img').exists(),'private firmware')
    def test_real_placeholder(self):
        trees = list(candidates(Path('out/fw/boot.img').read_bytes()))
        self.assertEqual(len(trees),4)
        for _,blob in trees[:3]:
            self.assertLess(self.read(blob,len(blob),None),0)

    @unittest.skipUnless(Path('out/virt/virt.bin').exists(),'build early first')
    def test_arm_header(self):
        data = Path('out/virt/virt.bin').read_bytes()
        offset, size, flags = struct.unpack_from('<QQQ',data,8)
        self.assertEqual(data[56:60],b'ARMd')
        self.assertEqual((offset,flags),(524288,10))
        self.assertGreaterEqual(size,len(data)+16384)

class BootLayout(unittest.TestCase):
    def test_bad_header(self):
        from boot_layout import layout
        with self.assertRaises(ValueError):
            layout(b'ANDROID!'+bytes(4096))

    @unittest.skipUnless(all(Path('out/fw/'+n+'.img').exists() for n in ('boot','recovery','dtbo')), 'local only')
    def test_stock_sections(self):
        import json
        from boot_layout import audit
        self.assertEqual(audit(Path('out/fw')),json.loads(Path('boot-layout-chc.json').read_text()))
