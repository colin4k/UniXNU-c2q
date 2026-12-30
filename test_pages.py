import subprocess
import tempfile
import unittest
from pathlib import Path


class PageTests(unittest.TestCase):
    def test_allocator(self):
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d)/'pages'
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-Iearly',
                            'early/pages.c','early/test_pages.c','-o',str(exe)],check=True)
            subprocess.run([exe],check=True)

    def test_unsupported_layout(self):
        import ctypes as c
        with tempfile.TemporaryDirectory() as d:
            lib = Path(d)/'fdt.so'
            subprocess.run(['cc','-shared','-fPIC','early/fdt.c','-o',str(lib)],check=True)
            f = c.CDLL(str(lib))
            for extra in ['reserved-memory {};', 'chosen { linux,initrd-start = <0>; };']:
                src = '/dts-v1/; / { #address-cells=<2>; #size-cells=<2>; ' + extra + \
                      'memory@0 { device_type="memory"; reg=<0 0 0 4096>; }; };'
                data = subprocess.check_output(['dtc','-I','dts','-O','dtb'],input=src.encode())
                self.assertEqual(f.banks(data,c.c_size_t(len(data)),None),1)
                self.assertLess(f.virt_banks(data,c.c_size_t(len(data)),None),0)
