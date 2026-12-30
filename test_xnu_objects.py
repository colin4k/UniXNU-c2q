from pathlib import Path
import struct
import unittest

from xnu_objects import SOURCES, inspect_object, exercise


@unittest.skipUnless(Path('out/xnu-objects/bcopy.o').exists(), 'run diagnostic_sources.py --xnu')
class XnuObjects(unittest.TestCase):
    def test_compiled_symbols(self):
        for module, symbol in SOURCES.items():
            with self.subTest(module=module):
                data = Path(f'out/xnu-objects/{module}.o').read_bytes()
                result = inspect_object(data,symbol)
                self.assertTrue(result[1])
                if module in {'bcopy','bzero','memcmp_zero','strnlen','strncmp'}:
                    exercise(result,module)

    def test_bad_object(self):
        raw = Path('out/xnu-objects/bcopy.o').read_bytes()
        for offset in (0,4,12,20,36):
            bad = bytearray(raw)
            struct.pack_into('<I',bad,offset,0xffffffff)
            with self.assertRaises(ValueError):
                inspect_object(bad,'_memmove')
        with self.assertRaises(ValueError):
            inspect_object(raw,'_missing')

    def test_relocations_not_executed(self):
        with self.assertRaises(ValueError):
            exercise((b'__text',bytes(16),0,1),'bcopy')
