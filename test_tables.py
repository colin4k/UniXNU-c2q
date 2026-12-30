import subprocess
import tempfile
import unittest
from pathlib import Path
from qemu_check import verify_abort


class Tables(unittest.TestCase):
    def test_descriptors(self):
        with tempfile.TemporaryDirectory() as folder:
            exe = Path(folder)/'tables'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-Iearly',
                            'early/tables.c', 'early/test_tables.c', '-o', str(exe)], check=True)
            subprocess.run([exe], check=True)

    def test_fault_evidence(self):
        msg = ('READBACK OK\nMMU OK\nFAULT slot=0000000000000004 esr=000000009600004f '
               'offset=0000000000001dec far_raw=0000000080001000\nFAULT END\n')
        verify_abort('ro', msg)
        for bad in (msg[:-2], msg.replace('MMU OK', ''), msg.replace('004f', '0007'),
                    msg.replace('80001000', '80002000'), msg.replace('04 esr', '05 esr')):
            with self.assertRaises(ValueError):
                verify_abort('ro', bad)
