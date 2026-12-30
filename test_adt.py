import json
import struct
import unittest
from pathlib import Path

from adt_check import read_adt, verify_adt


def node(name, children=()):
    data = name.encode()+b'\0'
    return (struct.pack('<II32sI',1,len(children),b'name',len(data))+
            data+bytes(-len(data)%4)+b''.join(children))


class AdtTests(unittest.TestCase):
    def test_walk(self):
        blob = node('device-tree',[node('chosen')])
        self.assertEqual(len(blob),108)
        self.assertIn('/device-tree/chosen',read_adt(blob))
        for n in range(len(blob)):
            with self.assertRaises(ValueError):
                read_adt(blob[:n])

    def test_invalid(self):
        root = node('device-tree')
        for blob in (root+b'x',node('other'),node('device-tree',[node('a'),node('a')]),
                     root[:40]+bytes.fromhex('ffffffff')+root[44:],node('device-tree',[node('a/b')])):
            with self.assertRaises(ValueError):
                read_adt(blob)

    @unittest.skipUnless(Path('out/integration/mock.adt').exists(),'run diagnostic_sources.py first')
    def test_upstream(self):
        ref = json.loads(Path('rev07c-core.json').read_text())
        data = Path('out/integration/mock.adt').read_bytes()
        self.assertEqual(verify_adt(data,ref),20)
        for key,old,new in [(b'cluster-type',b'E',b'P'),(b'method',b'smc',b'hvc'),
                            (b'dram-size',bytes.fromhex('00000020'),bytes.fromhex('00000030'))]:
            needle = struct.pack('<32s',key)
            at = data.index(needle)+36
            self.assertEqual(data[at:at+len(old)],old)
            with self.assertRaises(ValueError):
                verify_adt(data[:at]+new+data[at+len(old):],ref)
        ref['gic_windows'][0][0]='0x17a01000'
        with self.assertRaises(ValueError):
            verify_adt(data,ref)
