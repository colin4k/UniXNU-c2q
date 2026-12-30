from pathlib import Path
import struct
import unittest

from xnu_entry import definitions
from xnu_objects import metadata
from xnu_bootstrap import simulate, PAGE, POOL, expected_tables

START = Path('out/xnu-objects/start.o')


class StartupFormat(unittest.TestCase):
    def test_byte_is_an_ascii_digit(self):
        self.assertEqual(definitions('DEFINITION__define__OFFSET:\n .byte 56\n'
                                     'DEFINITION__define__FLAGS:\n .ascii "1136"'),
                         {'OFFSET':8,'FLAGS':1136})

    def test_bad_definitions(self):
        label = 'DEFINITION__define__OFFSET:\n'
        for source in (label,label+'.byte 8',label+'.ascii "x"',(label+'.byte 48\n')*2):
            with self.subTest(source=source), self.assertRaises(ValueError):
                definitions(source)

    def test_capacity_boundary(self):
        # Both address windows start 2 MiB into a 1 GiB region.
        base = 0x180200000
        virt = 0xfffffff000200000
        pool = base+0x10000
        buf,overflow = expected_tables(base,12<<30,pool,virt)
        self.assertFalse(overflow)
        self.assertEqual(POOL,28*PAGE)
        self.assertEqual(struct.unpack_from('<Q',buf,POOL-PAGE)[0],(base+(12<<30)-(2<<20))|0x601)
        self.assertTrue(expected_tables(base,13<<30,pool,virt)[1])


@unittest.skipUnless(START.is_file(),'run diagnostic_sources.py --entry')
class EntryExecution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = START.read_bytes()

    def test_tables(self):
        for mib,base in [(512,0x40000000),(6144,0x40000000),(8192,0x40000000),
                         (12288,0x40000000),(12288,0x180200000)]:
            with self.subTest(mib=mib,base=base):
                self.assertEqual(simulate(self.data,mib,base),'identity and KVA tables OK')

    def test_exhaustion(self):
        self.assertEqual(simulate(self.data,14336),'pool guard OK')

    def test_entry_branch_mismatch(self):
        sections,syms = metadata(self.data)
        start = next(v for name,_,_,v in syms if name=='__start')
        bad = bytearray(self.data)
        struct.pack_into('<I',bad,sections[0][4]+start,0)
        with self.assertRaisesRegex(ValueError,'entry branch'):
            simulate(bad,512)

    def test_relocation_rejected(self):
        sections,syms = metadata(self.data)
        table,count = sections[0][-2:]
        bad = bytearray(self.data)
        for i in range(count):
            offset = table+8*i
            address,info = struct.unpack_from('<II',bad,offset)
            if address>0x2000 and syms[info&0xffffff][0]=='_bootstrap_pagetables':
                struct.pack_into('<I',bad,offset+4,info|0xffffff)
                break
        with self.assertRaisesRegex(ValueError,'relocation'):
            simulate(bad,512)
