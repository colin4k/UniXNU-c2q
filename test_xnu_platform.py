import struct
import unittest

from adt_check import identify_clocks
from xnu_objects import metadata
from xnu_platform import (BASE, GOT, LINK, OBJS, STARTS, expected, fragment, got,
                          patch, platform_args, verify_platform)


class Platform(unittest.TestCase):
    def test_clock_inputs(self):
        props = {'state':b'running\0','timebase-frequency':struct.pack('<I',19200000)}
        tree = {'/device-tree/cpus/cpu0':props}
        self.assertEqual(identify_clocks(tree)['missing'],['bus-frequency','clock-frequency'])
        props.update({'bus-frequency':struct.pack('<I',100000000),
                      'clock-frequency':struct.pack('<Q',1200000000)})
        self.assertEqual(identify_clocks(tree)['missing'],[])
        self.assertEqual(identify_clocks(tree)['hz']['clock-frequency'],1200000000)
        for bad in (b'0',bytes(4),bytes(8)):
            props['bus-frequency'] = bad
            with self.assertRaisesRegex(ValueError,'bus-frequency'):
                identify_clocks(tree)
        with self.assertRaisesRegex(ValueError,'running CPU'):
            identify_clocks({})

    def test_indirect_tables(self):
        empty = struct.unpack('<6Q',got(False))
        chain = struct.unpack('<6Q',got(True))
        self.assertEqual(empty[1],empty[2])
        self.assertEqual(chain[1:3],(BASE+STARTS,BASE+STARTS+8))
        self.assertEqual(chain[0],BASE)
        self.assertEqual(BASE-LINK,0xffc000)

    def test_boot_pointers(self):
        args = platform_args(bytes(13680))
        self.assertEqual(len(args),1152)
        self.assertEqual(struct.unpack_from('<Q',args,8)[0],BASE)
        self.assertEqual(struct.unpack_from('<QI',args,96),(BASE+0xc000,13680))
        self.assertEqual(args[108:116],b'c2q-lab\0')

    def test_relocation_encoding(self):
        self.assertEqual(patch(0x94000000,0x2d,8,0),0x97fffffe)
        self.assertEqual(patch(0x90000003,0x5d,GOT-4,GOT),0xb0000003)
        self.assertEqual(patch(0xf9400129,0x6c,0,GOT+8),0xf9400529)
        self.assertEqual(patch(0x91000108,0x4c,0,0x3a198),0x91066108)
        self.assertEqual(patch(0x3900018b,0x4c,0,8),0x3900218b)

    def test_rejected_relocations(self):
        for op,kind,target in ((0x94000000,0x2d,6),(0x94000000,0x2d,1<<27),
                               (0x94000001,0x2d,4),(0x90000000,0x3d,1<<32),
                               (0xf9400000,0x6c,3),(0x91000000,0x6c,8),
                               (0xd65f03c0,0x4c,0)):
            with self.subTest(op=op,target=target), self.assertRaises(ValueError):
                patch(op,kind,0,target)

    def test_truncated_and_wrong_results(self):
        for chain in (True,False):
            fields = expected(chain)
            def output():
                return ''.join(f'{v:016x}\n' for v in fields.values())+'COLD END\n'
            verify_platform(output(),chain)
            for bad in [output()[:-4],output()[17:],output()+'0\n']:
                with self.assertRaises(ValueError):
                    verify_platform(bad,chain)
            with self.assertRaisesRegex(ValueError,'static_chain'):
                verify_platform(output(),not chain)
            for name in fields:
                fields[name] ^= 1
                with self.subTest(name=name), self.assertRaisesRegex(ValueError,name):
                    verify_platform(output(),chain)
                fields[name] ^= 1

    @unittest.skipUnless((OBJS/'pe.o').exists(),'run diagnostic_sources.py --entry')
    def test_addend_and_unused_path(self):
        data = bytearray((OBJS/'pe.o').read_bytes())
        def link():
            return fragment(data,'_PE_init_platform',0x39580,[(0,0x24),(0x40,0xe4)],14)
        self.assertEqual(link()[0x24:0x40],struct.pack('<I',0xd4200000)*7)
        sections,symbols = metadata(data)
        start = next(v for name,_,i,v in symbols if i==1 and name=='_PE_init_platform')
        pos,count = sections[0][-2:]
        for i in range(count):
            off,info = struct.unpack_from('<II',data,pos+8*i)
            if off==start+0xc8 and info>>24==0xa4:
                data[pos+8*i+4] ^= 8
                break
        with self.assertRaisesRegex(ValueError,'addend'):
            link()
