import struct
import unittest

from xnu_bootstrap import VIRT, relocate
from xnu_objects import metadata
from xnu_cold import (OBJS, RAM, ROOT, arguments, expected_values, helper, init_prefix,
                      read_constants, verify, vm_setup)


class ColdArguments(unittest.TestCase):
    def test_arguments(self):
        args = arguments(bytes(13680))
        self.assertEqual(len(args),1152)
        self.assertEqual(struct.unpack_from('<HH4xQQQQ',args),
                         (2,2,VIRT,RAM,512<<20,RAM+0x40000))
        self.assertEqual(struct.unpack_from('<QI',args,96),(VIRT+0xc000,13680))
        with self.assertRaises(ValueError):
            arguments(bytes(16385))


@unittest.skipUnless((OBJS/'arm_vm_init.o').exists(),'run diagnostic_sources.py --entry')
class ColdObjects(unittest.TestCase):
    def test_cold_branch(self):
        start = bytearray((OBJS/'start.o').read_bytes())
        sections,symbols = metadata(start)
        table,n = sections[0][-2:]
        site, = [off for off,info in struct.iter_unpack('<II',start[table:table+8*n])
                 if symbols[info&0xffffff][0]=='_set_mmu_ttb']
        def mapped():
            return relocate(start,RAM,RAM+0x4000,RAM+0x10000,cold=True)[0]
        op, = struct.unpack_from('<I',mapped(),site)
        self.assertEqual(op>>26,0x25)
        self.assertEqual(0x4000+site+4*(op&0x3ffffff),0x8000)
        struct.pack_into('<I',start,sections[0][4]+site,0x94000001)
        with self.assertRaisesRegex(ValueError,'opcode'):
            mapped()

    def test_helper_instruction(self):
        data = bytearray((OBJS/'machine.o').read_bytes())
        body = helper(data)
        data[data.index(body)+4] ^= 1
        with self.assertRaisesRegex(ValueError,'helper'):
            helper(data)

    def test_constants(self):
        data = bytearray((OBJS/'registers.o').read_bytes())
        self.assertTrue(read_constants(data)[1]&1)
        data[metadata(data)[0][1][4]+8] ^= 1
        with self.assertRaises(ValueError):
            read_constants(data)

    def test_c_boundary(self):
        data = bytearray((OBJS/'arm_init.o').read_bytes())
        prefix = init_prefix(data)
        self.assertEqual(len(prefix),40)
        data[data.index(prefix)+40] ^= 1
        with self.assertRaisesRegex(ValueError,'first arm_init call'):
            init_prefix(data)
        self.assertEqual(vm_setup((OBJS/'arm_vm_init.o').read_bytes()),bytes.fromhex('c0035fd6'))

    def test_serial_rejection(self):
        tree = (ROOT/'out/integration/mock.adt').read_bytes()
        for fault in (False,True):
            record = expected_values(tree,fault)
            def serial():
                return ''.join(f'{v:016x}\n' for v in record.values())+'COLD END\n'
            verify(serial(),fault)
            with self.assertRaises(ValueError):
                verify(serial(),not fault)
            with self.assertRaises(ValueError):
                verify(serial().split('COLD')[0],fault)
            for field in record:
                with self.subTest(fault=fault,field=field):
                    record[field] ^= 1
                    with self.assertRaisesRegex(ValueError,field):
                        verify(serial(),fault)
                    record[field] ^= 1
