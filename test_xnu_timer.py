import json
from pathlib import Path
import struct
import tempfile
import unittest

from xnu_cold import OBJS
from xnu_objects import inspect_object, metadata
from xnu_timer import CASES, RATES, check_board, check_virt, expected, routines, verify


def virt():
    phandle = struct.pack('>I',1)
    return {
        '/': {'#address-cells':struct.pack('>I',2),'#size-cells':struct.pack('>I',2),
              'interrupt-parent':phandle},
        '/intc@8000000': {'compatible':b'arm,gic-v3\0','interrupt-controller':b'',
                          'phandle':phandle,'#interrupt-cells':struct.pack('>I',3),
                          'reg':struct.pack('>4Q',0x8000000,0x10000,0x80a0000,0xf60000)},
        '/timer': {'compatible':b'arm,armv8-timer\0',
                   'interrupts':struct.pack('>12I',1,13,4,1,14,4,1,11,4,1,10,4)},
    }


def record(fields):
    return ''.join(f'{v:016x}\n' for v in fields.values())+'COLD END\n'


class TimerTests(unittest.TestCase):
    def test_virt_layout(self):
        check_virt(virt())
        for path,key,value in (
            ('/','interrupt-parent',bytes(4)),
            ('/intc@8000000','reg',struct.pack('>4Q',0x17a00000,0x10000,0x17a60000,0x100000)),
            ('/intc@8000000','reg',struct.pack('>4Q',0x8000000,0x10000,0x80a0000,0x10000)),
            ('/intc@8000000','compatible',b'arm,gic-400\0'),
            ('/timer','interrupts',bytes(24)),
            ('/timer','interrupts',struct.pack('>9I',1,13,4,1,14,4,1,11,0xff08)),
            ('/timer','interrupts',struct.pack('>9I',1,13,4,1,14,4,1,14,4)),
            ('/timer','status',b'disabled\0'),
            ('/timer','interrupt-parent',struct.pack('>I',2))):
            tree = virt()
            tree[path][key] = value
            with self.subTest(path=path,key=key),self.assertRaises(ValueError):
                check_virt(tree)

    def test_board_and_driver(self):
        board = json.loads(Path('rev07c-core.json').read_text())
        driver = ('kVirtualTimerPpi = 27; kSgiPpiEnable = 1U | (1U << 27); '
                  'if ((id & 0xffffff) == 27) rtclock_intr (0);')
        check_board(board,driver)
        with self.assertRaisesRegex(ValueError,'ArmCpu'):
            check_board(board,driver.replace('27','30'))
        board['ppi_and_flags'][2] = [11,4]
        with self.assertRaisesRegex(ValueError,'board'):
            check_board(board,driver)

    def test_records(self):
        for case in CASES:
            for hz in RATES:
                fields = expected(case,hz)
                fields.update(late1=0,late2=hz-1,cpu_decrementer=hz//500)
                self.assertEqual(len(fields),25)
                self.assertEqual(fields['period'],{62500000:125000,19200000:38400}[hz])
                self.assertEqual(fields['pending'],int(case=='irqhold'))
                verify(record(fields),case,hz)
                for key,value in fields.items():
                    wrong = dict(fields)
                    wrong[key] = hz if key.startswith('late') or key=='cpu_decrementer' else value^1
                    with self.subTest(case=case,hz=hz,key=key),self.assertRaises(ValueError):
                        verify(record(wrong),case,hz)
                fields['cpu_decrementer'] = 10
                verify(record(fields),case,hz)
                fields['cpu_decrementer'] = 9
                with self.assertRaisesRegex(ValueError,'cpu_decrementer'):
                    verify(record(fields),case,hz)
                fields['cpu_decrementer'] = 11
                with self.assertRaises(ValueError):
                    verify(record(fields)[17:],case,hz)
                with self.assertRaises(ValueError):
                    verify(record(fields),case,19200000 if hz==62500000 else 62500000)

    @unittest.skipUnless((OBJS/'rtclock.o').exists(),'run diagnostic_sources.py --entry')
    def test_clock_relocations(self):
        block = routines(OBJS)['clock_block']
        # Resolve actual B and BL instructions in the relocated page.
        for site,target in [(0xc,0x60),(0x14,0xa0),(0x4c,0x70),(0xcc,0xd8)]:
            op, = struct.unpack_from('<I',block,site)
            self.assertEqual(op>>26,5 if site==0xcc else 37)
            self.assertEqual(site+4*(op&0x3ffffff),target)
        self.assertEqual(block[0xd4:0xd8],bytes(4))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            for name in ('assym.s','routines.o'):
                (path/name).write_bytes((OBJS/name).read_bytes())
            data = bytearray((OBJS/'rtclock.o').read_bytes())
            text = metadata(data)[0][0][4]
            for sym in ('_setPop','_mach_absolute_time'):
                _,_,pos,_ = inspect_object(data,sym)
                data[text+pos] ^= 1
                (path/'rtclock.o').write_bytes(data)
                with self.assertRaisesRegex(ValueError,sym):
                    routines(path)
                data[text+pos] ^= 1

    @unittest.skipUnless((OBJS/'rtclock.o').exists(),'run diagnostic_sources.py --entry')
    def test_instruction_integrity(self):
        self.assertEqual(len(routines(OBJS)),4)
        data = bytearray((OBJS/'routines.o').read_bytes())
        section = metadata(data)[0][0]
        _,_,offset,_ = inspect_object(data,'_ml_set_decrementer')
        data[section[4]+offset+0x24] ^= 1
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path/'routines.o').write_bytes(data)
            (path/'assym.s').write_bytes((OBJS/'assym.s').read_bytes())
            with self.assertRaisesRegex(ValueError,'ml_set_decrementer'):
                routines(path)
            (path/'assym.s').write_text('#define ACT_CPUDATAP 480\n')
            with self.assertRaisesRegex(ValueError,'thread layout'):
                routines(path)
