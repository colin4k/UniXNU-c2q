import json
from pathlib import Path
import re
import struct
import unittest

from xnu_entry import definitions
from xnu_objects import metadata
from xnu_bootstrap import simulate, PAGE, POOL, expected_tables

START = Path('out/xnu-objects/start.o')
OBJECTS = Path('out/xnu-objects')
EXTRA = ('machine_routines_apple', 'debug', 'pe_gen', 'bootargs', 'pe_bootargs',
         'pe_identify_machine', 'dt_reader', 'loose_ends', 'cpu_common')
EXPECTED_TEXT = {
    'machine_routines_apple': ('_configure_timer_apple_regs', '_configure_misc_apple_boot_args',
                               '_configure_misc_apple_regs'),
    'debug': ('_Assert', '_Debugger', '_debug_boot_arg'),
    'loose_ends': ('_ffs', '_ffsll', '_fls', '_flsll'),
    'cpu_common': ('_CpuDataEntries', '_percpu_slot_cpu_data'),
    'pe_gen': ('_pe_init_debug', '_gPEKernelConfigurationBitmask',
               '_debug_cpu_performance_degradation_factor'),
    'bootargs': ('_PE_parse_boot_argn', '_PE_get_default', '_PE_parse_boot_arg_str',
                 '_PE_boot_arg_uint64_eq'),
    'pe_bootargs': ('_PE_boot_args',),
    'pe_identify_machine': ('_pe_identify_machine', '_pe_arm_get_soc_base_phys',
                            '_pe_arm_init_interrupts', '_gPESoCDeviceType',
                            '_gPESoCDeviceTypeBuffer', '_gPESoCBasePhys', '_gSocPhys',
                            '_gPicBase', '_gTimerBase'),
    'dt_reader': ('_DTRootNode', '_SecureDTInit', '_SecureDTFindEntry', '_find_entry',
                  '_SecureDTLookupEntry', '_SecureDTGetProperty', '_SecureDTIterateEntries'),
}


def defined(data):
    """Map each defined external or private symbol to its section index and offset."""
    sections, symbols = metadata(data)
    result = {}
    for name, typ, idx, value in symbols:
        if typ in (0xe, 0xf, 0x1f) and 1 <= idx <= len(sections):
            key, _, addr, _, _, _, _, _ = sections[idx - 1]
            result[name] = (key.rstrip(b'\0'), idx, value - addr)
    return sections, result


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


@unittest.skipUnless(all((OBJECTS / (name + '.o')).is_file() for name in EXTRA),
                     'run diagnostic_sources.py --entry')
class ExtraObjects(unittest.TestCase):
    """The nine arm_init chain objects, their crop and the header layout checks."""

    def test_object_set_and_no_layout_check_object(self):
        self.assertEqual((OBJECTS / 'assym.s').is_file(), True)
        for name in EXTRA + ('start', 'machine', 'cswitch', 'registers', 'arm_init',
                             'arm_vm_init', 'cpu', 'routines', 'rtclock', 'strings', 'pe',
                             'dt_init'):
            with self.subTest(object=name):
                self.assertTrue((OBJECTS / (name + '.o')).is_file())
        # The compile-only layout check must not be published as a build output.
        self.assertFalse((OBJECTS / 'arminit_layout.o').exists())
        record = json.loads(Path('out/manifest/sources.json').read_text())
        self.assertNotIn('out/xnu-objects/arminit_layout.o', record['outputs'])
        extra = sorted('out/xnu-objects/' + name + '.o' for name in EXTRA)
        for rel in extra:
            self.assertIn(rel, record['outputs'])
        self.assertEqual(len(record['outputs']), 50)

    def test_defined_symbols(self):
        for name, wanted in EXPECTED_TEXT.items():
            with self.subTest(object=name):
                data = (OBJECTS / (name + '.o')).read_bytes()
                sections, symbols = defined(data)
                for symbol in wanted:
                    self.assertIn(symbol, symbols)
                self.assertTrue(any(s[0].rstrip(b'\0') == b'__text' for s in sections))

    def test_apple_stubs_are_single_returns(self):
        data = (OBJECTS / 'machine_routines_apple.o').read_bytes()
        sections, symbols = defined(data)
        text = next(s for s in sections if s[0].rstrip(b'\0') == b'__text')
        section = data[text[4]:text[4] + text[3]]
        self.assertEqual(text[3], 12)
        for offset in (0, 4, 8):
            self.assertEqual(section[offset:offset + 4], struct.pack('<I', 0xd65f03c0))

    def test_dt_reader_drops_only_enter_and_exit(self):
        sections, symbols = defined((OBJECTS / 'dt_reader.o').read_bytes())
        self.assertNotIn('_SecureDTEnterEntry', symbols)
        self.assertNotIn('_SecureDTExitEntry', symbols)
        for keep in ('_SecureDTInit', '_SecureDTFindEntry', '_find_entry',
                     '_SecureDTLookupEntry', '_SecureDTGetProperty', '_SecureDTIterateEntries',
                     '_SecureDTInitEntryIterator', '_SecureDTInitPropertyIterator',
                     '_SecureDTGetPropertyRegion', '_SecureDTEntryIsEqual', '_SecureDTIsLockedDown'):
            self.assertIn(keep, symbols)
        self.assertTrue(all(symbols[name][0] == b'__text' for name in (
            '_SecureDTInit', '_SecureDTFindEntry', '_find_entry', '_SecureDTGetProperty')))

    def test_initial_data_symbols_and_sizes(self):
        sections, symbols = defined((OBJECTS / 'cpu_common.o').read_bytes())
        slot = next(s for s in sections if s[0].rstrip(b'\0') == b'__percpu')
        self.assertEqual(slot[3], 0x500)
        self.assertEqual(symbols['_percpu_slot_cpu_data'][0], b'__percpu')
        sections, symbols = defined((OBJECTS / 'pe_identify_machine.o').read_bytes())
        for name in ('_gPESoCDeviceType', '_gPESoCDeviceTypeBuffer', '_gPESoCBasePhys'):
            self.assertEqual(symbols[name][0], b'__bss')
        for name in ('_gSocPhys', '_gPicBase', '_gTimerBase'):
            self.assertEqual(symbols[name][0], b'__common')
        sections, symbols = defined((OBJECTS / 'pe_gen.o').read_bytes())
        self.assertEqual(symbols['_pe_init_debug'][0], b'__text')
        self.assertEqual(symbols['_gPEKernelConfigurationBitmask'][0], b'__const')
        sections, symbols = defined((OBJECTS / 'debug.o').read_bytes())
        self.assertEqual(symbols['_debug_boot_arg'][0], b'__const')
        self.assertEqual(symbols['_xnu_platform_stall_value'][0], b'__common')
        sections, symbols = defined((OBJECTS / 'pe_bootargs.o').read_bytes())
        self.assertEqual(symbols['_PE_boot_args'][0], b'__text')

    def test_layout_check_covers_model_fields(self):
        layout = Path('early/arminit_layout.c').read_text()
        platform = Path('early/platform_layout.c').read_text()
        for line in ('SIZE(cpu_data_t, 0x500);', 'SIZE(cpu_data_entry_t, 0x10);',
                     'SIZE(PE_state_t, 0xb0);', 'SIZE(clock_frequency_info_t, 0xc8);',
                     'SIZE(ml_topology_info_t, 0x58);', 'SIZE(ml_topology_cpu_t, 0x78);',
                     'SIZE(ml_topology_cluster_t, 0x48);', 'SIZE(boot_args, 0x480);'):
            self.assertIn(line, layout)
        self.assertIn('MAX_CPUS==8 && MAX_CPU_CLUSTERS==2', layout)
        self.assertIn('CPU_TOPOLOGY_VERSION==1', layout)
        # Every offset already used by platform.S appears with the same value.
        platform_offsets = {(field, int(byte, 0)) for field, byte in
                            re.findall(r'^AT\(\w+, ([\w.]+), (\w+)\);', platform, re.M)}
        layout_offsets = {(field, int(byte, 0)) for field, byte in
                          re.findall(r'^AT\(\w+, ([\w.]+), (\w+)\);', layout, re.M)}
        self.assertTrue(platform_offsets)
        self.assertLessEqual(platform_offsets, layout_offsets)
        for field, value in (('cpu_signal', 0x40), ('rtcPop', 0x100),
                             ('rtclock_datap', 0x150), ('cpu_sleep_token', 0x1cc),
                             ('cpu_pmap_cpu_data.cpu_number', 0x280),
                             ('initialized', 0x0), ('video.v_pixelFormat', 0x38),
                             ('deviceTreeHead', 0x98), ('bootArgs', 0xa0),
                             ('deviceTreeSize', 0xa8)):
            self.assertIn((field, value), platform_offsets)
        for field in ('cpu_number', 'istackptr', 'intstack_top', 'excepstack_top',
                      'cpu_pending_ast', 'cpu_cluster_id', 'halt_status',
                      'cpu_phys_id', 'cpu_tpidr_el0', 'cpus', 'clusters', 'boot_cpu',
                      'boot_cluster', 'cluster_type_num_cpus', 'cpu_mask', 'first_cpu_id',
                      'phys_id', 'die_cluster_id', 'cluster_core_id', 'video.v_rotate', 'video.v_scale',
                      'deviceTreeP', 'CommandLine', 'bootFlags', 'bus_frequency_hz',
                      'bus_to_cpu_rate_den'):
            self.assertTrue(any(name == field for name, _ in layout_offsets), field)


@unittest.skipUnless(all((OBJECTS / (name + '.o')).is_file() for name in EXTRA),
                     'run diagnostic_sources.py --entry')
class ArmInitHeaderConstraints(unittest.TestCase):
    """F8: widths, nested video offsets and masks checked against the headers."""

    def test_width_nested_offset_and_mask_assertions_present(self):
        layout = Path('early/arminit_layout.c').read_text()
        for line in (
                'WIDTH(cpu_data_t, cpu_number, 2);',
                'WIDTH(cpu_data_t, istackptr, 8);',
                'WIDTH(cpu_data_t, rtcPop, 8);',
                'WIDTH(cpu_data_t, rtclock_datap, 8);',
                'WIDTH(cpu_data_t, cpu_sleep_token, 4);',
                'WIDTH(cpu_data_t, cpu_pmap_cpu_data.cpu_number, 4);',
                'WIDTH(cpu_data_entry_t, cpu_data_paddr, 8);',
                'WIDTH(PE_state_t, initialized, 4);',
                'WIDTH(PE_state_t, video, 0x90);',
                'WIDTH(PE_state_t, video.v_pixelFormat, 64);',
                'WIDTH(PE_state_t, video.v_rotate, 1);',
                'WIDTH(PE_state_t, video.v_scale, 1);',
                'WIDTH(clock_frequency_info_t, bus_to_cpu_rate_num, 8);',
                'WIDTH(ml_topology_info_t, cpus, 8);',
                'WIDTH(ml_topology_cpu_t, cluster_type, 4);',
                'WIDTH(ml_topology_cluster_t, cpu_mask, 8);',
                'WIDTH(boot_args, Revision, 2);',
                'WIDTH(boot_args, deviceTreeLength, 4);',
                'WIDTH(boot_args, CommandLine, 1024);',
                'AT(boot_args, Video.v_baseAddr, 0x28);',
                'AT(boot_args, Video.v_display, 0x30);',
                'AT(boot_args, Video.v_rowBytes, 0x38);',
                'AT(boot_args, Video.v_width, 0x40);',
                'AT(boot_args, Video.v_height, 0x48);',
                'AT(boot_args, Video.v_depth, 0x50);',
                'VALUE(kBootVideoDepthMask, 0xff);',
                'VALUE(kBootVideoDepthDepthShift, 0);',
                'VALUE(kBootVideoDepthRotateShift, 8);',
                'VALUE(kBootVideoDepthScaleShift, 16);',
                'VALUE(kBootVideoDepthBootRotateShift, 24);',
                'VALUE(kPEICanHasAssertions, 0x1);',
                'VALUE(kPEICanHasStatistics, 0x2);',
                'VALUE(kPEICanHasDiagnosticAPI, 0x4);',
                '_Static_assert(MACH_ASSERT && (DEVELOPMENT || DEBUG)',
        ):
            with self.subTest(line=line):
                self.assertIn(line, layout)
        self.assertGreaterEqual(layout.count('WIDTH('), 50)
        self.assertIn('#define WIDTH(type, field, byte)', layout)
        self.assertIn('#define VALUE(expr, val)', layout)
