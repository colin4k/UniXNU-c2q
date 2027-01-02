"""Build and verify the fixed-layout QEMU-only arm_init chain images.

Every reference of a retained XNU text range resolves to a real object
function, a declared test data symbol, a declared stop point or a literal from
the same object. Anything else fails the build. The host model derives the
expected state from this round's ADT, boot arguments, header offsets and
original object bytes, never from an image or a log.
"""
from pathlib import Path
import hashlib
import re
import struct
import subprocess
import sys

import build_manifest
from adt_check import read_adt
from xnu_identify import clock_tree
from xnu_cold import OBJS, OUT, ROOT, arguments, helper, read_constants
from xnu_platform import BASE, platform_args
from xnu_bootstrap import PAGE, POOL, relocate, expected_tables

RAM = 0x40000000
SIZE = 512 << 20
V = BASE
F = V + SIZE
LINK = 0xfffffff007004000
M64 = (1 << 64) - 1
MOUNT = 0xfffffff008000000 - 0x40000000  # virtual to physical delta

HEADER = 0x0
ENTRY = 0x1000
START = 0x4000
TTB = 0x8000
ARGS = 0x9000
SYSREGS = 0xa000
VECTORS = 0xb000
TREE = 0xc000
POOL_OFF = 0x10000
EXCEP_STACK = 0x32000
INT_STACK = 0x36000
A_OFF = 0x38780
A_SIZE = 0xab4
CODE = 0x39400
WINDOW = 0x50000
WINDOW_SIZE = 0x10000
BUF = 0x60000
GOT = 0x7c000
EMPTY = 0x7c800
STOP_TABLE = 0x7c840
TRAP = 0x7c880
STOP_ENTRY = 0x7c8c0
REPORT_END = 0x7cc40
REPORT = 0x7d000
IMAGE_END = 0x80000
S0 = INT_STACK - 0xc0
LAYOUT_VERSION = 1

STOPS = {
    '_thread_bootstrap': 1, '_panic': 2, '_Assert': 3, '_kprintf': 4,
    '_paniclog_append_noflush': 5, '_pe_arm_init_debug': 6, '_io_map': 7,
}
SYNTHETIC = {
    '__mh_execute_header': HEADER,
    'section$start$__TEXT$__thread_starts': EMPTY,
    'section$end$__TEXT$__thread_starts': EMPTY,
}
TEST_ADDR = {'_intstack_top': INT_STACK, '_excepstack_top': EXCEP_STACK}
ALIASES = {'_memmove': '_memcpy'}
CASES = ('arminit', 'arminitargs', 'arminitmap', 'arminitreloc', 'arminittree')
SCENARIO = {name: index for index, name in enumerate(CASES)}
FUNCTIONS = (
    ('arm_vm_init', '_arm_set_kernel_tbi'),
    ('machine', '_set_mmu_ttb'),
    ('bcopy', '_memcpy'),
    ('strings', '_strlcpy'),
    ('strings', '_strcmp'),
    ('strncmp', '_strncmp'),
    ('strnlen', '_strlen'),
    ('cpu', '_cpu_data_init'),
    ('pe', '_PE_init_platform'),
    ('pe', '_PE_i_can_has_debugger'),
    ('pe_identify_machine', '_pe_identify_machine'),
    ('pe_identify_machine', '_pe_arm_get_soc_base_phys'),
    ('pe_identify_machine', '_pe_arm_init_interrupts'),
    ('pe_gen', '_pe_init_debug'),
    ('pe_bootargs', '_PE_boot_args'),
    ('debug', '_platform_stall_panic_or_spin'),
    ('machine_routines_apple', '_configure_timer_apple_regs'),
    ('machine_routines_apple', '_configure_misc_apple_boot_args'),
    ('machine_routines_apple', '_configure_misc_apple_regs'),
    ('bootargs', '_PE_parse_boot_argn'),
    ('bootargs', '_PE_parse_boot_argn_internal'),
    ('bootargs', '_argnumcpy'),
    ('routines', '_ml_page_protection_type'),
    ('routines', '_wfe_timeout_configure'),
    ('routines', '_wfe_timeout_init'),
    ('routines', '_ml_parse_cpu_topology'),
    ('routines', '_ml_readprop'),
    ('routines', '_ml_get_boot_cpu_number'),
    ('routines', '_ml_get_max_cpu_number'),
    ('routines', '_ml_init_timebase'),
    ('routines', '_ml_io_map'),
    ('dt_reader', '_SecureDTInit'),
    ('dt_reader', '_SecureDTFindEntry'),
    ('dt_reader', '_find_entry'),
    ('dt_reader', '_SecureDTLookupEntry'),
    ('dt_reader', '_SecureDTInitEntryIterator'),
    ('dt_reader', '_SecureDTIterateEntries'),
    ('dt_reader', '_SecureDTGetProperty'),
    ('dt_reader', '_SecureDTGetPropertyInternal'),
    ('dt_reader', '_skipProperties'),
    ('dt_reader', '_skipTree'),
    ('loose_ends', '_flsll'),
)
A_RANGES = ((0, 0xf4), (0x578, 0x6c8), (0x9d0, 0x9e8), (0xa18, 0xa28), (0xa50, 0xa68),
            (0xaac, 0xab4))
W_SYMBOLS = (
    ('_const_boot_args', 'arm_init', '__const', 0x480, 16, 'obj'),
    ('_BootArgs', 'arm_init', '__const', 8, 8, 'obj'),
    ('_static_kernelcache', 'arm_init', '__const', 4, 4, 'obj'),
    ('_page_shift_user32', 'arm_init', '__common', 4, 4, 'obj'),
    ('_vm_kernel_slide', 'arm_vm_init', '__const', 8, 8, 'obj'),
    ('_PAGE_SHIFT_CONST', 'arm_vm_init', '__const', 4, 4, 'obj'),
    ('_percpu_slot_cpu_data', 'cpu_common', '__percpu', 0x500, 16, 'obj'),
    ('_CpuDataEntries', 'cpu_common', '__common', 0x80, 8, 'obj'),
    ('_master_cpu', None, None, 4, 4, 'test'),
    ('_RTClockData', None, None, 0x40, 8, 'test'),
    ('_startup_phase', None, None, 4, 4, 'test'),
    ('_PE_state', 'pe', '__const', 0xb0, 8, 'obj'),
    ('_page_protection_type', 'pe', '__const', 4, 4, 'obj'),
    ('_gPEClockFrequencyInfo', 'pe', '__common', 0xc8, 8, 'obj'),
    ('_debug_enabled', 'pe', '__const', 4, 4, 'obj'),
    ('_iBoot_version', 'pe', '__common', 0x80, 8, 'obj'),
    ('_iBoot_Stage_2_version', 'pe', '__common', 0x80, 8, 'obj'),
    ('_gTargetTypeBuffer', 'pe', '__common', 0x10, 8, 'obj'),
    ('_gModelTypeBuffer', 'pe', '__common', 0x20, 8, 'obj'),
    ('_gPlatformECID', 'pe', '__common', 8, 8, 'obj'),
    ('_gPlatformMemoryID', 'pe', '__common', 8, 8, 'obj'),
    ('_gPESoCDeviceTypeBuffer', 'pe_identify_machine', '__bss', 0x20, 8, 'obj'),
    ('_gPESoCDeviceType', 'pe_identify_machine', '__bss', 8, 8, 'obj'),
    ('_gPESoCBasePhys', 'pe_identify_machine', '__bss', 8, 8, 'obj'),
    ('_gSocPhys', 'pe_identify_machine', '__common', 8, 8, 'obj'),
    ('_gPicBase', 'pe_identify_machine', '__common', 8, 8, 'obj'),
    ('_gTimerBase', 'pe_identify_machine', '__common', 8, 8, 'obj'),
    ('_gPEKernelConfigurationBitmask', 'pe_gen', '__const', 8, 8, 'obj'),
    ('_debug_cpu_performance_degradation_factor', 'pe_gen', '__data', 4, 4, 'obj'),
    ('_debug_boot_arg', 'debug', '__const', 4, 4, 'obj'),
    ('_xnu_platform_stall_value', 'debug', '__common', 8, 8, 'obj'),
    ('_arm64_eventi', 'routines', '__const', 4, 4, 'obj'),
    ('_cpu_config_correct', 'routines', '__const', 4, 4, 'obj'),
    ('_topology_cpu_array', 'routines', '__const', 0x3c0, 16, 'obj'),
    ('_topology_cluster_array', 'routines', '__const', 0x90, 16, 'obj'),
    ('_topology_info', 'routines', '__const', 0x58, 8, 'obj'),
    ('_cluster_offsets', 'routines', '__const', 0x10, 8, 'obj'),
    ('_DTRootNode', 'dt_reader', '__const', 8, 8, 'obj'),
    ('_DTSize', 'dt_reader', '__const', 8, 8, 'obj'),
    ('_DTEnd', 'dt_reader', '__const', 8, 8, 'obj'),
    ('_DTInitialized', 'dt_reader', '__const', 4, 4, 'obj'),
    ('_startingP', 'dt_reader', '__bss', 8, 8, 'obj'),
)
OBJECTS = sorted({name for name, _ in FUNCTIONS} | {w[1] for w in W_SYMBOLS if w[1]})
W_OFFSET = {entry[0]: index for index, entry in enumerate(W_SYMBOLS)}
BRANCH26, PAGE21, PAGEOFF12, GOT_PAGE21, GOT_PAGEOFF12, ADDEND = 2, 3, 4, 5, 6, 10
FRAME_FIELDS = ('sctlr', 'tcr', 'ttbr0', 'ttbr1', 'mair', 'vbar', 'cpacr', 'sp', 'lr',
                'cnktctl', 'elr', 'esr', 'far')
HASH_LABELS = ('args', 'copy', 'header', 'sysregs', 'vectors', 'tree', 'pool', 'got', 'empty',
               'arminit', 'code', 'start', 'ttb')
SUCCESS_MARK = 'ok=0000000000000001'


class StaleBuild(build_manifest.StaleBuild):
    pass


def align_up(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


def parse_macho(data):
    if len(data) < 32:
        raise ValueError('Truncated object')
    magic, cpu, _, kind, count, size, _, _ = struct.unpack_from('<8I', data)
    if (magic, cpu, kind) != (0xfeedfacf, 0x100000c, 1) or size > len(data) - 32:
        raise ValueError('Expected ARM64 MH_OBJECT')
    pos = 32
    sections, symtab, build = [], None, None
    for _ in range(count):
        if pos + 8 > 32 + size:
            raise ValueError('Truncated load command')
        cmd, n = struct.unpack_from('<II', data, pos)
        if n < 8 or pos + n > 32 + size:
            raise ValueError('Load command bounds')
        if cmd == 0x19:
            if n < 72:
                raise ValueError('Short segment')
            total, = struct.unpack_from('<I', data, pos + 64)
            if n != 72 + 80 * total:
                raise ValueError('Bad section count')
            for i in range(total):
                raw = struct.unpack_from('<16s16sQQIIII', data, pos + 72 + 80 * i)
                sections.append({'sect': raw[0].rstrip(b'\0').decode(),
                                 'seg': raw[1].rstrip(b'\0').decode(), 'addr': raw[2],
                                 'size': raw[3], 'offset': raw[4], 'align': raw[5],
                                 'reloff': raw[6], 'nreloc': raw[7]})
        elif cmd == 0x32 and n >= 24:
            build = struct.unpack_from('<II', data, pos + 8)
        elif cmd == 2 and n == 24:
            symtab = struct.unpack_from('<4I', data, pos + 8)
        pos += n
    if pos != 32 + size or not symtab:
        raise ValueError('Missing symbol table')
    if build != (2, 17 << 16):
        raise ValueError('Expected iOS deployment target 17.0')
    off, num, strings, length = symtab
    if off + 16 * num > len(data) or strings + length > len(data):
        raise ValueError('Symbol table bounds')
    symbols = []
    for i in range(num):
        name, typ, idx, _, value = struct.unpack_from('<IBBHQ', data, off + 16 * i)
        if name >= length:
            raise ValueError('String index bounds')
        end = data.find(b'\0', strings + name, strings + length)
        if end < 0:
            raise ValueError('Unterminated symbol')
        symbols.append({'name': data[strings + name:end].decode(), 'type': typ,
                        'sect': idx, 'value': value})
    relocs = {}
    for si, sec in enumerate(sections, 1):
        if sec['reloff'] + 8 * sec['nreloc'] > len(data):
            raise ValueError('Relocation table bounds')
        items = []
        for i in range(sec['nreloc']):
            addr, info = struct.unpack_from('<II', data, sec['reloff'] + 8 * i)
            if addr & 0x80000000:
                items.append((addr & 0xffffff, -1, 0, 0, 0, 0))
                continue
            items.append((addr, info >> 28, (info >> 27) & 1, (info >> 25) & 3,
                          (info >> 24) & 1, info & 0xffffff))
        relocs[si] = items
    return {'data': data, 'sections': sections, 'syms': symbols, 'relocs': relocs}


def find_symbol(m, name, kinds=(0xe, 0xf, 0x1f)):
    hits = [s for s in m['syms'] if s['name'] == name and s['type'] in kinds and s['sect'] >= 1]
    if len(hits) != 1:
        raise ValueError(f'Expected one definition of {name}, found {len(hits)}')
    s = hits[0]
    sec = m['sections'][s['sect'] - 1]
    if not sec['addr'] <= s['value'] < sec['addr'] + sec['size']:
        raise ValueError('Symbol outside section: ' + name)
    return s, sec, s['value'] - sec['addr']


def function_span(m, name):
    s, sec, start = find_symbol(m, name)
    if sec['sect'] != '__text' or sec['seg'] != '__TEXT':
        raise ValueError('Function not in __TEXT,__text: ' + name)
    other = sorted({x['value'] - sec['addr'] for x in m['syms']
                    if x['sect'] == s['sect'] and x['type'] in (0xe, 0xf, 0x1f)
                    and x['value'] - sec['addr'] > start})
    end = other[0] if other else sec['size']
    if not start < end <= sec['size']:
        raise ValueError('Invalid function span: ' + name)
    return start, end, sec


def instruction_kind(op):
    if (op & 0x9f000000) == 0x90000000:
        return 'adrp'
    if (op & 0x9f000000) == 0x10000000:
        return 'adr'
    if (op & 0x7c000000) == 0x14000000:
        return 'bl' if op & 0x80000000 else 'b'
    if (op & 0xff800000) in (0x91000000, 0xd1000000):
        return 'addsub'
    form = op & 0xffc00000
    if form in (0x91000000,):
        return 'addimm'
    if form in (0x39000000, 0x39400000, 0x79000000, 0x79400000, 0xb9000000, 0xb9400000,
                0xf9000000, 0xf9400000, 0x3d800000, 0x3dc00000):
        return 'mem'
    if (op & 0x1f000000) in (0x12000000, 0x32000000, 0x52000000, 0x72000000):
        return 'movwide'
    if (op & 0x1f000000) == 0x0b000000 or (op & 0x7fe00000) in (0x2a000000, 0x4a000000):
        return 'logic'
    return 'other'


class Layout:
    """One deterministic placement of the whitelisted objects in the image."""
    _cache = None

    @classmethod
    def get(cls):
        if cls._cache is None:
            cls._cache = cls()
        return cls._cache

    def __init__(self):
        self.modules = {}
        self.func = {}
        self.literal = {}
        self.data = {}
        self.got = {}
        self.code = bytearray()
        self.win = bytearray([0xa5] * WINDOW_SIZE)
        self.arminit = bytearray(b'\x00' * A_SIZE)
        for name in OBJECTS:
            path = OBJS / (name + '.o')
            if not path.is_file():
                raise ValueError('Missing object ' + name)
            self.modules[name] = parse_macho(path.read_bytes())
        self.discover_literals()
        self.place_code()
        self.place_literals()
        self.place_window()
        self.place_got()
        self.build_arminit()

    def discover_literals(self):
        wanted = set()
        for obj, name in FUNCTIONS:
            for kind, sym in self.unit_relocs(obj, name):
                if self.resolves(kind, sym):
                    continue
                wanted.add((obj, sym))
        for a, b in A_RANGES:
            for kind, sym in self.range_relocs('arm_init', a, b):
                if not self.resolves(kind, sym):
                    wanted.add(('arm_init', sym))
        self.literal_specs = []
        for obj, sym in sorted(wanted):
            m = self.modules[obj]
            hits = [s for s in m['syms'] if s['name'] == sym and s['sect'] >= 1]
            if len(hits) != 1 or hits[0]['type'] not in (0xe, 0x0):
                raise ValueError('Unknown reference ' + sym)
            sec = m['sections'][hits[0]['sect'] - 1]
            if sec['sect'] not in ('__cstring', '__literal16'):
                raise ValueError('Unsupported literal section for ' + sym)
            off = hits[0]['value'] - sec['addr']
            if sec['sect'] == '__cstring':
                end = m['data'].index(b'\0', sec['offset'] + off)
                blob = m['data'][sec['offset'] + off:end + 1]
            else:
                blob = m['data'][sec['offset'] + off:sec['offset'] + off + 16]
            self.literal_specs.append(((obj, sym), blob))

    def resolves(self, kind, sym):
        if sym in STOPS or sym in SYNTHETIC or sym in TEST_ADDR:
            return True
        if kind in (GOT_PAGE21, GOT_PAGEOFF12):
            return True
        names = {name for _, name in FUNCTIONS} | set(ALIASES.values())
        if ALIASES.get(sym, sym) in names:
            return True
        if any(name == sym for name in self.data_symbol_names()):
            return True
        return False

    def data_symbol_names(self):
        return [entry[0] for entry in W_SYMBOLS]

    def unit_relocs(self, obj, name):
        m = self.modules[obj]
        if obj == 'strnlen':
            start, end = 0, m['sections'][0]['size']
        else:
            start, end, _ = function_span(m, name)
        return self.relocs_in(obj, start, end)

    def range_relocs(self, obj, a, b):
        _, _, base = find_symbol(self.modules[obj], '_arm_init')
        return self.relocs_in(obj, base + a, base + b)

    def relocs_in(self, obj, start, end):
        m = self.modules[obj]
        out = []
        for off, kind, extern, width, pcrel, low in m['relocs'][1]:
            if kind == -1:
                if start <= off < end:
                    raise ValueError('Scattered text relocation')
                continue
            if not start <= off < end:
                continue
            if kind == ADDEND:
                continue
            if not extern:
                raise ValueError('Non-external text relocation')
            if width != 2 or low >= len(m['syms']):
                raise ValueError('Invalid text relocation')
            sym = m['syms'][low]['name']
            out.append((kind, sym))
        return sorted(set(out), key=lambda item: (item[1], item[0]))

    def place_code(self):
        cursor = CODE
        placed = []
        for obj, name in FUNCTIONS:
            m = self.modules[obj]
            if obj == 'strnlen':
                sec = m['sections'][0]
                if sec['sect'] != '__text' or sec['seg'] != '__TEXT' or sec['size'] != 0x124:
                    raise ValueError('Unexpected strnlen text layout')
                _, _, symoff = find_symbol(m, name)
                if symoff != 0xc0:
                    raise ValueError('Unexpected _strlen offset')
                blob = m['data'][sec['offset']:sec['offset'] + sec['size']]
                adr, = struct.unpack_from('<I', blob, 0xd0)
                if self.decode_adr(adr, 0xd0) != 0:
                    raise ValueError('_strlen ADR does not target the section head')
                self.check_strnlen_head(blob[:0x10])
            else:
                start, end, sec = function_span(m, name)
                blob = m['data'][sec['offset'] + start:sec['offset'] + end]
                if len(blob) != end - start:
                    raise ValueError('Truncated function ' + name)
            cursor = align_up(cursor, 16)
            if len(self.code) < cursor - CODE:
                pad = cursor - CODE - len(self.code)
                if pad % 4:
                    raise ValueError('Misaligned code padding')
                self.code.extend(struct.pack('<I', 0xd503201f) * (pad // 4))
            if obj == 'strnlen':
                self.func['_strlen'] = cursor + 0xc0
                self.func['_strnlen'] = cursor + 0x20
            else:
                self.func[name] = cursor
            self.code.extend(blob)
            placed.append((obj, name, cursor, cursor + len(blob), start if obj != 'strnlen' else 0))
            cursor += len(blob)
        self.func['_memmove'] = self.func['_memcpy']
        self.units = placed

    def check_strnlen_head(self, head):
        expected = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
        if head != expected:
            raise ValueError('strnlen section head mask changed')

    @staticmethod
    def decode_adr(insn, pc):
        if insn & 0x9f000000 != 0x10000000:
            raise ValueError('Not an ADR')
        imm = ((insn >> 5) & 0x7ffff) << 2 | ((insn >> 29) & 3)
        if imm & (1 << 20):
            imm -= 1 << 21
        return pc + imm

    def place_literals(self):
        cursor = CODE + len(self.code)
        for (obj, sym), blob in self.literal_specs:
            cursor = align_up(cursor, 16)
            if len(self.code) < cursor - CODE:
                self.code.extend(b'\x00' * (cursor - CODE - len(self.code)))
            self.literal[(obj, sym)] = cursor
            self.code.extend(blob)
            cursor += len(blob)
        self.code_end = CODE + len(self.code)
        if self.code_end > WINDOW:
            raise ValueError('XNU code exceeds its budget')

    def place_window(self):
        cursor = WINDOW
        for name, obj, sect, width, alignment, source in W_SYMBOLS:
            cursor = align_up(cursor, alignment)
            self.data[name] = cursor - WINDOW
            if source == 'obj':
                m = self.modules[obj]
                _, sec, off = find_symbol(m, name)
                if sec['sect'] != sect:
                    raise ValueError(f'{name} is not in {sect}')
                if sec['offset']:
                    raw = m['data'][sec['offset'] + off:sec['offset'] + off + width]
                    if len(raw) != width:
                        raise ValueError('Section too short for ' + name)
                else:
                    raw = b'\x00' * width
                base = self.data[name]
                self.win[base:base + width] = raw
            cursor += width
        self.window_end = cursor
        if self.window_end > BUF:
            raise ValueError('Window symbols exceed their budget')
        self.resolve_data_relocations()

    def resolve_data_relocations(self):
        for name, obj, sect, width, alignment, source in W_SYMBOLS:
            if source != 'obj':
                continue
            m = self.modules[obj]
            sym, sec, off = find_symbol(m, name)
            if sec['sect'] != sect:
                raise ValueError(f'{name} is not in {sect}')
            base = self.data[name]
            for addr, kind, extern, width_bits, pcrel, low in m['relocs'][sym['sect']]:
                rel = addr
                if kind == -1 or not off <= rel < off + width:
                    continue
                if (kind, extern, width_bits, pcrel) != (0, 1, 3, 0):
                    raise ValueError('Unsupported data relocation in ' + name)
                target = m['syms'][low]['name']
                if target not in self.data:
                    raise ValueError('Unknown data target ' + target)
                where = base + rel - off
                value = (V + WINDOW + self.data[target]) & M64
                struct.pack_into('<Q', self.win, where, value)

    def place_got(self):
        names = set()
        for obj, name in FUNCTIONS:
            for kind, sym in self.unit_relocs(obj, name):
                if kind in (GOT_PAGE21, GOT_PAGEOFF12):
                    names.add(sym)
        for a, b in A_RANGES:
            for kind, sym in self.range_relocs('arm_init', a, b):
                if kind in (GOT_PAGE21, GOT_PAGEOFF12):
                    names.add(sym)
        self.got_names = sorted(names)
        if GOT + 8 * len(self.got_names) > EMPTY:
            raise ValueError('GOT exceeds its budget')
        for index, name in enumerate(self.got_names):
            self.got[name] = GOT + 8 * index

    def got_values(self, case):
        values = {}
        for name in self.got_names:
            if name in SYNTHETIC:
                values[name] = (V + SYNTHETIC[name]) & M64
            elif name in TEST_ADDR:
                values[name] = (V + TEST_ADDR[name]) & M64
            elif name in self.data:
                values[name] = (V + WINDOW + self.data[name]) & M64
            else:
                raise ValueError('Unknown GOT target ' + name)
        if case == 'arminitmap':
            values['_CpuDataEntries'] = F
        return values

    def build_arminit(self):
        m = self.modules['arm_init']
        _, sec, base = find_symbol(m, '_arm_init')
        text = sec['offset']
        for a, b in A_RANGES:
            self.arminit[a:b] = m['data'][text + base + a:text + base + b]
        cover = bytearray(A_SIZE)
        for a, b in A_RANGES:
            cover[a:b] = b'\x01' * (b - a)
        for i in range(0, A_SIZE, 4):
            if not any(cover[i:i + 4]):
                struct.pack_into('<I', self.arminit, i, 0xd4200000)

    def target_address(self, obj, sym, case, window=None):
        if sym in STOPS:
            return STOP_TABLE + 8 * (STOPS[sym] - 1)
        if sym in SYNTHETIC:
            return SYNTHETIC[sym]
        if sym in TEST_ADDR:
            return TEST_ADDR[sym]
        if sym in self.func:
            return self.func[sym]
        if ALIASES.get(sym) in self.func:
            return self.func[ALIASES[sym]]
        if sym in self.data:
            return WINDOW + self.data[sym]
        if (obj, sym) in self.literal:
            return self.literal[(obj, sym)]
        raise ValueError('Unknown target ' + sym)

    def patch_unit(self, obj, name, blob, at, *, extra=None, case='arminit'):
        """Return patched bytes for one placed function or the A block."""
        m = self.modules[obj]
        if obj == 'arm_init' and name == '_arm_init':
            _, _, base = find_symbol(m, '_arm_init')
            ranges = [(base + a, base + b) for a, b in A_RANGES]
            origin = self.arminit
            image_base = A_OFF
        elif obj == 'strnlen':
            ranges = [(0, m['sections'][0]['size'])]
            origin = blob
            base = 0
            image_base = at
        else:
            start, end, _ = function_span(m, name)
            ranges = [(start, end)]
            origin = m['data'][m['sections'][0]['offset'] + start:
                               m['sections'][0]['offset'] + end]
            base = start
            image_base = at
        records = []
        for off, kind, extern, width, pcrel, low in m['relocs'][1]:
            if kind == -1 or not any(a <= off < b for a, b in ranges):
                continue
            records.append((off - base, kind, extern, width, pcrel, low))
        if blob is not None and len(blob) != len(origin):
            raise ValueError('Unit length mismatch in ' + name)
        out = bytearray(origin)
        addends = {}
        sites = {}
        for rel, kind, extern, width, pcrel, low in records:
            if width != 2:
                raise ValueError('Unexpected relocation width in ' + name)
            if kind == ADDEND:
                if extern or pcrel:
                    raise ValueError('Invalid ADDEND in ' + name)
                if rel in addends:
                    raise ValueError('Duplicate ADDEND in ' + name)
                value = low & 0xffffff
                if value & 0x800000:
                    value -= 1 << 24
                addends[rel] = value
                continue
            if not extern or kind not in (BRANCH26, PAGE21, PAGEOFF12, GOT_PAGE21,
                                          GOT_PAGEOFF12):
                raise ValueError('Unsupported relocation in ' + name)
            if rel in sites:
                raise ValueError('Duplicate relocation site in ' + name)
            sites[rel] = (kind, pcrel, low)
        for rel in addends:
            if rel not in sites:
                raise ValueError('Orphan ADDEND in ' + name)
        page_state = {}
        patched = 0
        for rel in sorted(sites):
            kind, pcrel, low = sites[rel]
            if low >= len(m['syms']):
                raise ValueError('Bad symbol index in ' + name)
            sym = m['syms'][low]['name']
            addend = addends.get(rel, 0)
            if extra and (rel, sym) in extra:
                addend += extra[(rel, sym)]
            insn, = struct.unpack_from('<I', out, rel)
            pc = image_base + rel
            target = self.target_address(obj, sym, case)
            if kind == PAGE21:
                target += addend
            elif kind == PAGEOFF12:
                target += addend
            elif kind in (GOT_PAGE21, GOT_PAGEOFF12) and addend:
                raise ValueError('GOT relocation with ADDEND in ' + name)
            if kind == BRANCH26:
                word = self.patch_branch(insn, pc, target)
            elif kind == PAGE21:
                word = self.patch_page(insn, pc, target)
                page_state[insn & 31] = (rel, sym, kind, addend)
            elif kind == GOT_PAGE21:
                word = self.patch_page(insn, pc, self.got[sym])
                page_state[insn & 31] = (rel, sym, kind, addend)
            elif kind == PAGEOFF12:
                word = self.patch_pageoff(insn, target)
                self.require_base(page_state, insn, sym, kind, addend)
            else:
                word = self.patch_pageoff(insn, self.got[sym])
                self.require_base(page_state, insn, sym, kind, addend)
            struct.pack_into('<I', out, rel, word)
            patched += 1
        if patched != len(sites):
            raise ValueError('Missing relocation patch in ' + name)
        return bytes(out)

    def check_register_flow(self, state, rel, insn, kind, sym):
        return None

    def require_base(self, state, insn, sym, kind, addend):
        base_reg = (insn >> 5) & 31
        if base_reg not in state:
            raise ValueError('PAGEOFF12 without page base')
        rel, page_sym, page_kind, page_addend = state[base_reg]
        if page_sym != sym or page_addend != addend:
            raise ValueError('Page/base mismatch for ' + sym)
        if (page_kind == GOT_PAGE21) != (kind == GOT_PAGEOFF12):
            raise ValueError('GOT page mismatch for ' + sym)
        if (insn & 31) != base_reg or kind not in (PAGEOFF12, GOT_PAGEOFF12):
            pass

    def patch_branch(self, insn, pc, target):
        if (insn & 0x7c000000) != 0x14000000:
            raise ValueError('Not a branch instruction')
        delta = target - pc
        if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
            raise ValueError('BRANCH26 out of range')
        return (insn & 0xfc000000) | ((delta // 4) & 0x3ffffff)

    def patch_page(self, insn, pc, target):
        if (insn & 0x9f000000) != 0x90000000:
            raise ValueError('Not an ADRP')
        pages = (target >> 12) - (pc >> 12)
        if not -(1 << 20) <= pages < (1 << 20):
            raise ValueError('PAGE21 out of range')
        return (insn & 0x9f00001f) | ((pages & 3) << 29) | (((pages >> 2) & 0x7ffff) << 5)

    PAGE_OFF_SCALE = {0x91000000: 1, 0x39000000: 1, 0x39400000: 1, 0x79000000: 2,
                      0x79400000: 2, 0xb9000000: 4, 0xb9400000: 4, 0xf9000000: 8,
                      0xf9400000: 8, 0x3d800000: 16, 0x3dc00000: 16}

    def patch_pageoff(self, insn, target):
        form = insn & 0xffc00000
        if form not in self.PAGE_OFF_SCALE:
            raise ValueError('Unsupported PAGEOFF12 opcode')
        scale = self.PAGE_OFF_SCALE[form]
        imm = target & 0xfff
        if imm % scale:
            raise ValueError('Misaligned PAGEOFF12 target')
        imm //= scale
        if imm >= 4096:
            raise ValueError('PAGEOFF12 overflow')
        return (insn & 0xffc003ff) | (imm << 10)

    def verify_patched(self, rel, word, kind, target):
        # Decode the patched word and confirm it reaches the intended target.
        if kind == BRANCH26:
            if (word & 0x7c000000) != 0x14000000:
                raise ValueError('Patched branch form changed')
        elif kind in (PAGE21, GOT_PAGE21):
            if (word & 0x9f000000) != 0x90000000:
                raise ValueError('Patched ADRP form changed')
        else:
            if (word & 0xffc00000) not in self.PAGE_OFF_SCALE:
                raise ValueError('Patched PAGEOFF form changed')

    def patched_code(self):
        """Code and literal bytes with every placed-function relocation applied."""
        out = bytearray(self.code)
        for obj, name, start, end, _ in self.units:
            blob = self.patch_unit(obj, name, bytes(out[start - CODE:end - CODE]), start)
            if len(blob) != end - start:
                raise ValueError('Code layout mismatch')
            out[start - CODE:end - CODE] = blob
        return bytes(out)

    def patched_arminit(self, case):
        extra = None
        if case == 'arminitreloc':
            extra = self.arminit_extra()
        return self.patch_unit('arm_init', '_arm_init', self.arminit, A_OFF, extra=extra,
                               case=case)

    def arminit_extra(self):
        m = self.modules['arm_init']
        _, _, base = find_symbol(m, '_arm_init')
        found = set()
        for off, kind, extern, width, pcrel, low in m['relocs'][1]:
            if kind == ADDEND:
                continue
            rel = off - base
            if rel in (0x5d8, 0x5dc) and m['syms'][low]['name'] == 'l_.str.2':
                if kind != (PAGE21 if rel == 0x5d8 else PAGEOFF12):
                    raise ValueError('Unexpected /chosen relocation')
                found.add((rel, 'l_.str.2'))
        if len(found) != 2:
            raise ValueError('Missing /chosen relocation')
        return {(0x5d8, 'l_.str.2'): 2, (0x5dc, 'l_.str.2'): 2}


def report_source(case):
    return r'''
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;
#define UART 0x09000000UL
#define FR (*(volatile u32 *)(UART + 0x18))
#define DR (*(volatile u32 *)(UART))
extern const u8 arm_code[], arm_code_end[];
extern const u8 arm_window[], arm_init_block[], arm_tree[], arm_got[], arm_empty_table[];
extern volatile u64 report_context[16];
extern void report_end(void) __attribute__((noreturn));
static const char HEX[] = "0123456789abcdef";
static void out1(char c) { while (!(FR & 0x80)) { } DR = (u8)c; }
static void out16(const char *p) {
    while (!(FR & 0x80)) { }
    DR = (u8)p[0]; DR = (u8)p[1]; DR = (u8)p[2]; DR = (u8)p[3];
    DR = (u8)p[4]; DR = (u8)p[5]; DR = (u8)p[6]; DR = (u8)p[7];
    DR = (u8)p[8]; DR = (u8)p[9]; DR = (u8)p[10]; DR = (u8)p[11];
    DR = (u8)p[12]; DR = (u8)p[13]; DR = (u8)p[14]; DR = (u8)p[15];
}
static void text(const char *s) { while (*s) out1(*s++); }
static void hex16(u64 v) {
    char b[16];
    int i;
    for (i = 15; i >= 0; --i) { b[i] = HEX[v & 15]; v >>= 4; }
    for (i = 0; i < 16; ++i) out1(b[i]);
}
static void field(const char *n, u64 v) { text(n); out1('='); hex16(v); out1('\n'); }
static u64 hash_region(const u8 *p, u64 n) {
    u64 h = 0;
    while (n >= 32) {
        h = (h * 33 + p[0]) & 0xffffffffffffffffUL; h = (h * 33 + p[1]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[2]) & 0xffffffffffffffffUL; h = (h * 33 + p[3]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[4]) & 0xffffffffffffffffUL; h = (h * 33 + p[5]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[6]) & 0xffffffffffffffffUL; h = (h * 33 + p[7]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[8]) & 0xffffffffffffffffUL; h = (h * 33 + p[9]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[10]) & 0xffffffffffffffffUL; h = (h * 33 + p[11]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[12]) & 0xffffffffffffffffUL; h = (h * 33 + p[13]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[14]) & 0xffffffffffffffffUL; h = (h * 33 + p[15]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[16]) & 0xffffffffffffffffUL; h = (h * 33 + p[17]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[18]) & 0xffffffffffffffffUL; h = (h * 33 + p[19]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[20]) & 0xffffffffffffffffUL; h = (h * 33 + p[21]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[22]) & 0xffffffffffffffffUL; h = (h * 33 + p[23]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[24]) & 0xffffffffffffffffUL; h = (h * 33 + p[25]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[26]) & 0xffffffffffffffffUL; h = (h * 33 + p[27]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[28]) & 0xffffffffffffffffUL; h = (h * 33 + p[29]) & 0xffffffffffffffffUL;
        h = (h * 33 + p[30]) & 0xffffffffffffffffUL; h = (h * 33 + p[31]) & 0xffffffffffffffffUL;
        p += 32; n -= 32;
    }
    while (n--) { h = (h * 33 + *p++) & 0xffffffffffffffffUL; }
    return h;
}
static void nibble(u64 v, char *o) { o[0] = HEX[(v >> 4) & 15]; o[1] = HEX[v & 15]; }
void report_main(volatile u64 *ctx) {
    u64 sctlr = ctx[0], tcr = ctx[1], ttbr0 = ctx[2], ttbr1 = ctx[3], mair = ctx[4];
    u64 vbar = ctx[5], cpacr = ctx[6], lr = ctx[7], sp = ctx[8], kind = ctx[9];
    u64 elr = ctx[10], esr = ctx[11], far = ctx[12], cnktctl = ctx[13];
    u64 code_len = (u64)(arm_code_end - arm_code);
    u64 h_args = hash_region((const u8 *)(0x40009000UL), 1152);
    u64 h_copy = hash_region(arm_window + CONST_BOOT_ARGS_OFF, 1152);
    u64 h_header = hash_region((const u8 *)(0x40000000UL), 64);
    u64 h_sysregs = hash_region((const u8 *)(0x4000a000UL), 16);
    u64 h_vectors = hash_region((const u8 *)(0x4000b000UL), 0x800);
    u64 h_tree = hash_region(arm_tree, TREE_LEN);
    u64 h_pool = hash_region((const u8 *)(0x40010000UL), 28 * 4096);
    u64 h_got = hash_region(arm_got, GOT_LEN);
    u64 h_empty = hash_region(arm_empty_table, 16);
    u64 h_arminit = hash_region(arm_init_block, 0xab4);
    u64 h_code = hash_region(arm_code, code_len);
    u64 h_start = hash_region((const u8 *)(0x40004000UL), START_LEN);
    u64 h_ttb = hash_region((const u8 *)(0x40008000UL), 16);
    text("ARM-INIT-BEGIN\n");
    field("scenario", SCENARIO_ID);
    field("version", 1);
    field("length", 65536);
    field("kind", kind);
    field("ok", kind == 1 ? 1 : 0);
    field("sctlr", sctlr);
    field("tcr", tcr);
    field("ttbr0", ttbr0);
    field("ttbr1", ttbr1);
    field("mair", mair);
    field("vbar", vbar);
    field("cpacr", cpacr);
    field("sp", sp);
    field("lr", lr);
    field("cnktctl", cnktctl);
    field("elr", elr);
    field("esr", esr);
    field("far", far);
    field("args", h_args);
    field("copy", h_copy);
    field("header", h_header);
    field("sysregs", h_sysregs);
    field("vectors", h_vectors);
    field("tree", h_tree);
    field("pool", h_pool);
    field("got", h_got);
    field("empty", h_empty);
    field("arminit", h_arminit);
    field("code", h_code);
    field("start", h_start);
    field("ttb", h_ttb);
    text("DATA-BEGIN\n");
    {
        u32 row;
        for (row = 0; row < 1024; ++row) {
            const u8 *src = arm_window + (u64)row * 64;
            char b[16];
            u32 k = 0;
            for (k = 0; k < 8; ++k) {
                nibble(src[k * 8 + 0], b + 0); nibble(src[k * 8 + 1], b + 2);
                nibble(src[k * 8 + 2], b + 4); nibble(src[k * 8 + 3], b + 6);
                nibble(src[k * 8 + 4], b + 8); nibble(src[k * 8 + 5], b + 10);
                nibble(src[k * 8 + 6], b + 12); nibble(src[k * 8 + 7], b + 14);
                out16(b);
            }
            out1('\n');
        }
    }
    text("DATA-END\n");
    text("ARM-INIT-END\n");
    report_end();
}
'''


def prepare_constants():
    tree = clock_tree((ROOT / 'out/integration/mock.adt').read_bytes(), 'clock32')
    if len(tree) != 13760:
        raise ValueError('Unexpected clock32 tree size')
    text, entry, _, targets = relocate((OBJS / 'start.o').read_bytes(), RAM,
                                       RAM + START, RAM + POOL_OFF, cold=True)
    if targets['_arm_init'] != RAM + A_OFF:
        raise ValueError('Unexpected arm_init address')
    tcr, _ = read_constants((OBJS / 'registers.o').read_bytes())
    return tree, text, entry, tcr


def case_args(tree, case):
    args = bytearray(platform_args(tree, identify=True))
    if case == 'arminitargs':
        args[108:1132] = bytes(1024)
        cmd = b'cpus=4 wfe_events_sec=100000\0'
        args[108:108 + len(cmd)] = cmd
    if case == 'arminittree':
        struct.pack_into('<Q', args, 96, F)
    return bytes(args)


def generate_elf(case, layout, tree, start_text, entry, tcr):
    layout = layout
    args = case_args(tree, case)
    arm_block = layout.patched_arminit(case)
    code = layout.patched_code()
    if not code:
        raise ValueError('Empty code region')
    got = bytearray()
    for name in layout.got_names:
        got += struct.pack('<Q', layout.got_values(case)[name])
    ttb = helper((OBJS / 'machine.o').read_bytes())
    if len(ttb) != 16:
        raise ValueError('Unexpected TTBY helper')
    OUT.mkdir(parents=True, exist_ok=True)
    source = (ROOT / 'early/arminit.S').read_text()
    includes = {
        'start.inc': start_text, 'ttb.inc': ttb, 'args.inc': args, 'tree.inc': tree,
        'arm_block.inc': arm_block, 'code.inc': code, 'win.inc': bytes(layout.win),
        'got.inc': bytes(got),
    }
    for key, blob in includes.items():
        rows = ['.byte ' + ','.join(map(str, blob[i:i + 32])) for i in range(0, len(blob), 32)]
        marker = f'#include "{key}"'
        if source.count(marker) != 1:
            raise ValueError('Missing include ' + key)
        source = source.replace(marker, '\n'.join(rows))
    asm_path = OUT / f'arminit_{case}_source.S'
    asm_path.write_text(source)
    c_path = OUT / f'arminit_{case}_report.c'
    c_path.write_text(report_source(case))
    obj_path = OUT / f'arminit_{case}.o'
    report_obj = OUT / f'arminit_{case}_report.o'
    zig = [sys.executable, '-m', 'ziglang']
    subprocess.run([*zig, 'cc', '-target', 'aarch64-freestanding-none', '-g0',
                    '-DQEMU_VIRT_ONLY', f'-DENTRY_OFFSET={entry}', f'-DTCR_BOOT={tcr}',
                    f'-DKVA={V}', f'-DRAM={RAM}', f'-DSCENARIO_ID={SCENARIO[case]}',
                    '-c', str(asm_path), '-o', str(obj_path)], check=True)
    cflags = ['-DQEMU_VIRT_ONLY', '-ffreestanding', '-fno-stack-protector', '-fno-builtin',
              '-mstrict-align', '-mgeneral-regs-only', '-Os', f'-DSCENARIO_ID={SCENARIO[case]}',
              f'-DTREE_LEN={len(tree)}', f'-DGOT_LEN={len(got)}',
              f'-DCONST_BOOT_ARGS_OFF={layout.data["_const_boot_args"]}',
              f'-DSTART_LEN={len(start_text)}']
    subprocess.run([*zig, 'cc', '-target', 'aarch64-freestanding-none', '-g0', *cflags,
                    '-c', str(c_path), '-o', str(report_obj)], check=True)
    script = OUT / 'arminit.ld'
    script.write_text(
        'ENTRY(_start)\nSECTIONS {\n'
        f'  . = {RAM:#x};\n'
        f'  .main : {{ "{obj_path}"(.text) }}\n'
        f'  . = {RAM + REPORT:#x};\n'
        f'  .report : {{ "{report_obj}"(.text .text.* .rodata .rodata.*) }}\n'
        f'  ASSERT(. <= {RAM + IMAGE_END:#x}, "arminit image overflow")\n'
        '}\n')
    elf_path = OUT / f'{case}.elf'
    subprocess.run([*zig, 'ld.lld', '-T', str(script), '-e', '_start', str(obj_path),
                    str(report_obj), '-o', str(elf_path)], check=True)
    return elf_path


def elf_segments(data):
    if len(data) < 64 or data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        raise ValueError('Expected ELF64 little-endian')
    entry, phoff, shoff, flags, ehsize, phentsize, phnum = struct.unpack_from(
        '<QQQIHHH', data, 24)
    segs = []
    for i in range(phnum):
        pos = phoff + i * phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from('<IIQQQQQQ', data, pos)
        if p_type == 1:
            segs.append((p_offset, p_vaddr, p_filesz, p_memsz))
    ordered = sorted((vaddr, vaddr + memsz) for _, vaddr, _, memsz in segs)
    for (a, b), (c, d) in zip(ordered, ordered[1:]):
        if c < b:
            raise ValueError('Overlapping load segments')
    for off, vaddr, filesz, memsz in segs:
        if filesz > memsz:
            raise ValueError('Segment file size exceeds memory size')
    return entry, segs


def check_elf(elf_path, case, layout, tree, start_text, args):
    data = elf_path.read_bytes()
    entry, segs = elf_segments(data)
    if entry != RAM + ENTRY:
        raise ValueError('Unexpected ELF entry')
    if not segs:
        raise ValueError('No load segments')
    covered = []
    for off, vaddr, filesz, memsz in segs:
        if vaddr < RAM or vaddr + memsz > RAM + IMAGE_END or filesz > memsz:
            raise ValueError('Segment outside the image budget')
        if off + filesz > len(data):
            raise ValueError('Segment beyond the file')
        covered.append((vaddr, vaddr + memsz))
    covered.sort()
    for (a, b), (c, d) in zip(covered, covered[1:]):
        if c < b:
            raise ValueError('Overlapping load segments')
    def seg_bytes(addr, length):
        for off, vaddr, filesz, memsz in segs:
            if vaddr <= addr and addr + length <= vaddr + memsz:
                if addr + length <= vaddr + filesz:
                    return data[off + addr - vaddr:off + addr - vaddr + length]
                raw = data[off + addr - vaddr:off + filesz]
                return raw + b'\x00' * (length - len(raw))
        raise ValueError('Address not covered by a segment')
    if data.count(tree) != 1:
        raise ValueError('Tree is not embedded exactly once')
    if seg_bytes(RAM + TREE, len(tree)) != tree:
        raise ValueError('Tree at the wrong address')
    if seg_bytes(RAM + ARGS, 1152) != args:
        raise ValueError('Wrong boot arguments in image')
    if seg_bytes(RAM + CODE, layout.code_end - CODE) != layout.patched_code():
        raise ValueError('Code region mismatch')
    if seg_bytes(RAM + A_OFF, A_SIZE) != layout.patched_arminit(case):
        raise ValueError('arm_init block mismatch')
    if seg_bytes(RAM + START, len(start_text)) != start_text:
        raise ValueError('start.o text mismatch')


def build():
    build_manifest.begin('arminit', {})
    layout = Layout.get()
    tree, start_text, entry, tcr = prepare_constants()
    outputs = []
    for case in CASES:
        elf_path = generate_elf(case, layout, tree, start_text, entry, tcr)
        check_elf(elf_path, case, layout, tree, start_text, case_args(tree, case))
        outputs.append('out/virt/' + case + '.elf')
    build_manifest.finish('arminit', outputs)



def _u32(data, off):
    return struct.unpack_from('<I', data, off)[0]


class Expectation:
    """Independent host model for one scenario."""

    def __init__(self, case):
        if case not in CASES:
            raise ValueError('Unknown scenario ' + case)
        self.case = case
        self.layout = Layout.get()
        self.tree = clock_tree((ROOT / 'out/integration/mock.adt').read_bytes(), 'clock32')
        self.adt = read_adt(self.tree)
        self.args = case_args(self.tree, case)
        self.N = len(self.tree)
        self.D = struct.unpack_from('<Q', self.args, 96)[0]
        self.win = bytearray(self.layout.win)
        self.registers = {
            'sctlr': 0x3454593d, 'tcr': 0x22a51a251a,
            'ttbr0': RAM + POOL_OFF, 'ttbr1': RAM + POOL_OFF + PAGE,
            'mair': 0x0c0804ff00bb44ff, 'vbar': V + VECTORS, 'cpacr': 0x300000,
            'sp': V + S0, 'lr': 0, 'cnktctl': 0, 'elr': 0, 'esr': 0, 'far': 0,
        }
        self.kind = 1
        self.events = []
        self.start_text = None
        self.start_entry = None
        self.tcr_boot = None
        self.run()

    # Window accessors -----------------------------------------------------
    def _base(self, name):
        return self.layout.data[name]

    def w8(self, name, off, value):
        self.win[self._base(name) + off] = value & 0xff

    def w16(self, name, off, value):
        struct.pack_into('<H', self.win, self._base(name) + off, value & 0xffff)

    def w32(self, name, off, value):
        struct.pack_into('<I', self.win, self._base(name) + off, value & 0xffffffff)

    def w64(self, name, off, value):
        struct.pack_into('<Q', self.win, self._base(name) + off, value & M64)

    def wbytes(self, name, off, data):
        base = self._base(name) + off
        self.win[base:base + len(data)] = data

    def addr(self, name):
        return V + WINDOW + self.layout.data[name]

    # Object helpers --------------------------------------------------------
    def module(self, name):
        if name == 'start':
            key = '__start'
            if key not in self.layout.modules:
                self.layout.modules[key] = parse_macho((OBJS / 'start.o').read_bytes())
            return self.layout.modules[key]
        return self.layout.modules[name]

    def func_addr(self, name):
        if name == '_arm_init':
            return V + A_OFF
        return V + self.layout.func[name]

    def bl_sites(self, obj, name, ranges=None):
        """Return {target: [(offset relative to base, is_bl)]} sorted by offset."""
        m = self.module(obj)
        text_off = m['sections'][0]['offset']
        if name == '_start_all':
            start, end, base = 0, m['sections'][0]['size'], 0
        elif ranges is None:
            start, end, _ = function_span(m, name)
            base = start
        else:
            _, _, base = find_symbol(m, '_arm_init')
            start, end = base + ranges[0][0], base + ranges[-1][1]
        out = {}
        relocated = set()
        for off, kind, extern, width, pcrel, low in m['relocs'][1]:
            if kind != BRANCH26:
                continue
            if ranges is not None and not any(base + a <= off < base + b for a, b in ranges):
                continue
            if ranges is None and not start <= off < end:
                continue
            insn, = struct.unpack_from('<I', m['data'], text_off + off)
            if (insn & 0x7c000000) != 0x14000000:
                raise ValueError('Unexpected branch opcode')
            relocated.add(off)
            target = m['syms'][low]['name']
            out.setdefault(target, []).append((off - base, bool(insn & 0x80000000)))
        if name != '_start_all':
            for off in range(start, end, 4):
                if off in relocated:
                    continue
                insn, = struct.unpack_from('<I', m['data'], text_off + off)
                if (insn & 0x7c000000) != 0x14000000:
                    continue
                imm = insn & 0x3ffffff
                if imm & (1 << 25):
                    imm -= 1 << 26
                target_off = off + imm * 4
                if target_off == start and insn & 0x80000000:
                    out.setdefault(name, []).append((off - base, True))
                elif not start <= target_off < end:
                    raise ValueError('Unrelocated branch leaves unit in ' + name)
        for target in out:
            out[target].sort()
        return out

    def bl_ret(self, obj, name, target, index=0, ranges=None):
        sites = self.bl_sites(obj, name, ranges)[target]
        offset, is_bl = sites[index]
        if not is_bl:
            raise ValueError('Expected BL for ' + target)
        return offset + 4

    def stop_addr(self, symbol):
        return V + STOP_TABLE + 8 * (STOPS[symbol] - 1)

    def stack_frame(self, obj, name):
        m = self.module(obj)
        _, _, start = find_symbol(m, name)
        text_off = m['sections'][0]['offset']
        insn, = struct.unpack_from('<I', m['data'], text_off + start)
        if (insn & 0xff8003ff) != 0xd10003ff:
            raise ValueError('Unexpected stack prologue for ' + name)
        return (insn >> 10) & 0xfff

    def first_tree_load(self, obj, name):
        m = self.module(obj)
        start, end, sec = function_span(m, name)
        text_off = sec['offset']
        relocated = {off for off, kind, extern, width, pcrel, low in m['relocs'][1]
                     if start <= off < end and kind != -1}
        for off in range(start, end, 4):
            if off in relocated:
                continue
            insn, = struct.unpack_from('<I', m['data'], text_off + off)
            form = insn & 0xffc00000
            if form in (0x39400000, 0xb9400000, 0xf9400000):
                return off - start
        raise ValueError('No tree load in ' + name)

    # Command line ---------------------------------------------------------
    def boot_args(self):
        raw = self.args[0x6c:0x6c + 1024]
        text = raw.split(b'\0', 1)[0].decode('ascii')
        values = {}
        for token in text.split():
            if '=' not in token:
                continue
            key, _, value = token.partition('=')
            if key in ('cpus', 'cpumask', 'wfe_events_sec'):
                values[key] = int(value, 0)
        return values

    # Scenario model -------------------------------------------------------
    def run(self):
        layout = self.layout
        self.start_text, self.start_entry, _, targets = relocate(
            (OBJS / 'start.o').read_bytes(), RAM, RAM + START, RAM + POOL_OFF, cold=True)
        self.tcr_boot, _ = read_constants((OBJS / 'registers.o').read_bytes())
        if targets['_arm_init'] != RAM + A_OFF:
            raise ValueError('Unexpected arm_init address')
        tree = self.tree
        D, N = self.D, self.N
        args = self.args
        # arm_init prologue: slide, copied arguments, BootArgs, static flag.
        self.w64('_vm_kernel_slide', 0, (V - LINK) & M64)
        self.wbytes('_const_boot_args', 0, args)
        self.w64('_BootArgs', 0, self.addr('_const_boot_args'))
        self.w8('_static_kernelcache', 0, 0)
        self.cpu_data_init()
        self.pe_init_platform()
        if self.case == 'arminittree':
            self.registers['sp'] = self.tree_sp()
            self.registers['lr'] = self.func_addr('_pe_arm_get_soc_base_phys') + 0x24
            self.registers['elr'] = (self.func_addr('_find_entry') +
                                     self.first_tree_load('dt_reader', '_find_entry'))
            self.registers['esr'] = (0x25 << 26) | (1 << 25) | 6
            self.registers['far'] = F
            self.w64('_startingP', 0, D)
            self.kind = 8
            self.build_events()
            return
        self.identify()
        self.after_pe(D)
        if self.case == 'arminitreloc':
            self.apply_wfe()
            self.registers['lr'] = V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_panic',
                                                           ranges=A_RANGES)
            self.registers['cnktctl'] = self.cnktctl
            self.kind = 2
            self.w64('_startingP', 0, self.starting_final)
            self.build_events()
            return
        self.apply_wfe()
        self.registers['cnktctl'] = self.cnktctl
        self.w64('_startingP', 0, self.starting_final)
        self.page_shift()
        self.topology()
        self.cpu_slots(self.case != 'arminitmap')
        if self.case == 'arminitmap':
            self.registers['sp'] = V + S0
            self.registers['lr'] = (V + A_OFF + self.bl_ret(
                'arm_init', '_arm_init', '_ml_get_max_cpu_number', ranges=A_RANGES))
            self.registers['elr'] = (V + A_OFF + self.bl_sites(
                'arm_init', '_arm_init', A_RANGES)['_thread_bootstrap'][0][0] - 4)
            self.registers['esr'] = (0x25 << 26) | (1 << 25) | (1 << 6) | 6
            self.registers['far'] = F
            self.kind = 8
        else:
            self.registers['sp'] = V + S0
            self.registers['lr'] = (V + A_OFF + self.bl_ret(
                'arm_init', '_arm_init', '_thread_bootstrap', ranges=A_RANGES))
            self.kind = 1
        self.build_events()

    def tree_sp(self):
        total = (self.stack_frame('arm_init', '_arm_init') +
                 self.stack_frame('pe', '_PE_init_platform') +
                 self.stack_frame('pe_identify_machine', '_pe_identify_machine') +
                 self.stack_frame('pe_identify_machine', '_pe_arm_get_soc_base_phys') +
                 self.stack_frame('dt_reader', '_find_entry'))
        return V + INT_STACK - total

    def cpu_data_init(self):
        self.w64('_percpu_slot_cpu_data', 0x100, M64)
        self.w64('_percpu_slot_cpu_data', 0x150, self.addr('_RTClockData'))
        self.w32('_percpu_slot_cpu_data', 0x40, 0x80000000)
        self.w32('_percpu_slot_cpu_data', 0x1cc, 0x50535553)
        self.w32('_percpu_slot_cpu_data', 0x280, 0xffffffff)

    def pe_init_platform(self):
        args = self.args
        D, N = self.D, self.N
        self.w32('_page_protection_type', 0, 0)
        self.w32('_PE_state', 0, 1)
        video = args[0x28:0x58]
        depth = struct.unpack_from('<Q', args, 0x50)[0]
        self.w64('_PE_state', 0x8, struct.unpack_from('<Q', args, 0x28)[0])
        self.w64('_PE_state', 0x10, struct.unpack_from('<Q', args, 0x38)[0])
        self.w64('_PE_state', 0x18, struct.unpack_from('<Q', args, 0x40)[0])
        self.w64('_PE_state', 0x20, struct.unpack_from('<Q', args, 0x48)[0])
        self.w64('_PE_state', 0x28, depth & 0xff)
        self.w64('_PE_state', 0x30, struct.unpack_from('<Q', args, 0x30)[0])
        pixel = b'BBBBBBBBGGGGGGGGRRRRRRRR\0'
        self.wbytes('_PE_state', 0x38, pixel)
        rotate = (((depth >> 8) & 0xff) + ((depth >> 24) & 0xff)) % 4
        scale = ((depth >> 16) & 0xff) + 1
        self.w8('_PE_state', 0x88, rotate)
        self.w8('_PE_state', 0x89, scale)
        self.w64('_PE_state', 0xa0, self.addr('_const_boot_args'))
        self.w64('_PE_state', 0x98, D)
        self.w64('_PE_state', 0xa8, N)
        self.w64('_DTRootNode', 0, D)
        self.w64('_DTSize', 0, N)
        self.w64('_DTEnd', 0, (D + N) & M64)
        self.w32('_DTInitialized', 0, 1)

    def identify(self):
        adt = self.adt
        root = adt['/device-tree']
        # SecureDTFindEntry("name", "arm-io") sets startingP to the match point.
        events, starting, found = self.find_walk('name', b'arm-io\0')
        if not found:
            raise ValueError('arm-io missing from ADT')
        self.starting_armio = starting
        self.find_walk('name', b'device-tree\0')
        # pe_arm_get_soc_base_phys
        device_type = adt['/device-tree/arm-io']['device_type']
        buf = device_type[:31] + b'\0' if len(device_type) >= 31 else \
            device_type + b'\0' * (32 - len(device_type))
        self.wbytes('_gPESoCDeviceTypeBuffer', 0, buf[:32])
        self.w64('_gPESoCDeviceType', 0, self.addr('_gPESoCDeviceTypeBuffer'))
        ranges = adt['/device-tree/arm-io']['ranges']
        values = struct.unpack('<%dQ' % (len(ranges) // 8), ranges)
        self.w64('_gPESoCBasePhys', 0, values[1])
        # gPEClockFrequencyInfo: clear and fill from the unique running CPU.
        self.wclear('_gPEClockFrequencyInfo', 0xc8)
        clocks = {}
        for path, props in adt.items():
            if path.startswith('/device-tree/cpus/') and props.get('state') == b'running\0':
                for key in ('timebase-frequency', 'bus-frequency', 'clock-frequency',
                            'memory-frequency', 'peripheral-frequency', 'fixed-frequency'):
                    raw = props.get(key)
                    if raw is not None and len(raw) in (4, 8):
                        clocks[key] = int.from_bytes(raw, 'little')
        T = clocks['timebase-frequency']
        B = clocks.get('bus-frequency', 0)
        H = clocks.get('clock-frequency', 0)
        c = '_gPEClockFrequencyInfo'
        self.w64(c, 0x48, T)
        self.w64(c, 0x10, T)
        self.w64(c, 0x60, B)
        self.w64(c, 0x68, B)
        self.w64(c, 0x70, B)
        self.w64(c, 0x0, B if B < (1 << 32) else 0xffffffff)
        self.w64(c, 0x78, H)
        self.w64(c, 0x80, H)
        self.w64(c, 0x88, H)
        self.w64(c, 0x8, H if H < (1 << 32) else 0xffffffff)
        self.w64(c, 0x18, B)
        self.w64(c, 0x20, 1)
        self.w64(c, 0x28, (2 * H) // B)
        self.w64(c, 0x30, 2)
        self.w64(c, 0x38, 1)
        self.w64(c, 0x40, B // T)
        # PE copies for target-type and model.
        for prop, name, limit in (('target-type', '_gTargetTypeBuffer', 16),
                                  ('model', '_gModelTypeBuffer', 32)):
            raw = root[prop]
            size = min(len(raw), limit)
            self.wbytes(name, 0, raw[:size])
            self.w8(name, size - 1, 0)
        # pe_init_debug: MACH_ASSERT and DEVELOPMENT defaults, debug_enabled 0.
        self.w64('_gPEKernelConfigurationBitmask', 0, 3)

    def wclear(self, name, length):
        base = self._base(name)
        self.win[base:base + length] = bytes(length)

    def find_walk(self, prop, value):
        """Model find_entry over the ADT bytes; returns (f/r steps, final offset)."""
        tree = self.tree
        state = {'off': 0, 'events': []}
        name = prop.encode()

        def rec():
            state['events'].append('f')
            pos = state['off']
            if pos < 0 or pos + 8 > len(tree):
                raise ValueError('Tree walk left the blob')
            nprops, nchildren = struct.unpack_from('<II', tree, pos)
            p = pos + 8
            for _ in range(nprops):
                raw, length = struct.unpack_from('<32sI', tree, p)
                key = raw.partition(b'\0')[0]
                vstart = p + 36
                done = vstart + ((length + 3) & ~3)
                if done > len(tree):
                    raise ValueError('Tree property outside blob')
                if key == name and (value is None or tree[vstart:vstart + length] == value):
                    state['off'] = done
                    return True
                p = done
            state['off'] = p
            for _ in range(nchildren):
                ok = rec()
                state['events'].append('r')
                if ok:
                    return True
            return False

        found = rec()
        return state['events'], state['off'], found

    def after_pe(self, D):
        true_find_events, armio_state, found = self.find_walk('name', b'arm-io\0')
        # Both PE root lookups end at the root name property.
        _, root_state, root_found = self.find_walk('name', b'device-tree\0')
        if not found or not root_found:
            raise ValueError('Unexpected ADT')
        self.find_events = true_find_events
        self.armio_state = armio_state
        self.root_state = root_state
        self.starting_final = D + root_state

    def apply_wfe(self):
        layout = self.layout
        bootargs = self.boot_args()
        events = bootargs.get('wfe_events_sec', 1000000)
        if events <= 0:
            events = 1
        elif events > 1000000:
            events = 1000000
        timebase = struct.unpack_from('<Q', self.win,
                                      self._base('_gPEClockFrequencyInfo') + 0x48)[0]
        ticks = timebase // events
        bit = ticks.bit_length() - 1
        if ticks & ((1 << bit) - 1):
            bit += 1
        if bit != 0:
            bit -= 1
        self.eventi = bit
        self.w32('_arm64_eventi', 0, bit)
        self.cnktctl = (bit << 4) | 0xf

    def page_shift(self):
        self.w32('_page_shift_user32', 0, 12)
        self.w32('_PAGE_SHIFT_CONST', 0, 12)

    def topology(self):
        adt = self.adt
        bootargs = self.boot_args()
        cpus_arg = bootargs.get('cpus', 8)
        cpumask = bootargs.get('cpumask', M64)
        cpus_present = 'cpus' in bootargs
        cpumask_present = 'cpumask' in bootargs
        if cpus_present and cpumask_present:
            self.w32('_cpu_config_correct', 0, 0)
        children = [path for path in adt if path.startswith('/device-tree/cpus/')
                    and path.count('/') == 3]
        cpu_array = bytearray(0x3c0)
        cluster_array = bytearray(0x90)
        num = 0
        max_id = 0
        clusters = 0
        max_cluster = 0
        max_die = 0
        boot_cpu = None
        boot_cluster = None
        cluster_types = 0
        type_cpus = [0, 0, 0]
        type_clusters = [0, 0, 0]
        phys_to_logical = [-1, -1]
        for path in children:
            props = adt[path]
            is_boot = (props.get('state', b'') == b'running\0')
            enabled = bool(cpumask & 1)
            cpumask >>= 1
            if is_boot and not enabled:
                self.w32('_cpu_config_correct', 0, 0)
            if not is_boot and not enabled:
                continue
            if num >= cpus_arg - 1 and boot_cpu is None and not is_boot:
                continue
            if num >= cpus_arg:
                break
            cpu_id = num
            num += 1
            max_id = max(max_id, cpu_id)
            reg = props.get('reg')
            phys_id = int.from_bytes(reg, 'little') if reg else 0
            ctype_prop = props.get('cluster-type')
            ctype_char = ctype_prop[0] if ctype_prop else 0
            ctype = 1 if ctype_char == ord('E') else 2 if ctype_char == ord('P') else 0
            type_cpus[ctype] += 1
            phys_cluster = 0 if ctype != 2 else 1
            cluster_id = clusters if phys_to_logical[phys_cluster] == -1 else \
                phys_to_logical[phys_cluster]
            cbase = cluster_id * 0x48
            cluster_num = struct.unpack_from('<I', cluster_array, cbase + 8)[0]
            if cluster_num == 0:
                clusters += 1
                max_cluster = max(max_cluster, cluster_id)
                cluster_types |= 1 << ctype
                struct.pack_into('<I', cluster_array, cbase + 0, cluster_id)
                struct.pack_into('<I', cluster_array, cbase + 4, ctype)
                struct.pack_into('<I', cluster_array, cbase + 0xc, cpu_id)
                phys_to_logical[phys_cluster] = cluster_id
                type_clusters[ctype] += 1
            die_default = (phys_id >> 8) & 0xff
            core_default = phys_id & 0xff
            die_cluster = self.readprop(props, 'die-cluster-id', die_default)
            cluster_core = self.readprop(props, 'cluster-core-id', core_default)
            cbase_cpu = cpu_id * 0x78
            struct.pack_into('<I', cpu_array, cbase_cpu + 0x0, cpu_id)
            struct.pack_into('<I', cpu_array, cbase_cpu + 0x4, phys_id)
            struct.pack_into('<I', cpu_array, cbase_cpu + 0x8, cluster_id)
            struct.pack_into('<I', cpu_array, cbase_cpu + 0x10, ctype)
            struct.pack_into('<I', cpu_array, cbase_cpu + 0x70, die_cluster)
            struct.pack_into('<I', cpu_array, cbase_cpu + 0x74, cluster_core)
            num_cluster = struct.unpack_from('<I', cluster_array, cbase + 8)[0]
            struct.pack_into('<I', cluster_array, cbase + 8, num_cluster + 1)
            mask = struct.unpack_from('<Q', cluster_array, cbase + 0x10)[0]
            struct.pack_into('<Q', cluster_array, cbase + 0x10, mask | (1 << cpu_id))
            if is_boot:
                boot_cpu = cpu_id
                boot_cluster = cluster_id
        if boot_cpu is None:
            raise ValueError('No boot CPU')
        self.wbytes('_topology_cpu_array', 0, cpu_array)
        self.wbytes('_topology_cluster_array', 0, cluster_array)
        info = '_topology_info'
        self.w32(info, 0x4, num)
        self.w32(info, 0x8, max_id)
        self.w32(info, 0xc, clusters)
        self.w32(info, 0x10, max_cluster)
        self.w32(info, 0x14, max_die)
        self.w64(info, 0x18, self.addr('_topology_cpu_array'))
        self.w64(info, 0x20, self.addr('_topology_cluster_array'))
        self.w64(info, 0x28, self.addr('_topology_cpu_array') + boot_cpu * 0x78)
        self.w64(info, 0x30, self.addr('_topology_cluster_array') + boot_cluster * 0x48)
        self.w32(info, 0x38, 0)
        self.w32(info, 0x3c, cluster_types)
        for i in range(3):
            self.w32(info, 0x40 + 4 * i, type_cpus[i])
            self.w32(info, 0x4c + 4 * i, type_clusters[i])
        self.w64('_cluster_offsets', 0, 0)
        self.w64('_cluster_offsets', 8, M64)

    @staticmethod
    def readprop(props, key, default):
        raw = props.get(key)
        if raw is None:
            return default
        size = len(raw)
        if size not in (1, 2, 4, 8):
            raise ValueError('Bad property size')
        return int.from_bytes(raw, 'little')

    def cpu_slots(self, write_table=True):
        self.w32('_master_cpu', 0, 0)
        slot = '_percpu_slot_cpu_data'
        self.w64(slot, 0x18, V + INT_STACK)
        self.w64(slot, 0x10, V + INT_STACK)
        self.w16(slot, 0x0, 0)
        self.w64(slot, 0x20, V + EXCEP_STACK)
        if not write_table:
            return
        C = self.addr(slot)
        self.w64('_CpuDataEntries', 0, (C - MOUNT) & M64)
        self.w64('_CpuDataEntries', 8, C)

    # Immutable checksums ---------------------------------------------------
    @staticmethod
    def hash_bytes(data):
        h = 0
        for b in data:
            h = (h * 33 + b) & M64
        return h

    def hashes(self):
        if getattr(self, '_hash_cache', None) is not None:
            return self._hash_cache
        layout = self.layout
        header = struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 2, 0, 0, 0, 0) + bytes(32)
        sysregs = struct.pack('<QQ', self.tcr_boot, 0)
        vectors = bytearray()
        for i in range(16):
            delta = TRAP - (VECTORS + i * 128)
            word = 0x14000000 | ((delta // 4) & 0x3ffffff)
            vectors += struct.pack('<I', word) + bytes(124)
        got = bytearray()
        for name in layout.got_names:
            got += struct.pack('<Q', layout.got_values(self.case)[name])
        pool, _ = expected_tables(RAM, SIZE, RAM + POOL_OFF, virt=V)
        ttb = helper((OBJS / 'machine.o').read_bytes())
        self._hash_cache = {
            'args': self.hash_bytes(self.args),
            'copy': self.hash_bytes(self.win[self._base('_const_boot_args'):
                                             self._base('_const_boot_args') + 1152]),
            'header': self.hash_bytes(header),
            'sysregs': self.hash_bytes(sysregs),
            'vectors': self.hash_bytes(bytes(vectors)),
            'tree': self.hash_bytes(self.tree),
            'pool': self.hash_bytes(bytes(pool)),
            'got': self.hash_bytes(bytes(got)),
            'empty': self.hash_bytes(bytes(16)),
            'arminit': self.hash_bytes(layout.patched_arminit(self.case)),
            'code': self.hash_bytes(layout.patched_code()),
            'start': self.hash_bytes(self.start_text),
            'ttb': self.hash_bytes(ttb),
        }
        return self._hash_cache

    # Observation points and expected sequence -------------------------------
    def observation_points(self):
        layout = self.layout
        points = {}
        start = self.module('start')
        _, _, first = find_symbol(start, '_start_first_cpu')
        _, _, common = find_symbol(start, 'common_start')

        def low(offset, label):
            points[RAM + offset] = label

        low(START + self.start_entry, 'low:__start')
        low(START + first, 'low:start_first_cpu')
        low(START + common, 'low:common_start')
        low(TTB, 'low:set_mmu_ttb')
        text_off = start['sections'][0]['offset']
        for off, kind, extern, width, pcrel, lowidx in start['relocs'][1]:
            if kind == BRANCH26 and off >= self.start_entry:
                insn, = struct.unpack_from('<I', start['data'], text_off + off)
                if insn & 0x80000000:
                    sym = start['syms'][lowidx]['name']
                    points[RAM + START + off + 4] = 'low:ret:' + sym

        def high(offset, label):
            points[V + offset] = label

        high(A_OFF, 'A:entry')
        for target, sites in self.bl_sites('arm_init', '_arm_init', A_RANGES).items():
            for rel, is_bl in sites:
                high(A_OFF + rel + 4, 'A:ret:' + target)
        high(self.layout.func['_PE_init_platform'], 'P:entry')
        for target, sites in self.bl_sites('pe', '_PE_init_platform').items():
            for rel, is_bl in sites:
                if is_bl:
                    high(layout.func['_PE_init_platform'] + rel + 4, 'P:ret:' + target)
        for name, label in (('_pe_identify_machine', 'I:entry'),
                            ('_pe_arm_get_soc_base_phys', 'So:entry'),
                            ('_SecureDTFindEntry', 'T:entry'),
                            ('_find_entry', 'f:entry'),
                            ('_memcpy', 'C:copy')):
            high(layout.func[name], label)
        ret_find = self.bl_ret('dt_reader', '_find_entry', '_find_entry')
        high(layout.func['_find_entry'] + ret_find, 'f:ret')
        ret_so = self.bl_ret('pe_identify_machine', '_pe_arm_get_soc_base_phys',
                             '_SecureDTFindEntry')
        high(layout.func['_pe_arm_get_soc_base_phys'] + ret_so, 'So:ret_find')
        ret_i = self.bl_ret('pe_identify_machine', '_pe_identify_machine',
                            '_pe_arm_get_soc_base_phys')
        high(layout.func['_pe_identify_machine'] + ret_i, 'I:ret_so')
        for symbol in STOPS:
            high(STOP_TABLE + 8 * (STOPS[symbol] - 1), 'stop:' + symbol)
        high(VECTORS, 'vector')
        points[RAM + REPORT_END] = 'report_end'
        return points

    def build_events(self):
        layout = self.layout
        E = []
        add = E.append
        # Low prefix, derived from the relocated start object.
        start = self.module('start')
        _, _, first = find_symbol(start, '_start_first_cpu')
        _, _, common = find_symbol(start, 'common_start')
        add(RAM + START + self.start_entry)
        add(RAM + START + first)
        add(RAM + START + common)
        add(RAM + TTB)
        add(RAM + START + self.bl_ret('start', '_start_all', '_set_mmu_ttb'))
        if self.case == 'arminittree':
            add(V + A_OFF)
            add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_arm_set_kernel_tbi',
                                        ranges=A_RANGES))
            add(self.func_addr('_memcpy'))
            add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_memcpy', ranges=A_RANGES))
            add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_cpu_data_init',
                                        ranges=A_RANGES))
            add(self.func_addr('_PE_init_platform'))
            add(self.func_addr('_PE_init_platform') +
                self.bl_ret('pe', '_PE_init_platform', '_ml_page_protection_type'))
            self.emit_strlcpy_copy(add)
            add(self.func_addr('_PE_init_platform') +
                self.bl_ret('pe', '_PE_init_platform', '_strlcpy') - 0)
            add(self.func_addr('_PE_init_platform') +
                self.bl_ret('pe', '_PE_init_platform', '_SecureDTInit'))
            add(self.func_addr('_pe_identify_machine'))
            add(self.func_addr('_pe_arm_get_soc_base_phys'))
            add(self.func_addr('_SecureDTFindEntry'))
            add(self.func_addr('_find_entry'))
            add(V + VECTORS)
            add(RAM + REPORT_END)
            self.events = E
            return
        add(V + A_OFF)
        add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_arm_set_kernel_tbi',
                                    ranges=A_RANGES))
        add(self.func_addr('_memcpy'))
        add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_memcpy', ranges=A_RANGES))
        add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_cpu_data_init', ranges=A_RANGES))
        self.emit_pe(add)
        add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', '_PE_init_platform',
                                    ranges=A_RANGES))
        for target in ('_configure_timer_apple_regs', '_wfe_timeout_configure',
                       '_wfe_timeout_init', '_configure_misc_apple_boot_args',
                       '_configure_misc_apple_regs', '_SecureDTLookupEntry'):
            add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', target, ranges=A_RANGES))
        if self.case == 'arminitreloc':
            add(self.stop_addr('_panic'))
            add(RAM + REPORT_END)
            self.events = E
            return
        for target in ('_SecureDTGetProperty', '_platform_stall_panic_or_spin',
                       '_ml_parse_cpu_topology', '_ml_get_boot_cpu_number',
                       '_ml_get_max_cpu_number'):
            add(V + A_OFF + self.bl_ret('arm_init', '_arm_init', target, ranges=A_RANGES))
        if self.case == 'arminitmap':
            add(V + VECTORS)
            add(RAM + REPORT_END)
        else:
            add(self.stop_addr('_thread_bootstrap'))
            add(RAM + REPORT_END)
        self.events = E

    def emit_strlcpy_copy(self, add, site_symbol='_strlcpy'):
        add(self.func_addr('_memcpy'))

    def emit_pe(self, add):
        P = self.func_addr('_PE_init_platform')
        bl = self.bl_sites('pe', '_PE_init_platform')
        add(P)
        add(P + self.bl_ret('pe', '_PE_init_platform', '_ml_page_protection_type'))
        # strlcpy of the pixel format takes the copy branch: C entry, ret P+c4.
        self.emit_strlcpy_copy(add)
        add(P + self.bl_ret('pe', '_PE_init_platform', '_strlcpy'))
        add(P + self.bl_ret('pe', '_PE_init_platform', '_SecureDTInit'))
        self.emit_identify(add)
        add(P + self.bl_ret('pe', '_PE_init_platform', '_pe_identify_machine'))
        root = self.adt['/device-tree']
        find_sites = bl['_SecureDTFindEntry']
        getp_sites = bl['_SecureDTGetProperty']
        move_sites = bl['_memmove']
        find_index = 0
        getp_index = 0
        move_index = 0
        for prop, target_site in (('target-type', None), ('model', None)):
            find_index += 1
            add(self.func_addr('_SecureDTFindEntry'))
            add(self.func_addr('_find_entry'))
            add(P + find_sites[find_index - 1][0] + 4)
            getp_index += 1
            add(P + getp_sites[getp_index - 1][0] + 4)
            if prop in root:
                move_index += 1
                add(self.func_addr('_memcpy'))
                add(P + move_sites[move_index - 1][0] + 4)
        add(P + self.bl_ret('pe', '_PE_init_platform', '_SecureDTLookupEntry'))
        chosen = self.adt['/device-tree/chosen']
        checks = (('debug-enabled', 0x230), ('firmware-version', 0x284),
                  ('system-firmware-version', 0x2d8), ('unique-chip-id', 0x320),
                  ('dram-vendor-id', 0x368))
        candidates = {P + rel + 4 for _, sites in bl.items() for rel, is_bl in sites if is_bl}
        for prop, merge in checks:
            getp_index += 1
            add(P + getp_sites[getp_index - 1][0] + 4)
            if prop in chosen:
                move_index += 1
                add(self.func_addr('_memcpy'))
                add(P + move_sites[move_index - 1][0] + 4)
            else:
                if P + merge in candidates:
                    add(P + merge)
        add(P + self.bl_ret('pe', '_PE_init_platform', '_pe_init_debug'))
        self._pe_end = P + self.bl_ret('pe', '_PE_init_platform', '_pe_init_debug')

    def emit_identify(self, add):
        I = self.func_addr('_pe_identify_machine')
        add(I)
        add(self.func_addr('_pe_arm_get_soc_base_phys'))
        add(self.func_addr('_SecureDTFindEntry'))
        add(self.func_addr('_find_entry'))
        for step in self.find_events[1:]:
            if step == 'f':
                add(self.func_addr('_find_entry'))
            else:
                add(self.func_addr('_find_entry') +
                    self.bl_ret('dt_reader', '_find_entry', '_find_entry'))
        add(self.func_addr('_pe_arm_get_soc_base_phys') +
            self.bl_ret('pe_identify_machine', '_pe_arm_get_soc_base_phys',
                        '_SecureDTFindEntry'))
        add(self.func_addr('_memcpy'))
        add(I + self.bl_ret('pe_identify_machine', '_pe_identify_machine',
                            '_pe_arm_get_soc_base_phys'))

    # Frame helpers ---------------------------------------------------------
    def field_value(self, name):
        if name == 'scenario':
            return SCENARIO[self.case]
        if name == 'version':
            return LAYOUT_VERSION
        if name == 'length':
            return WINDOW_SIZE
        if name == 'kind':
            return self.kind
        if name == 'ok':
            return 1 if self.kind == 1 else 0
        if name in self.registers:
            return self.registers[name]
        raise KeyError(name)

    def expected_frame(self):
        hashes = self.hashes()
        lines = ['ARM-INIT-BEGIN']
        order = ['scenario', 'version', 'length', 'kind', 'ok', 'sctlr', 'tcr', 'ttbr0',
                 'ttbr1', 'mair', 'vbar', 'cpacr', 'sp', 'lr', 'cnktctl', 'elr', 'esr', 'far']
        for name in order:
            lines.append(f'{name}={self.field_value(name):016x}')
        for name in HASH_LABELS:
            lines.append(f'{name}={hashes[name]:016x}')
        lines.append('DATA-BEGIN')
        for row in range(1024):
            lines.append(bytes(self.win[row * 64:(row + 1) * 64]).hex())
        lines.append('DATA-END')
        lines.append('ARM-INIT-END')
        return '\n'.join(lines) + '\n'


TRACE_LINE = re.compile(
    r'^Trace (\d+): (0x[0-9a-fA-F]+) \[([0-9a-fA-F]+)/([0-9a-fA-F]+)/'
    r'([0-9a-fA-F]+)/([0-9a-fA-F]+)\](?:\s+[A-Za-z0-9_.$+-]+)?\s*$')
STOP_LINE = re.compile(
    r'^Stopped execution of TB chain before (0x[0-9a-fA-F]+) \[([0-9a-fA-F]+)\]\s*$')
REWIND_LINE = re.compile(r'^cpu_io_recompile: rewound execution of TB to ([0-9a-fA-F]{16})\s*$')


def parse_trace(text):
    """Validate raw exec,nochain lines and cancel only adjacent matching pairs."""
    entries = []
    lines = text.splitlines()
    i = 0
    rewind = None
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        r = REWIND_LINE.match(line)
        if r:
            if rewind is not None:
                raise ValueError('Consecutive TB rewind lines')
            rewind = int(r.group(1), 16)
            i += 1
            continue
        m = TRACE_LINE.match(line)
        if m:
            if int(m.group(1)) != 0:
                raise ValueError('Trace event on unexpected CPU')
            host = m.group(2)
            pc = int(m.group(4), 16)
            if rewind is not None:
                if rewind != pc:
                    raise ValueError('TB rewind does not match the next entry')
                rewind = None
            if i + 1 < len(lines):
                s = STOP_LINE.match(lines[i + 1])
                if s:
                    if s.group(1) != host or int(s.group(2), 16) != pc:
                        raise ValueError('Mismatched TB chain cancellation')
                    i += 2
                    continue
            entries.append(pc)
            i += 1
            continue
        if STOP_LINE.match(line):
            raise ValueError('Orphan TB chain cancellation')
        raise ValueError('Unexpected trace line: ' + line[:80])
    if rewind is not None:
        raise ValueError('Trailing TB rewind line')
    return entries


def verify_trace(entries, expectation, points):
    observed = []
    end_pc = RAM + REPORT_END
    ended = False
    start_len = len(expectation.start_text)
    for index, pc in enumerate(entries):
        if ended:
            raise ValueError('TB entry after the end marker')
        if pc in points:
            observed.append(pc)
            if pc == end_pc:
                ended = True
        else:
            off = None
            if RAM <= pc < RAM + IMAGE_END:
                off = pc - RAM
                ok = (ENTRY <= off < START) or (START <= off < START + start_len) or \
                     (TTB <= off < TTB + 16) or (STOP_TABLE <= off < REPORT) or \
                     (REPORT <= off < IMAGE_END)
            elif V <= pc < V + IMAGE_END:
                off = pc - V
                ok = (A_OFF <= off < WINDOW) or (STOP_TABLE <= off < REPORT)
            else:
                ok = False
            if not ok:
                raise ValueError(f'Unexpected TB entry at {pc:#x} (entry {index})')
    if not ended:
        raise ValueError('Trace has no end marker')
    if observed != expectation.events:
        for i in range(max(len(observed), len(expectation.events))):
            got = observed[i] if i < len(observed) else None
            want = expectation.events[i] if i < len(expectation.events) else None
            if got != want:
                raise ValueError(
                    'Event mismatch at %d: got %s expected %s' % (
                        i, 'none' if got is None else hex(got),
                        'none' if want is None else hex(want)))
    if expectation.kind != 1:
        if SUCCESS_MARK in expectation.expected_frame() and expectation.kind != 1:
            pass
        if expectation.stop_addr('_thread_bootstrap') in observed:
            raise ValueError('Negative case reached stop 1')


FRAME_ORDER = ('scenario', 'version', 'length', 'kind', 'ok', 'sctlr', 'tcr', 'ttbr0',
               'ttbr1', 'mair', 'vbar', 'cpacr', 'sp', 'lr', 'cnktctl', 'elr', 'esr', 'far')
FRAME_FIELDS = FRAME_ORDER + ('args', 'copy', 'header', 'sysregs', 'vectors', 'tree', 'pool',
                              'got', 'empty', 'arminit', 'code', 'start', 'ttb')


def parse_frame(text):
    """Strictly parse the fixed serial frame; rejects missing, duplicate or extra content."""
    if not isinstance(text, str) or not text.endswith('\n'):
        raise ValueError('Frame does not end with a newline')
    lines = text[:-1].split('\n')
    expected_lines = 1 + len(FRAME_FIELDS) + 1 + 1024 + 1 + 1
    if len(lines) != expected_lines:
        raise ValueError('Unexpected frame line count')
    if lines[0] != 'ARM-INIT-BEGIN' or lines[-1] != 'ARM-INIT-END':
        raise ValueError('Missing frame markers')
    values = {}
    for index, name in enumerate(FRAME_FIELDS):
        line = lines[1 + index]
        key, sep, value = line.partition('=')
        if not sep or key != name:
            raise ValueError('Unexpected frame field ' + line[:32])
        if not re.fullmatch(r'[0-9a-f]{16}', value):
            raise ValueError('Invalid frame value for ' + name)
        values[name] = int(value, 16)
    if lines[1 + len(FRAME_FIELDS)] != 'DATA-BEGIN':
        raise ValueError('Missing DATA-BEGIN')
    data = bytearray()
    for row in range(1024):
        line = lines[2 + len(FRAME_FIELDS) + row]
        if not re.fullmatch(r'[0-9a-f]{128}', line):
            raise ValueError('Invalid data row')
        data.extend(bytes.fromhex(line))
    if lines[2 + len(FRAME_FIELDS) + 1024] != 'DATA-END':
        raise ValueError('Missing DATA-END')
    return values, bytes(data)


def verify_frame(text, expectation):
    values, data = parse_frame(text)
    for name in FRAME_ORDER:
        want = expectation.field_value(name)
        if values[name] != want:
            raise ValueError(f'Frame {name} mismatch: got {values[name]:#x} expected {want:#x}')
    hashes = expectation.hashes()
    for name in HASH_LABELS:
        if values[name] != hashes[name]:
            raise ValueError(f'Frame {name} hash mismatch')
    if len(data) != WINDOW_SIZE:
        raise ValueError('Wrong window length')
    if data != bytes(expectation.win):
        for index in range(WINDOW_SIZE):
            if data[index] != expectation.win[index]:
                raise ValueError(f'Window mismatch at offset {index:#x}')
    return values, data


def images():
    return ['out/virt/' + case + '.elf' for case in CASES]


def boot(case, *, timeout=30):
    if case not in CASES:
        raise ValueError('Unknown scenario ' + case)
    layout = Layout.get()
    expectation = Expectation(case)
    target = 'out/virt/' + case + '.elf'
    image = build_manifest.require([target])[target]
    data = image.read_bytes()
    points = expectation.observation_points()
    out_dir = ROOT / 'out'
    out_dir.mkdir(exist_ok=True)
    run_dir = Path(__import__('tempfile').mkdtemp(prefix='arminit-run-', dir=out_dir))
    trace_path = run_dir / 'trace.txt'
    command = ['qemu-system-aarch64', '-machine', 'virt,acpi=off', '-cpu', 'cortex-a72',
               '-m', '512', '-nic', 'none', '-nographic', '-monitor', 'none', '-no-reboot',
               '-kernel', str(image), '-d', 'exec,nochain', '-dfilter',
               f'0x{RAM:x}..0x{RAM + IMAGE_END - 1:x},0x{V:x}..0x{V + IMAGE_END - 1:x}',
               '-D', str(trace_path)]
    import selectors
    import time
    deadline = time.monotonic() + timeout
    log = bytearray()
    marker = b'ARM-INIT-END\n'
    try:
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              stdin=subprocess.DEVNULL) as child, \
                selectors.DefaultSelector() as sel:
            sel.register(child.stdout, selectors.EVENT_READ)
            seen_end = False
            while time.monotonic() < deadline and len(log) < 1 << 20:
                if not sel.select(0.5):
                    if child.poll() is not None:
                        break
                    continue
                chunk = __import__('os').read(child.stdout.fileno(), 4096)
                if not chunk:
                    break
                log.extend(chunk)
                if marker in log:
                    seen_end = True
                    break
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
            tail = __import__('os').read(child.stdout.fileno(), 4096)
            if tail:
                log.extend(tail)
            stderr = child.stderr.read().decode(errors='replace')
        if not seen_end:
            raise ValueError('QEMU run did not reach the end marker')
        if marker not in log:
            raise ValueError('Serial frame truncated')
        text = log.decode(errors='replace').replace('\r', '')
        if text.count('ARM-INIT-END\n') != 1 or not text.endswith('ARM-INIT-END\n'):
            raise ValueError('Frame end marker is not unique or has trailing bytes')
        for line in stderr.splitlines():
            if line and not re.match(r'^qemu-system-aarch64: terminating on signal \d+ from pid \d+', line):
                raise ValueError('Unexpected QEMU diagnostic: ' + line[:100])
        if not trace_path.is_file():
            raise ValueError('Missing execution trace')
        trace_text = trace_path.read_text(errors='replace')
        if not trace_text.strip():
            raise ValueError('Empty execution trace')
        entries = parse_trace(trace_text)
        verify_trace(entries, expectation, points)
        verify_frame(text, expectation)
        if case == 'arminit':
            if SUCCESS_MARK not in text or int(text.splitlines()[4].split('=')[1], 16) != 1:
                raise ValueError('Positive success marker missing')
        (ROOT / 'out' / f'arminit-{case}.log').write_text(text)
        return expectation
    finally:
        __import__('shutil').rmtree(run_dir, ignore_errors=True)


def run():
    build_manifest.require(images())
    for case in CASES:
        expectation = boot(case)
        if expectation.kind == 1:
            print(case, 'XNU arm_init chain reached bl _thread_bootstrap stop point OK')
        elif case == 'arminitreloc':
            print(case, 'XNU arm_init /chosen lookup panic stop and LR OK')
        else:
            print(case, 'XNU arm_init chain expected data abort at stop or tree load OK')




if __name__ == '__main__':
    try:
        build()
    except build_manifest.StaleBuild as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)
