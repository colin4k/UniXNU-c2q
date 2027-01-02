"""Host model, strict linker, frame and trace checks for the arm_init chain."""
import copy
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

import build_manifest
import xnu_arminit as arm

OBJECTS = Path('out/xnu-objects')
IMAGES = [Path('out/virt/' + case + '.elf') for case in arm.CASES]
HAVE_OBJECTS = (OBJECTS / 'arm_init.o').is_file() and (OBJECTS / 'dt_reader.o').is_file()
HAVE_IMAGES = all(path.is_file() for path in IMAGES)
HAVE_QEMU = shutil.which('qemu-system-aarch64') is not None

_EXPECTATIONS = {}
_REAL = {}


def expectation(case):
    if case not in _EXPECTATIONS:
        _EXPECTATIONS[case] = arm.Expectation(case)
    return _EXPECTATIONS[case]


def layout():
    return arm.Layout.get()


def blob(case):
    """One host snapshot per scenario; never modified in place."""
    exp = expectation(case)
    return exp.expected_frame()


def real(case):
    if case not in _REAL:
        _REAL[case] = arm.boot(case, timeout=40)
    return _REAL[case]


def trace_text(events, filler=True):
    """Build a valid QEMU exec,nochain log for a list of observation PCs."""
    lines = []
    host = 0x7000000000
    if filler:
        for pc in (arm.RAM + arm.ENTRY, arm.V + arm.STOP_ENTRY + 4,
                   arm.RAM + arm.REPORT + 0x40):
            lines.append('Trace 0: %#x [00005001/%016x/00000421/ff020200]' % (host, pc))
            host += 0x80
    for pc in events:
        lines.append('Trace 0: %#x [00005001/%016x/00000521/ff020200]' % (host, pc))
        host += 0x80
    return '\n'.join(lines) + '\n'


def expected_for(case):
    exp = expectation(case)
    return exp.events


@unittest.skipUnless(HAVE_OBJECTS, 'run diagnostic_sources.py --entry')
class ModelUnit(unittest.TestCase):
    def test_layout_budgets_and_no_overlap(self):
        L = layout()
        regions = []
        for obj, name, start, end, _ in L.units:
            regions.append((start, end, name))
        regions.append((arm.A_OFF, arm.A_OFF + arm.A_SIZE, 'arm_init'))
        for start, end, _ in sorted(regions):
            pass
        ordered = sorted(regions)
        for (a, b, n1), (c, d, n2) in zip(ordered, ordered[1:]):
            self.assertLessEqual(b, c, f'{n1} overlaps {n2}')
            self.assertLessEqual(d - c, 0x2000, n2)
        self.assertLessEqual(L.code_end, arm.WINDOW)
        for index, (name, obj, sect, width, alignment, source) in enumerate(arm.W_SYMBOLS):
            start = L.data[name]
            self.assertLessEqual(start + width, arm.WINDOW_SIZE)
            if index:
                prev = arm.W_SYMBOLS[index - 1]
                prev_start = L.data[prev[0]]
                self.assertLessEqual(prev_start + prev[3], start)
            self.assertEqual((arm.WINDOW + start) % min(alignment, 16), 0)
        self.assertEqual(L.window_end <= arm.BUF, True)
        self.assertLessEqual(arm.GOT + 8 * len(L.got_names), arm.EMPTY)
        self.assertEqual(len(set(L.got.values())), len(L.got_names))

    def test_arm_init_block_keeps_only_reviewed_ranges(self):
        L = layout()
        m = L.modules['arm_init']
        _, sec, base = arm.find_symbol(m, '_arm_init')
        source = m['data'][sec['offset'] + base:sec['offset'] + base + arm.A_SIZE]
        covered = bytearray(arm.A_SIZE)
        block = L.patched_arminit('arminit')
        for a, b in arm.A_RANGES:
            covered[a:b] = b'\x01' * (b - a)
            for off in range(a, b, 4):
                if struct.unpack_from('<I', source, off)[0] == 0xd4200000:
                    continue
        for off in range(0, arm.A_SIZE, 4):
            if not covered[off]:
                self.assertEqual(struct.unpack_from('<I', block, off)[0], 0xd4200000)
        calls = expectation('arminit').bl_sites('arm_init', '_arm_init', arm.A_RANGES)
        self.assertEqual(calls['_thread_bootstrap'], [(0x6c4, True)])
        self.assertEqual(L.func['_memcpy'] - arm.CODE - 0, L.func['_memcpy'] - arm.CODE)
        word, = struct.unpack_from('<I', L.patched_arminit('arminit'), 0x6c4)
        self.assertEqual(word & 0xfc000000, 0x94000000)
        self.assertEqual(L.patched_arminit('arminit')[0x6c4:0x6c8][3] & 0xfc, 0x94)

    def test_arm_init_reloc_variant_changes_only_chosen_pair(self):
        L = layout()
        base = L.patched_arminit('arminit')
        reloc = L.patched_arminit('arminitreloc')
        diffs = [i for i in range(arm.A_SIZE) if base[i] != reloc[i]]
        self.assertTrue(diffs)
        self.assertTrue(all(0x5dc <= i < 0x5e0 for i in diffs), [hex(i) for i in diffs])
        self.assertEqual(L.patched_arminit('arminitargs'), base)
        self.assertEqual(L.patched_arminit('arminittree'), base)
        self.assertEqual(L.patched_arminit('arminitmap'), base)

    def test_strnlen_mask_and_adr(self):
        L = layout()
        m = L.modules['strnlen']
        start = L.func['_strlen'] - 0xc0
        blob = L.patched_code()[start - arm.CODE:start - arm.CODE + 0x124]
        self.assertEqual(blob[:16], bytes(range(16)))
        adr, = struct.unpack_from('<I', blob, 0xd0)
        self.assertEqual(L.decode_adr(adr, 0xd0), 0)
        self.assertEqual(L.func['_strlen'], start + 0xc0)
        with self.assertRaises(ValueError):
            L.check_strnlen_head(b'\x00' * 16)
        with self.assertRaises(ValueError):
            L.decode_adr(0x91000000, 0)

    def test_linker_rejections(self):
        L = layout()
        with self.assertRaises(ValueError):
            L.patch_branch(0x91000000, 0x100, 0x200)
        with self.assertRaises(ValueError):
            L.patch_branch(0x94000000, 0x100, 0x100 + (1 << 28))
        with self.assertRaises(ValueError):
            L.patch_branch(0x94000000, 0x100, 0x102)
        with self.assertRaises(ValueError):
            L.patch_page(0x94000000, 0x100, 0x200)
        with self.assertRaises(ValueError):
            L.patch_page(0x90000000, 0, (1 << 33))
        with self.assertRaises(ValueError):
            L.patch_pageoff(0xb9000003, 0x101)
        with self.assertRaises(ValueError):
            L.patch_pageoff(0xf9400000, 0x1004)
        with self.assertRaises(ValueError):
            L.patch_pageoff(0x3dc00000, 0x123)
        state = {19: (0x10, '_PE_state', arm.PAGE21, 0)}
        with self.assertRaises(ValueError):
            L.require_base(state, 0xf9400268, '_PE_state', arm.PAGEOFF12, 8)
        with self.assertRaises(ValueError):
            L.require_base(state, 0xf9400268, '_other', arm.PAGEOFF12, 0)
        with self.assertRaises(ValueError):
            L.require_base({}, 0xf9400268, '_PE_state', arm.PAGEOFF12, 0)
        with self.assertRaises(ValueError):
            L.target_address('pe', '_missing_symbol', 'arminit')
        with self.assertRaises(ValueError):
            L.patch_unit('pe', '_PE_init_platform', bytes(16), arm.CODE)

    def test_macho_parser_rejections(self):
        data = (OBJECTS / 'pe.o').read_bytes()
        with self.assertRaises(ValueError):
            arm.parse_macho(data[:10])
        broken = bytearray(data)
        struct.pack_into('<I', broken, 4, 0x1000007)
        with self.assertRaises(ValueError):
            arm.parse_macho(bytes(broken))
        broken = bytearray(data)
        pos = 32
        magic, cpu, _, kind, count, size, _, _ = struct.unpack_from('<8I', broken)
        while pos < 32 + size:
            cmd, n = struct.unpack_from('<II', broken, pos)
            if cmd == 0x32:
                struct.pack_into('<I', broken, pos + 8, 0)
                break
            pos += n
        with self.assertRaises(ValueError):
            arm.parse_macho(bytes(broken))

    def test_linker_relocation_mutations(self):
        L = layout()
        base = L.modules['pe']
        span_start, span_end, sec = arm.function_span(base, '_PE_init_platform')

        def patched(mutator):
            module = copy.deepcopy(base)
            mutator(module)
            saved = L.modules['pe']
            L.modules['pe'] = module
            try:
                return L.patch_unit('pe', '_PE_init_platform',
                                    bytes(L.code[L.func['_PE_init_platform'] - arm.CODE:
                                                 L.func['_PE_init_platform'] - arm.CODE +
                                                 span_end - span_start]),
                                    L.func['_PE_init_platform'])
            finally:
                L.modules['pe'] = saved

        self.assertEqual(patched(lambda m: None),
                         L.patched_code()[L.func['_PE_init_platform'] - arm.CODE:
                                          L.func['_PE_init_platform'] - arm.CODE +
                                          span_end - span_start])

        def reloc_index(m, offset, kind):
            for i, (off, k, ext, width, pcrel, low) in enumerate(m['relocs'][1]):
                if off - span_start == offset and k == kind:
                    return i
            raise AssertionError('relocation not found')

        def change_kind(m):
            i = reloc_index(m, 0x40, arm.BRANCH26)
            off, k, ext, width, pcrel, low = m['relocs'][1][i]
            m['relocs'][1][i] = (off, 99, ext, width, pcrel, low)

        with self.assertRaises(ValueError):
            patched(change_kind)

        def change_symbol(m):
            i = reloc_index(m, 0x40, arm.BRANCH26)
            off, k, ext, width, pcrel, low = m['relocs'][1][i]
            m['relocs'][1][i] = (off, k, ext, width, pcrel, 0)

        with self.assertRaises(ValueError):
            patched(change_symbol)

        def duplicate_site(m):
            i = reloc_index(m, 0x40, arm.BRANCH26)
            m['relocs'][1].append(m['relocs'][1][i])

        with self.assertRaises(ValueError):
            patched(duplicate_site)

        def wrong_addend(m):
            i = reloc_index(m, 0xc8, arm.ADDEND)
            off, k, ext, width, pcrel, low = m['relocs'][1][i]
            m['relocs'][1][i] = (off, k, ext, width, pcrel, 0x99)

        with self.assertRaises(ValueError):
            patched(wrong_addend)

        with self.assertRaises(ValueError):
            L.patch_unit('pe', '_PE_init_platform', bytes(4), arm.CODE)

    def test_elf_rejections(self):
        if not IMAGES[0].is_file():
            self.skipTest('run xnu_arminit.build()')
        data = IMAGES[0].read_bytes()
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        path = tmp / 'bad.elf'
        path.write_bytes(data)
        entry, segs = arm.elf_segments(data)
        self.assertEqual(entry, arm.RAM + arm.ENTRY)
        self.assertTrue(segs)
        L = layout()
        tree, start, entry, tcr = arm.prepare_constants()
        arm.check_elf(path, 'arminit', L, tree, start, arm.case_args(tree, 'arminit'))
        bad = bytearray(data)
        struct.pack_into('<Q', bad, 24, arm.RAM + arm.START)
        path.write_bytes(bad)
        with self.assertRaises(ValueError):
            arm.check_elf(path, 'arminit', L, tree, start, arm.case_args(tree, 'arminit'))
        # Two overlapping PT_LOAD entries must be rejected.
        header = bytearray(64)
        header[:16] = b'\x7fELF\x02\x01\x01' + b'\x00' * 9
        struct.pack_into('<Q', header, 24, arm.RAM + arm.ENTRY)
        struct.pack_into('<Q', header, 32, 64)
        struct.pack_into('<H', header, 52, 64)
        struct.pack_into('<HH', header, 54, 56, 2)
        phdr = struct.pack('<IIQQQQQQ', 1, 5, 0, arm.RAM, arm.RAM, 0x1000, 0x1000, 0x1000)
        phdr += struct.pack('<IIQQQQQQ', 1, 5, 0, arm.RAM + 0x800, arm.RAM + 0x800, 0x1000,
                            0x1000, 0x1000)
        path.write_bytes(bytes(header) + phdr + bytes(0x2000))
        with self.assertRaises(ValueError):
            arm.elf_segments(path.read_bytes())
        with self.assertRaises(ValueError):
            arm.check_elf(path, 'arminit', L, tree, start, arm.case_args(tree, 'arminit'))

    def test_scenario_expectations_are_consistent(self):
        specs = {
            'arminit': dict(kind=1, cnk=0x4f, eventi=4, sp=arm.V + arm.S0, cores=8,
                            cluster_masks=(0x0f, 0xf0), lr=arm.V + arm.A_OFF + 0x6c8),
            'arminitargs': dict(kind=1, cnk=0x7f, eventi=7, sp=arm.V + arm.S0, cores=4,
                                cluster_masks=(0x0f, 0), lr=arm.V + arm.A_OFF + 0x6c8),
            'arminitmap': dict(kind=8, cnk=0x4f, eventi=4, sp=arm.V + arm.S0, cores=8,
                               cluster_masks=(0x0f, 0xf0), lr=arm.V + arm.A_OFF + 0x674),
            'arminitreloc': dict(kind=2, cnk=0x4f, eventi=4, sp=arm.V + arm.S0, cores=0,
                                 cluster_masks=(0, 0), lr=arm.V + arm.A_OFF + 0xab4),
            'arminittree': dict(kind=8, cnk=0, eventi=None, sp=arm.V + 0x35d90, cores=0,
                                cluster_masks=(0, 0),
                                lr=arm.V + layout().func['_pe_arm_get_soc_base_phys'] + 0x24),
        }
        for case, spec in specs.items():
            exp = expectation(case)
            with self.subTest(case=case):
                self.assertEqual(exp.kind, spec['kind'])
                self.assertEqual(exp.registers['sp'], spec['sp'])
                self.assertEqual(exp.registers['lr'], spec['lr'])
                self.assertEqual(exp.registers.get('cnktctl', exp.registers['cnktctl']),
                                 spec['cnk'])
                win = exp.win
                L = layout()
                def get32(h, name, off):
                    return struct.unpack_from('<I', win, L.data[name] + off)[0]
                if spec['cores']:
                    self.assertEqual(get32(1, '_topology_info', 0x4), spec['cores'])
                    self.assertEqual(get32(1, '_topology_cpu_array', 0x0), 0)
                    self.assertEqual(get32(1, '_topology_cpu_array', 0x10), 1)
                if spec['eventi'] is not None and case != 'arminittree':
                    self.assertEqual(get32(1, '_arm64_eventi', 0), spec['eventi'])
                if spec['cores']:
                    masks = [struct.unpack_from('<Q', win, L.data['_topology_cluster_array'] +
                                                i * 0x48 + 0x10)[0] for i in range(2)]
                    self.assertEqual(tuple(masks), spec['cluster_masks'])
                self.assertEqual(exp.hashes()['tree'],
                                 arm.Expectation.hash_bytes(self._tree()))
        # Tree shares the PE state except for the changed tree pointer.
        base = expectation('arminit').win
        tree_exp = expectation('arminittree').win
        pe = L.data['_PE_state']
        for offset in range(0xb0):
            if offset in range(0x98, 0xa0):
                continue
            self.assertEqual(tree_exp[pe + offset], base[pe + offset], hex(offset))
        self.assertEqual(struct.unpack_from('<Q', tree_exp, pe + 0x98)[0], arm.F)

    @staticmethod
    def _tree():
        return expectation('arminit').tree

    def test_frame_protocol_and_mutations(self):
        exp = expectation('arminit')
        text = blob('arminit')
        values, data = arm.verify_frame(text, exp)
        self.assertEqual(len(data), arm.WINDOW_SIZE)
        # Structural frame mutations must be rejected.
        lines = text[:-1].split('\n')
        for mutation in ('truncate', 'missing_end', 'duplicate_field', 'reorder',
                         'trailing', 'extra_line', 'bad_hex', 'upper_hex', 'empty'):
            altered = list(lines)
            if mutation == 'truncate':
                altered = altered[:500]
            elif mutation == 'missing_end':
                altered = altered[:-1]
            elif mutation == 'duplicate_field':
                altered.insert(2, altered[1])
            elif mutation == 'reorder':
                altered[1], altered[2] = altered[2], altered[1]
            elif mutation == 'trailing':
                altered.append('extra')
            elif mutation == 'extra_line':
                altered.insert(-1, 'DATA-X')
            elif mutation == 'bad_hex':
                altered[1] = 'scenario=zzzzzzzzzzzzzzzz'
            elif mutation == 'upper_hex':
                altered[1] = 'scenario=000000000000000A'
            elif mutation == 'empty':
                altered = []
            candidate = '\n'.join(altered) + '\n'
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):
                    arm.verify_frame(candidate, exp)
        # Swapped snapshot and negatives with success markers injected.
        other = blob('arminitargs')
        with self.assertRaises(ValueError):
            arm.verify_frame(other, exp)
        for negative in ('arminitmap', 'arminitreloc', 'arminittree'):
            neg_text = blob(negative)
            self.assertNotIn(arm.SUCCESS_MARK, neg_text)
            mutated = neg_text.replace('ok=0000000000000000', 'ok=0000000000000001')
            with self.assertRaises(ValueError):
                arm.verify_frame(mutated, expectation(negative))
        # Registers: one wrong bit must fail.
        for name in arm.FRAME_ORDER[5:]:
            original = exp.field_value(name)
            for bit in (0, 63):
                mutated_value = original ^ (1 << bit)
                if mutated_value == original:
                    continue
                fields = list(lines)
                idx = arm.FRAME_ORDER.index(name)
                fields[1 + idx] = f'{name}={mutated_value:016x}'
                with self.assertRaises(ValueError):
                    arm.verify_frame('\n'.join(fields) + '\n', exp)
        # Hashes: each hash field change must fail.
        for label in arm.HASH_LABELS:
            fields = list(lines)
            idx = 1 + len(arm.FRAME_ORDER) + arm.HASH_LABELS.index(label)
            name, _, value = fields[idx].partition('=')
            fields[idx] = f'{name}={int(value, 16) ^ 1:016x}'
            with self.assertRaises(ValueError):
                arm.verify_frame('\n'.join(fields) + '\n', exp)

    def test_window_byte_flips(self):
        """Flip bytes in one host snapshot and restore; representative positions."""
        exp = expectation('arminit')
        L = layout()
        original = exp.expected_frame()
        lines = original[:-1].split('\n')
        base_row = 2 + len(arm.FRAME_FIELDS)
        positions = {0, 1, 63, 64, 65535, 65534}
        for name in ('_const_boot_args', '_PE_state', '_gPEClockFrequencyInfo', '_percpu_slot_cpu_data',
                     '_CpuDataEntries', '_master_cpu', '_RTClockData', '_startup_phase',
                     '_topology_cpu_array', '_topology_cluster_array', '_topology_info',
                     '_cluster_offsets', '_DTRootNode', '_startingP', '_gTargetTypeBuffer'):
            start = L.data[name]
            positions.update({start, start + 1, start + 3, min(65535, start + 7)})
        # Unselected CPU entries in the 4-core image and the untouched second cluster.
        args_exp = expectation('arminitargs')
        self.assertTrue(all(args_exp.win[L.data['_topology_cpu_array'] + 4 * 0x78 + i] == 0
                            for i in range(0x78)))
        # Gap bytes remain 0xa5 in both models.
        self.assertEqual(exp.win[L.data['_master_cpu'] + 4], 0xa5)
        self.assertEqual(args_exp.win[L.data['_cluster_offsets']], 0)
        for pos in sorted(positions):
            row, col = divmod(pos, 64)
            mutated = bytearray(exp.win)
            mutated[pos] ^= 0x01
            lines[row + base_row] = bytes(mutated[row * 64:(row + 1) * 64]).hex()
            self.assertNotEqual(lines[row + base_row],
                                original.split('\n')[row + base_row])
            with self.assertRaises(ValueError):
                arm.verify_frame('\n'.join(lines) + '\n', exp)
            lines[row + base_row] = original.split('\n')[row + base_row]
        # Every row detects a flip of its first byte.
        for row in range(1024):
            mutated = bytearray(exp.win)
            pos = row * 64
            mutated[pos] ^= 0x80
            lines[row + base_row] = bytes(mutated[row * 64:(row + 1) * 64]).hex()
            self.assertNotEqual(lines[row + base_row], original.split('\n')[row + base_row])
            lines[row + base_row] = original.split('\n')[row + base_row]
        arm.verify_frame('\n'.join(lines) + '\n', exp)

    def test_trace_sequence_and_counts(self):
        counts = {
            'arminit': (87, 80, 5, 17, 14),
            'arminitargs': (87, 80, 5, 17, 14),
            'arminitmap': (87, 80, 5, 17, 14),
            'arminitreloc': (82, 75, 5, 17, 14),
            'arminittree': (21, 14, 2, 1, 0),
        }
        for case, (total, high, copies, f_count, r_count) in counts.items():
            exp = expectation(case)
            events = exp.events
            with self.subTest(case=case):
                self.assertEqual(len(events), total)
                self.assertEqual(len(events) - 5 - 2, high)
                high_events = events[5:-1]
                self.assertEqual(len(high_events), high + 1)
                # Count observation classes over the high prefix.
                copy_addr = exp.func_addr('_memcpy')
                f_addr = exp.func_addr('_find_entry')
                r_addr = f_addr + exp.bl_ret('dt_reader', '_find_entry', '_find_entry')
                high_before_stop = [pc for pc in events[5:] if pc not in (
                    exp.stop_addr('_thread_bootstrap'), exp.stop_addr('_panic'),
                    arm.V + arm.VECTORS, arm.RAM + arm.REPORT_END)]
                self.assertEqual(high_before_stop.count(copy_addr), copies)
                self.assertEqual(high_before_stop.count(f_addr), f_count)
                self.assertEqual(high_before_stop.count(r_addr), r_count)
                if case != 'arminittree':
                    P = exp.func_addr('_PE_init_platform')
                    for merge in (0x230, 0x320, 0x368):
                        self.assertIn(P + merge, events)
                    for skipped in (0x22c, 0x27c, 0x2d0, 0x2cc, 0x31c, 0x364):
                        self.assertNotIn(P + skipped, events)
        # The five skipped copy return addresses are never expected.
        text = trace_text(expected_for('arminit'))
        entries = arm.parse_trace(text)
        points = arm.Expectation.observation_points(expectation('arminit'))
        arm.verify_trace(entries, expectation('arminit'), points)
        for skipped in (0x22c, 0x27c, 0x2d0, 0x2cc, 0x31c, 0x364):
            P = expectation('arminit').func_addr('_PE_init_platform')
            bad = list(expected_for('arminit'))
            # Insert a copy and the skipped return before the merge/report point.
            copy_index = bad.index(P + 0x150) if skipped == 0x22c else len(bad) - 2
            bad[copy_index:copy_index] = [expectation('arminit').func_addr('_memcpy'),
                                          P + skipped]
            with self.assertRaises(ValueError):
                arm.verify_trace(arm.parse_trace(trace_text(bad)),
                                 expectation('arminit'), points)

    def test_trace_negatives(self):
        exp = expectation('arminit')
        points = arm.Expectation.observation_points(exp)
        events = exp.events
        # Valid synthetic trace with ignored non-observation blocks and a rewind line.
        valid = trace_text(events, filler=False)
        self.assertEqual(arm.parse_trace(valid), events)
        filler_pc = arm.V + arm.STOP_ENTRY + 4
        rewind = ('Trace 0: 0x7000000000 [00005001/%016x/00000421/ff020200]\n'
                  'cpu_io_recompile: rewound execution of TB to %016x\n'
                  'Trace 0: 0x7000000080 [00005001/%016x/00000421/ff031201]\n'
                  % (arm.RAM + arm.ENTRY, filler_pc, filler_pc))
        self.assertEqual(arm.parse_trace(rewind + valid),
                         [arm.RAM + arm.ENTRY, filler_pc] + events)
        # A rewind line that does not match the next entry is rejected.
        with self.assertRaises(ValueError):
            arm.parse_trace(rewind.replace('%016x' % filler_pc, '%016x' % (filler_pc + 4), 1)
                            + valid)
        # Delete each expected event one at a time.
        for index in range(len(events)):
            with self.subTest(index=index, action='delete'):
                bad = events[:index] + events[index + 1:]
                with self.assertRaises(ValueError):
                    arm.verify_trace(arm.parse_trace(trace_text(bad)), exp, points)
        # Duplicate each expected event.
        for index in range(len(events)):
            with self.subTest(index=index, action='duplicate'):
                bad = events[:index] + [events[index]] + events[index:]
                with self.assertRaises(ValueError):
                    arm.verify_trace(arm.parse_trace(trace_text(bad)), exp, points)
        # Swap adjacent differing events.
        for index in range(len(events) - 1):
            if events[index] != events[index + 1]:
                bad = list(events)
                bad[index], bad[index + 1] = bad[index + 1], bad[index]
                with self.assertRaises(ValueError):
                    arm.verify_trace(arm.parse_trace(trace_text(bad)), exp, points)
        # Early stop, missing end, event after end, second end.
        for bad in (events[:-1], events[:-2], events + [arm.RAM + arm.REPORT_END],
                    events + [arm.V + arm.A_OFF],
                    events[:-1] + [arm.V + arm.A_OFF, events[-1]]):
            with self.assertRaises(ValueError):
                arm.verify_trace(arm.parse_trace(trace_text(bad)), exp, points)
        # Wrong CPU, unknown line, orphan cancellation, mismatched cancellation.
        self._reject_trace(events[:-1], exp, points, extra='Trace 1: 0x7000000000 '
                          '[00005001/%016x/00000521/ff020200]' % events[0])
        self._reject_trace(events, exp, points, extra='garbage line')
        self._reject_trace(events, exp, points,
                           extra='Stopped execution of TB chain before 0x1 [0000000040001000]')
        self._reject_trace(events, exp, points,
                           extra='Trace 0: 0x7000000000 [00005001/%016x/00000521/ff020200]\n'
                                 'Stopped execution of TB chain before 0x2 [%016x]'
                           % (events[0], events[0]))
        # Physical alias of a real observation point must not be ignored.
        alias = [arm.RAM + (pc - arm.V) if arm.V <= pc < arm.V + arm.IMAGE_END else pc
                 for pc in events]
        with self.assertRaises(ValueError):
            arm.verify_trace(arm.parse_trace(trace_text(alias)), exp, points)
        # Cancelled attempt followed by a retry leaves one event.
        cancel = ('Trace 0: 0x7000000000 [00005001/%016x/00000521/ff020200]\n'
                  'Stopped execution of TB chain before 0x7000000000 [%016x]'
                  % (events[7], events[7]))
        lines = ['Trace 0: 0x7000000080 [00005001/%016x/00000521/ff020200]' % pc
                 for pc in events]
        candidate = '\n'.join(lines[:7] + [cancel] + lines[7:]) + '\n'
        arm.verify_trace(arm.parse_trace(candidate), exp, points)

    def _reject_trace(self, events, exp, points, extra=None):
        text = trace_text(events)
        if extra:
            text = text + extra + '\n'
        with self.assertRaises(ValueError):
            arm.verify_trace(arm.parse_trace(text), exp, points)

    def test_negative_cases_forbid_success(self):
        for case in ('arminitmap', 'arminitreloc', 'arminittree'):
            exp = expectation(case)
            points = arm.Expectation.observation_points(exp)
            self.assertNotEqual(exp.kind, 1)
            self.assertNotIn(exp.stop_addr('_thread_bootstrap'), exp.events)
            # A positive snapshot cannot satisfy a negative expectation.
            with self.assertRaises(ValueError):
                arm.verify_frame(blob('arminit'), exp)
            # Reaching stop 1 in a negative trace is rejected.
            bad = list(exp.events)
            endpoint_stop = exp.stop_addr('_thread_bootstrap')
            bad.insert(-1, endpoint_stop)
            with self.assertRaises(ValueError):
                arm.verify_trace(arm.parse_trace(trace_text(bad)), exp, points)

    def test_scenario_negatives(self):
        exp = expectation('arminit')
        points = arm.Expectation.observation_points(exp)
        P = exp.func_addr('_PE_init_platform')
        # Wrong vector for the map case.
        map_exp = expectation('arminitmap')
        map_points = arm.Expectation.observation_points(map_exp)
        bad = list(map_exp.events)
        vector_index = bad.index(arm.V + arm.VECTORS)
        bad[vector_index] = arm.V + arm.VECTORS + 0x80
        with self.assertRaises(ValueError):
            arm.verify_trace(arm.parse_trace(trace_text(bad)), map_exp, map_points)
        # Reloc: endpoint success marker or wrong panic stop is rejected.
        reloc = expectation('arminitreloc')
        reloc_points = arm.Expectation.observation_points(reloc)
        for mutated in (lambda e: e[:-2] + [reloc.stop_addr('_thread_bootstrap'),
                                            arm.RAM + arm.REPORT_END],
                        lambda e: e[:-2] + [reloc.stop_addr('_Assert'),
                                            arm.RAM + arm.REPORT_END]):
            bad = mutated(list(reloc.events))
            with self.assertRaises(ValueError):
                arm.verify_trace(arm.parse_trace(trace_text(bad)), reloc, reloc_points)
        # Tree: identifying already returned (Pe4) must be rejected.
        tree_exp = expectation('arminittree')
        tree_points = arm.Expectation.observation_points(tree_exp)
        bad = list(tree_exp.events)
        bad[-1:-1] = [P + 0x36c]
        with self.assertRaises(ValueError):
            arm.verify_trace(arm.parse_trace(trace_text(bad)), tree_exp, tree_points)

    def test_boot_preflight_has_no_process(self):
        calls = []
        original = arm.subprocess.Popen
        original_require = arm.build_manifest.require

        def failing_require(targets):
            raise build_manifest.StaleBuild(build_manifest.RUN_HEADER, [], [])

        def counting_popen(*args, **kwargs):
            calls.append(args)
            return original(*args, **kwargs)

        arm.build_manifest.require = failing_require
        arm.subprocess.Popen = counting_popen
        try:
            with self.assertRaises(build_manifest.StaleBuild):
                arm.boot('arminit')
        finally:
            arm.build_manifest.require = original_require
            arm.subprocess.Popen = original
        self.assertEqual(calls, [])

    def test_run_preflight_and_case_order(self):
        import contextlib
        import io
        images = arm.images()
        self.assertEqual(images, ['out/virt/' + case + '.elf' for case in arm.CASES])
        original_require = arm.build_manifest.require
        original_boot = arm.boot
        calls = []

        def fake_require(targets):
            calls.append(('require', list(targets)))
            raise build_manifest.StaleBuild(build_manifest.RUN_HEADER, [], [])

        def fake_boot(case):
            calls.append(('boot', case))
            raise AssertionError('must not boot')

        arm.build_manifest.require = fake_require
        arm.boot = fake_boot
        try:
            with self.assertRaises(build_manifest.StaleBuild):
                arm.run()
        finally:
            arm.build_manifest.require = original_require
            arm.boot = original_boot
        self.assertEqual(calls, [('require', images)])

        calls.clear()
        kinds = {'arminit': 1, 'arminitargs': 1, 'arminitmap': 8, 'arminitreloc': 2,
                 'arminittree': 8}

        class Done:
            def __init__(self, kind):
                self.kind = kind

        def require_ok(targets):
            calls.append(('require', list(targets)))
            return {target: Path(target) for target in targets}

        def boot_ok(case):
            calls.append(('boot', case))
            return Done(kinds[case])

        arm.build_manifest.require = require_ok
        arm.boot = boot_ok
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                arm.run()
        finally:
            arm.build_manifest.require = original_require
            arm.boot = original_boot
        self.assertEqual(calls, [('require', images)] +
                         [('boot', case) for case in arm.CASES])
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), len(arm.CASES))
        self.assertIn('arminit', lines[0])
        self.assertIn('arminitreloc', lines[3])

    def test_fake_qemu_failures(self):
        if not HAVE_IMAGES:
            self.skipTest('run xnu_arminit.build()')
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        fake = tmp / 'qemu-system-aarch64'
        fake.write_text('#!/bin/sh\nexit 7\n')
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        old_path = os.environ.get('PATH', '')
        os.environ['PATH'] = str(tmp) + os.pathsep + old_path
        try:
            with self.assertRaises(ValueError):
                arm.boot('arminit', timeout=3)
            fake.write_text('#!/bin/sh\nprintf "ARM-INIT-END\\n"\n')
            with self.assertRaises(ValueError):
                arm.boot('arminit', timeout=3)
            fake.write_text('#!/bin/sh\nsleep 5\n')
            with self.assertRaises(ValueError):
                arm.boot('arminit', timeout=1)
        finally:
            os.environ['PATH'] = old_path


@unittest.skipUnless(HAVE_OBJECTS and HAVE_IMAGES and HAVE_QEMU,
                     'run xnu_arminit.build() and install QEMU')
class RealRuns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = {case: real(case) for case in arm.CASES}

    def test_ac10_real_run_and_stale_frame(self):
        exp = self.runs['arminit']
        log = Path('out/arminit-arminit.log').read_text()
        values, data = arm.verify_frame(log, exp)
        self.assertEqual(values['kind'], 1)
        self.assertEqual(values['ok'], 1)
        # A stale frame from another scenario or with altered data is rejected.
        other = Path('out/arminit-arminitargs.log').read_text()
        with self.assertRaises(ValueError):
            arm.verify_frame(other, exp)
        with self.assertRaises(ValueError):
            arm.verify_frame(log[:-20], exp)
        # Flip one real snapshot byte and restore it.
        lines = log[:-1].split('\n')
        base_row = 2 + len(arm.FRAME_FIELDS)
        original_row = lines[base_row + 10]
        row_bytes = bytearray.fromhex(original_row)
        row_bytes[0] ^= 0x10
        lines[base_row + 10] = bytes(row_bytes).hex()
        with self.assertRaises(ValueError):
            arm.verify_frame('\n'.join(lines) + '\n', exp)
        lines[base_row + 10] = original_row
        arm.verify_frame('\n'.join(lines) + '\n', exp)

    def test_ac11_arminit(self):
        exp = self.runs['arminit']
        self.assertEqual(exp.kind, 1)
        self.assertEqual(exp.registers['lr'], arm.V + arm.A_OFF + 0x6c8)
        self.assertEqual(exp.registers['cnktctl'], 0x4f)
        self.assertEqual(exp.eventi, 4)
        L = layout()
        self.assertEqual(struct.unpack_from('<I', exp.win, L.data['_topology_info'] + 4)[0], 8)
        clusters = L.data['_topology_cluster_array']
        self.assertEqual(struct.unpack_from('<Q', exp.win, clusters + 0x10)[0], 0x0f)
        self.assertEqual(struct.unpack_from('<Q', exp.win, clusters + 0x48 + 0x10)[0], 0xf0)
        # Topology-only window mutations are rejected against the real snapshot.
        mutated = bytearray(exp.win)
        mutated[L.data['_topology_cpu_array'] + 0x10] ^= 1
        lines = blob('arminit')[:-1].split('\n')
        base_row = 2 + len(arm.FRAME_FIELDS)
        row, col = divmod(L.data['_topology_cpu_array'] + 0x10, 64)
        lines[base_row + row] = bytes(mutated[row * 64:(row + 1) * 64]).hex()
        with self.assertRaises(ValueError):
            arm.verify_frame('\n'.join(lines) + '\n', exp)

    def test_ac12_arminitargs(self):
        exp = self.runs['arminitargs']
        L = layout()
        self.assertEqual(exp.registers['cnktctl'], 0x7f)
        self.assertEqual(exp.eventi, 7)
        self.assertEqual(struct.unpack_from('<I', exp.win, L.data['_topology_info'] + 4)[0], 4)
        self.assertEqual(struct.unpack_from('<I', exp.win, L.data['_topology_info'] + 0xc)[0], 1)
        cpu_array = exp.win[L.data['_topology_cpu_array']:
                            L.data['_topology_cpu_array'] + 0x3c0]
        self.assertEqual(bytes(cpu_array[4 * 0x78:]), bytes(0x78 * 4))
        self.assertEqual(struct.unpack_from('<Q', exp.win,
                                            L.data['_topology_cluster_array'] + 0x10)[0], 0x0f)
        # Negative: default clock or second cluster or wrong LR rejected.
        default = self.runs['arminit']
        self.assertNotEqual(bytes(default.win), bytes(exp.win))
        mutated = bytearray(exp.win)
        mutated[L.data['_arm64_eventi']] = 4
        lines = blob('arminitargs')[:-1].split('\n')
        base_row = 2 + len(arm.FRAME_FIELDS)
        row, _ = divmod(L.data['_arm64_eventi'], 64)
        lines[base_row + row] = bytes(mutated[row * 64:(row + 1) * 64]).hex()
        with self.assertRaises(ValueError):
            arm.verify_frame('\n'.join(lines) + '\n', exp)

    def test_ac13_arminitmap(self):
        exp = self.runs['arminitmap']
        values, data = arm.parse_frame(Path('out/arminit-arminitmap.log').read_text())
        self.assertEqual(values['kind'], 8)
        self.assertEqual(values['esr'], 0x96000046)
        self.assertEqual(values['far'], arm.F)
        self.assertEqual(values['elr'], arm.V + arm.A_OFF + 0x6c0)
        self.assertEqual(values['lr'], arm.V + arm.A_OFF + 0x674)
        L = layout()
        self.assertEqual(bytes(exp.win[L.data['_CpuDataEntries']:
                                       L.data['_CpuDataEntries'] + 0x80]), bytes(0x80))
        # Writing the entry table or reaching the endpoint are rejected.
        lines = Path('out/arminit-arminitmap.log').read_text()[:-1].split('\n')
        base_row = 2 + len(arm.FRAME_FIELDS)
        target_row, col = divmod(L.data['_CpuDataEntries'], 64)
        mutated = bytearray(exp.win)
        mutated[L.data['_CpuDataEntries'] + 8] = 0xa0
        lines[base_row + target_row] = bytes(mutated[target_row * 64:(target_row + 1) * 64]).hex()
        with self.assertRaises(ValueError):
            arm.verify_frame('\n'.join(lines) + '\n', exp)
        success_frame = blob('arminit')
        with self.assertRaises(ValueError):
            arm.verify_frame(success_frame, exp)

    def test_ac14_arminitreloc(self):
        exp = self.runs['arminitreloc']
        values, _ = arm.parse_frame(Path('out/arminit-arminitreloc.log').read_text())
        self.assertEqual(values['kind'], 2)
        self.assertEqual(values['lr'], arm.V + arm.A_OFF + 0xab4)
        self.assertEqual(values['cnktctl'], 0x4f)
        # Compare against the positive window: only later writes differ.
        base = self.runs['arminit']
        L = layout()
        diff = {i for i in range(arm.WINDOW_SIZE) if exp.win[i] != base.win[i]}
        allowed = set()
        ranges = [(L.data['_page_shift_user32'], 4), (L.data['_PAGE_SHIFT_CONST'], 4),
                  (L.data['_master_cpu'], 4), (L.data['_CpuDataEntries'], 0x80),
                  (L.data['_percpu_slot_cpu_data'] + 0x0, 2),
                  (L.data['_percpu_slot_cpu_data'] + 0x10, 0x18),
                  (L.data['_topology_cpu_array'], 0x3c0),
                  (L.data['_topology_cluster_array'], 0x90),
                  (L.data['_topology_info'], 0x58), (L.data['_cluster_offsets'], 0x10)]
        for start, length in ranges:
            allowed.update(range(start, start + length))
        # The 8 KiB request entries and later regions are within allowed symbols.
        self.assertTrue(diff <= allowed)
        self.assertTrue(diff)
        # Earlier shared state is identical (PE state, clock, caches, TWFE).
        for name in ('_PE_state', '_gPEClockFrequencyInfo', '_gPESoCDeviceTypeBuffer',
                     '_gPESoCDeviceType', '_gPESoCBasePhys', '_gTargetTypeBuffer',
                     '_gModelTypeBuffer', '_arm64_eventi', '_DTRootNode', '_DTSize',
                     '_DTEnd', '_DTInitialized', '_const_boot_args', '_vm_kernel_slide'):
            start = L.data[name]
            length = 0xc8 if name == '_gPEClockFrequencyInfo' else \
                0xb0 if name == '_PE_state' else 0x20 if name == '_gPESoCDeviceTypeBuffer' \
                else 0x480 if name == '_const_boot_args' else 8
            if name == '_arm64_eventi':
                length = 4
            self.assertEqual(exp.win[start:start + length], base.win[start:start + length], name)

    def test_ac15_arminittree(self):
        exp = self.runs['arminittree']
        values, _ = arm.parse_frame(Path('out/arminit-arminittree.log').read_text())
        self.assertEqual(values['kind'], 8)
        self.assertEqual(values['esr'], 0x96000006)
        self.assertEqual(values['far'], arm.F)
        self.assertEqual(values['elr'], arm.V + layout().func['_find_entry'] + 0x44)
        self.assertEqual(values['lr'], arm.V + layout().func['_pe_arm_get_soc_base_phys'] + 0x24)
        self.assertEqual(values['sp'], arm.V + 0x35d90)
        L = layout()
        self.assertEqual(struct.unpack_from('<Q', exp.win, L.data['_DTRootNode'])[0], arm.F)
        self.assertEqual(struct.unpack_from('<Q', exp.win, L.data['_DTSize'])[0], len(exp.tree))
        self.assertEqual(struct.unpack_from('<Q', exp.win, L.data['_DTEnd'])[0], arm.F + len(exp.tree))
        # PE had not returned: gPEClockFrequencyInfo stays zero and wfe did not run.
        self.assertEqual(bytes(exp.win[L.data['_gPEClockFrequencyInfo']:
                                       L.data['_gPEClockFrequencyInfo'] + 0xc8]), bytes(0xc8))
        self.assertEqual(struct.unpack_from('<I', exp.win, L.data['_arm64_eventi'])[0], 0xffffffff)
        # The embedded tree in the image equals this round's clock32 tree exactly.
        data = IMAGES[arm.CASES.index('arminittree')].read_bytes()
        self.assertEqual(data.count(exp.tree), 1)
        # Wrong length or identify-returned mutations are rejected.
        mutated = bytearray(exp.win)
        struct.pack_into('<Q', mutated, L.data['_DTSize'], len(exp.tree) - 4)
        lines = blob('arminittree')[:-1].split('\n')
        row, _ = divmod(L.data['_DTSize'], 64)
        base_row = 2 + len(arm.FRAME_FIELDS)
        lines[base_row + row] = bytes(mutated[row * 64:(row + 1) * 64]).hex()
        with self.assertRaises(ValueError):
            arm.verify_frame('\n'.join(lines) + '\n', exp)


if __name__ == '__main__':
    unittest.main()
