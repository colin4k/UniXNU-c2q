"""Host model, strict linker, frame and trace checks for the arm_init chain."""
import copy
from unittest import mock
import os
from pathlib import Path
import shutil
import stat
import struct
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
    return arm.Layout()


def blob(case):
    """One host snapshot per scenario, built by the independent model."""
    return expectation(case).expected_frame()


def real(case):
    if case not in _REAL:
        _REAL[case] = arm.boot(case, timeout=40)
    return _REAL[case]


def trace_text(events, filler=True, symbol=False):
    lines = []
    host = 0x7000000000
    def line(pc, sym=''):
        nonlocal host
        text = 'Trace 0: %#x [00005001/%016x/00000421/ff020200]' % (host, pc)
        if sym:
            text += ' ' + sym
        else:
            text += ' '
        host += 0x80
        return text
    if filler:
        for pc in (arm.RAM + arm.ENTRY, arm.V + arm.STOP_ENTRY + 4,
                   arm.RAM + arm.REPORT + 0x40):
            lines.append(line(pc, 'text' if symbol else ''))
    for pc in events:
        lines.append(line(pc, 'text' if symbol else ''))
    return '\n'.join(lines) + '\n'


@unittest.skipUnless(HAVE_OBJECTS, 'run diagnostic_sources.py --entry')
class ModelUnit(unittest.TestCase):
    def test_layout_budgets_and_no_overlap(self):
        L = layout()
        regions = [(start, end, name) for _, name, start, end in L.units]
        regions.append((arm.A_OFF, arm.A_OFF + arm.A_SIZE, 'arm_init'))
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
                self.assertLessEqual(L.data[prev[0]] + prev[3], start)
            self.assertEqual((arm.WINDOW + start) % min(alignment, 16), 0)
        self.assertLessEqual(L.window_end, arm.BUF)
        self.assertLessEqual(arm.GOT + 8 * len(L.got_names), arm.EMPTY)
        self.assertEqual(len(set(L.got.values())), len(L.got_names))
        # The independent model computes the same declarative placement.
        exp = expectation('arminit')
        self.assertEqual(exp.func, L.func)
        self.assertEqual(exp.data_off, L.data)
        self.assertEqual(exp.literal, L.literal)
        self.assertEqual(exp.got_off, L.got)
        self.assertEqual(exp.patched_code, L.patched_code())
        self.assertEqual(exp.arminit_blocks, L.arminit_blocks)
        self.assertEqual(exp.got_values('arminit'), L.got_values('arminit'))

    def test_layout_has_no_cross_build_cache(self):
        first = arm.Layout()
        second = arm.Layout()
        self.assertIsNot(first, second)
        self.assertFalse(hasattr(arm.Layout, '_cache'))
        self.assertIsNot(first.win, second.win)
        self.assertIsNot(first.modules, second.modules)
        # A fresh expected snapshot is computed from inputs every call.
        e1 = arm.Expectation('arminit')
        e2 = arm.Expectation('arminit')
        self.assertIsNot(e1, e2)
        self.assertIsNot(e1.win_bytes, e2.win_bytes)

    def test_arm_init_block_keeps_only_reviewed_ranges(self):
        L = layout()
        block = L.patched_arminit('arminit')
        cover = bytearray(arm.A_SIZE)
        for a, b in arm.A_RANGES:
            cover[a:b] = b'\x01' * (b - a)
            for off in range(a, b, 4):
                self.assertNotEqual(struct.unpack_from('<I', block, off)[0], 0xd4200000)
        for off in range(0, arm.A_SIZE, 4):
            if not cover[off]:
                self.assertEqual(struct.unpack_from('<I', block, off)[0], 0xd4200000)
        calls = expectation('arminit').bl_sites('arm_init', '_arm_init', arm.A_RANGES)
        self.assertEqual(calls['_thread_bootstrap'], [(0x6c4, True)])
        word, = struct.unpack_from('<I', block, 0x6c4)
        self.assertEqual(word & 0xfc000000, 0x94000000)
        self.assertEqual(L.validate_objects(), None)

    def test_arm_init_reloc_variant_changes_only_chosen_pair(self):
        L = layout()
        base = L.patched_arminit('arminit')
        reloc = L.patched_arminit('arminitreloc')
        diffs = [i for i in range(arm.A_SIZE) if base[i] != reloc[i]]
        self.assertTrue(diffs)
        self.assertTrue(all(0x5dc <= i < 0x5e0 for i in diffs), [hex(i) for i in diffs])
        for case in ('arminitargs', 'arminittree', 'arminitmap'):
            self.assertEqual(L.patched_arminit(case), base)

    def test_strnlen_mask_and_adr(self):
        L = layout()
        start = L.func['_strlen'] - 0xc0
        blob_bytes = L.patched_code()[start - arm.CODE:start - arm.CODE + 0x124]
        self.assertEqual(blob_bytes[:16], bytes(range(16)))
        adr, = struct.unpack_from('<I', blob_bytes, 0xd0)
        self.assertEqual(arm.decode_adr(adr, 0xd0), 0)
        self.assertEqual(L.func['_strlen'], start + 0xc0)
        with self.assertRaises(ValueError):
            arm.decode_adr(0x91000000, 0)

    # ---- F3 linker contract ---------------------------------------------
    def test_contract_rejects_object_mutations(self):
        L = layout()
        def reloc_list(mods, obj):
            return mods[obj]['relocs'][1]
        def find(mods, obj, name, rel, kind):
            m = mods[obj]
            base = arm.function_span(m, name)[0] if name != '_arm_init' else \
                arm.find_symbol(m, '_arm_init')[2]
            target = base + rel
            for i, rec in enumerate(reloc_list(mods, obj)):
                if rec[0] == target and rec[1] == kind:
                    return i
            raise AssertionError('relocation not found')
        def check(mutator):
            mods = copy.deepcopy(L.modules)
            mutator(mods)
            with self.assertRaises(ValueError):
                L.validate_objects(mods)
        def p40(mods):
            return find(mods, 'pe', '_PE_init_platform', 0x40, arm.BRANCH26)
        def flip_pcrel(mods):
            i = p40(mods)
            off, kind, ext, width, pcrel, low = reloc_list(mods, 'pe')[i]
            reloc_list(mods, 'pe')[i] = (off, kind, ext, width, 0, low)
        check(flip_pcrel)
        def delete_record(mods):
            del reloc_list(mods, 'pe')[p40(mods)]
        check(delete_record)
        def retarget_strlcpy(mods):
            idx = next(i for i, s in enumerate(mods['pe']['syms']) if s['name'] == '_strlcpy')
            i = p40(mods)
            off, kind, ext, width, pcrel, low = reloc_list(mods, 'pe')[i]
            reloc_list(mods, 'pe')[i] = (off, kind, ext, width, pcrel, idx)
        check(retarget_strlcpy)
        def insert_addend(mods):
            i = find(mods, 'pe', '_PE_init_platform', 0x60, arm.PAGEOFF12)
            off = reloc_list(mods, 'pe')[i][0]
            reloc_list(mods, 'pe').insert(i, (off, arm.ADDEND, 0, 2, 0, 8))
        check(insert_addend)
        def bl_to_b(mods):
            m = mods['pe']
            base = arm.function_span(m, '_PE_init_platform')[0]
            pos = m['sections'][0]['offset'] + base + 0x40
            word, = struct.unpack_from('<I', m['data'], pos)
            data = bytearray(m['data'])
            struct.pack_into('<I', data, pos, word & ~0x80000000)
            m['data'] = bytes(data)
        check(bl_to_b)
        def reverse_table(mods):
            reloc_list(mods, 'pe').reverse()
        check(reverse_table)
        def addend_8(mods):
            m = mods['routines']
            _, sec, off = arm.find_symbol(m, '_topology_info')
            data = bytearray(m['data'])
            pos = sec['offset'] + off + 0x18
            struct.pack_into('<Q', data, pos, 8)
            m['data'] = bytes(data)
        check(addend_8)
        def branch_out(mods):
            m = mods['pe']
            base = arm.function_span(m, '_PE_init_platform')[0]
            rel = 0x100
            pos = m['sections'][0]['offset'] + base + rel
            word, = struct.unpack_from('<I', m['data'], pos)
            imm = (0x2000 - rel) // 4
            new = 0x54000001 | ((imm & 0x7ffff) << 5)
            data = bytearray(m['data'])
            struct.pack_into('<I', data, pos, new)
            m['data'] = bytes(data)
        check(branch_out)
        def pageoff_base(mods):
            m = mods['pe']
            base = arm.function_span(m, '_PE_init_platform')[0]
            rel = 0x60
            pos = m['sections'][0]['offset'] + base + rel
            word, = struct.unpack_from('<I', m['data'], pos)
            new = (word & ~(31 << 5)) | (1 << 5)
            data = bytearray(m['data'])
            struct.pack_into('<I', data, pos, new)
            m['data'] = bytes(data)
        check(pageoff_base)
        def clobber_page(mods):
            m = mods['pe']
            base = arm.function_span(m, '_PE_init_platform')[0]
            rel = 0x5c
            pos = m['sections'][0]['offset'] + base + rel
            word, = struct.unpack_from('<I', m['data'], pos)
            new = (word & ~31) | 12
            data = bytearray(m['data'])
            struct.pack_into('<I', data, pos, new)
            m['data'] = bytes(data)
        check(clobber_page)
        self.assertEqual(L.validate_objects(), None)

    def test_header_model_derivations(self):
        exp = expectation('arminit')
        children = [p for p in exp.adt if p.startswith('/device-tree/cpus/')
                    and p.count('/') == 3]
        running = [i for i, p in enumerate(children) if exp.adt[p].get('state') == b'running\0']
        self.assertEqual(running, [0])
        self.assertEqual(exp.boot_cpu_id, running[0])
        self.assertEqual(exp.table_index, exp.boot_cpu_id)
        C = exp.addr('_percpu_slot_cpu_data')
        phys, virt = arm.cpu_slot_pair(C, exp.virt_base, exp.phys_base)
        self.assertEqual((phys, virt), (exp.phys_base + C - exp.virt_base, C))
        self.assertEqual(struct.unpack_from(
            '<QQ', exp.win, exp.data_off['_CpuDataEntries'] + 16 * exp.boot_cpu_id),
            (phys, virt))
        self.assertNotEqual(arm.cpu_slot_pair(C, exp.virt_base + 0x1000, exp.phys_base)[0], phys)
        self.assertNotEqual(arm.cpu_slot_pair(C, exp.virt_base, exp.phys_base + 0x200000)[0],
                            phys)
        with self.assertRaises(ValueError):
            arm.cpu_slot_pair(arm.M64, 0, 1)
        self.assertTrue(arm.MACH_ASSERT and arm.DEVELOPMENT)
        self.assertEqual(arm.pe_config_mask({}, 0), 3)
        self.assertEqual(arm.pe_config_mask({'assertions': 0, 'statistics': 0}, 0), 0)
        self.assertEqual(arm.pe_config_mask({}, 1), 7)
        self.assertEqual(exp.config_mask, 3)

    # ---- F4/F2 ELF checks and independent expectation -------------------
    def test_elf_region_and_injection_rejections(self):
        exp = expectation('arminit')
        data = IMAGES[0].read_bytes()
        def reject(mutation, case='arminit'):
            bad = bytearray(data)
            mutation(bad)
            with self.assertRaises(ValueError):
                arm.check_elf(bytes(bad), case, expectation(case))
        # Header and load segments.
        reject(lambda b: struct.pack_into('<H', b, 18, 0x3e))
        reject(lambda b: struct.pack_into('<Q', b, 24, arm.RAM + arm.START))
        ph = struct.unpack_from('<Q', data, 32)[0]
        reject(lambda b: struct.pack_into('<Q', b, ph + 24, arm.RAM + 0x80000000))
        reject(lambda b: struct.pack_into('<Q', b, ph + 8, 0x20000000))
        reject(lambda b: struct.pack_into('<Q', b, ph + 16, arm.RAM + 0x10000))
        # Modeled regions.
        seg_off, vaddr = struct.unpack_from('<QQ', data, ph + 8)
        def addr_offset(addr):
            return seg_off + (arm.RAM + addr) - vaddr
        base_region = {
            'W': arm.WINDOW, 'code': arm.CODE, 'GOT': arm.GOT,
            'stop': arm.STOP_TABLE, 'vector': arm.VECTORS, 'ttb': arm.TTB,
            'header': arm.HEADER, 'args': arm.ARGS, 'tree': arm.TREE,
            'start': arm.START, 'sysregs': arm.SYSREGS, 'empty': arm.EMPTY,
            'A': arm.A_OFF,
        }
        for label, addr in base_region.items():
            def flip(b, addr=addr):
                pos = addr_offset(addr)
                b[pos] ^= 1
            with self.subTest(region=label):
                reject(flip)
        for off in arm.GUARD_OFFSETS:
            with self.subTest(guard=hex(off)):
                def flip_guard(b, off=off):
                    pos = addr_offset(off)
                    b[pos] ^= 1
                reject(flip_guard)
        def pointer_addend(b):
            pos = addr_offset(arm.WINDOW + exp.data_off['_topology_info'] + 0x18)
            value, = struct.unpack_from('<Q', b, pos)
            struct.pack_into('<Q', b, pos, value + 8)
        reject(pointer_addend)
        # Scenario mismatch and injection regions across the five images.
        loaded = {}
        for case in arm.CASES:
            loaded[case] = arm.check_elf(IMAGES[arm.CASES.index(case)], case,
                                         expectation(case))['read'](arm.RAM, arm.STOP_TABLE)
        base = loaded['arminit']
        allowed = {
            'arminitargs': lambda i: arm.ARGS <= i < arm.ARGS + arm.ARGS_SIZE,
            'arminittree': lambda i: arm.ARGS + 96 <= i < arm.ARGS + 104,
            'arminitmap': lambda i: arm.GOT <= i < arm.GOT + 8 * len(arm.GOT_NAMES),
            'arminitreloc': lambda i: arm.A_OFF + 0x5d8 <= i < arm.A_OFF + 0x5e0,
        }
        for case in ('arminitargs', 'arminittree', 'arminitmap', 'arminitreloc'):
            diff = [i for i, (a, b) in enumerate(zip(loaded[case], base)) if a != b]
            self.assertTrue(diff, case)
            self.assertTrue(all(allowed[case](i) for i in diff), case)
            self.assertEqual(len(diff), len({i for i in diff}))
        with self.assertRaises(ValueError):
            arm.check_elf(IMAGES[1], 'arminit', exp)
        # Report program structural checks.
        def blank_report(b):
            pos = addr_offset(arm.REPORT)
            b[pos:pos + 64] = bytes(64)
        reject(blank_report)

    def test_elf_rejections_legacy_segments(self):
        header = bytearray(64)
        header[:16] = b'\x7fELF\x02\x01\x01' + b'\x00' * 9
        struct.pack_into('<HHI', header, 16, 2, 183, 1)
        struct.pack_into('<Q', header, 24, arm.RAM + arm.ENTRY)
        struct.pack_into('<Q', header, 32, 64)
        struct.pack_into('<H', header, 52, 64)
        struct.pack_into('<HH', header, 54, 56, 2)
        phdr = struct.pack('<IIQQQQQQ', 1, 5, 0, arm.RAM, arm.RAM, 0x1000, 0x1000, 0x1000)
        phdr += struct.pack('<IIQQQQQQ', 1, 5, 0, arm.RAM + 0x800, arm.RAM + 0x800,
                            0x1000, 0x1000, 0x1000)
        with self.assertRaises(ValueError):
            arm.load_elf(bytes(header) + phdr + bytes(0x2000))

    def test_expectation_independent_of_generator(self):
        cases = {case: expectation(case) for case in arm.CASES}
        cached = {case: (exp.hashes(), exp.win_bytes, exp.expected_frame())
                  for case, exp in cases.items()}
        # Replace the generator entirely: the model must not consult it.
        with mock.patch.object(arm, 'Layout', side_effect=AssertionError('generator used')):
            fresh = arm.Expectation('arminit')
        self.assertEqual(fresh.hashes(), cached['arminit'][0])
        self.assertEqual(fresh.win_bytes, cached['arminit'][1])
        self.assertEqual(fresh.expected_frame(), cached['arminit'][2])
        # Mutating generator outputs must not move the expected values.
        L = layout()
        L.win[L.data['_master_cpu'] + 4] ^= 1
        L.literal[('pe', 'l_.str.17')] = L.literal[('pe', 'l_.str.17')]
        L.patched_code_bytes = bytes([L.patched_code_bytes[0] ^ 1]) + L.patched_code_bytes[1:]
        L.arminit_blocks['arminit'] = bytes([L.arminit_blocks['arminit'][0] ^ 1]) + \
            L.arminit_blocks['arminit'][1:]
        with mock.patch.object(arm.Layout, 'patched_code',
                               side_effect=AssertionError('read patched_code')):
            with mock.patch.object(arm.Layout, 'patched_arminit',
                                   side_effect=AssertionError('read patched_arminit')):
                with mock.patch.object(arm.Layout, 'got_values',
                                       side_effect=AssertionError('read got_values')):
                    for case in arm.CASES:
                        fresh = arm.Expectation(case)
                        self.assertEqual(fresh.hashes(), cached[case][0], case)
                        self.assertEqual(fresh.win_bytes, cached[case][1], case)
        # Corrupting each generator output class is detected by the ELF check.
        exp = expectation('arminit')
        before = exp.hashes()
        data = bytearray(IMAGES[0].read_bytes())
        ph = struct.unpack_from('<Q', data, 32)[0]
        seg_off, vaddr = struct.unpack_from('<QQ', data, ph + 8)
        for region in (arm.WINDOW, arm.CODE, arm.GOT,
                       arm.WINDOW + exp.data_off['_topology_info'] + 0x18):
            bad = bytearray(data)
            pos = seg_off + (arm.RAM + region) - vaddr
            bad[pos] ^= 1
            with self.subTest(region=hex(region)):
                with self.assertRaises(ValueError):
                    arm.check_elf(bytes(bad), 'arminit', exp)
        self.assertEqual(exp.hashes(), before)

    # ---- F6 guards / F9 frame window ------------------------------------
    def test_window_byte_flips_host_snapshots(self):
        for case in arm.CASES:
            exp = expectation(case)
            text = exp.expected_frame()
            values, data = arm.parse_frame(text)
            self.assertEqual(values['guards'], 0xff)
            self.assertEqual(data, exp.win_bytes)
            work = bytearray(data)
            with self.subTest(case=case):
                for pos in range(arm.WINDOW_SIZE):
                    work[pos] ^= 1
                    with self.assertRaises(ValueError):
                        arm.compare_window(work, exp.win_bytes)
                    work[pos] ^= 1
                self.assertIsNone(arm.compare_window(work, exp.win_bytes))
                other = expectation('arminitargs' if case == 'arminit' else 'arminit')
                with self.assertRaises(ValueError):
                    arm.compare_window(data, other.win_bytes)
        with self.assertRaises(ValueError):
            arm.compare_window(b'\x00' * 10, b'\x00' * 10)

    def test_frame_protocol_and_mutations(self):
        for case in arm.CASES:
            exp = expectation(case)
            text = exp.expected_frame()
            values, data = arm.verify_frame(text, exp)
            self.assertEqual(values['guards'], 0xff)
            if exp.kind == 1:
                self.assertEqual(text.count(arm.SUCCESS_MARK), 1)
            else:
                self.assertNotIn(arm.SUCCESS_MARK, text)
            self.assertEqual(values['ok'], 1 if exp.kind == 1 else 0)
        exp = expectation('arminit')
        text = blob('arminit')
        lines = text[:-1].split('\n')
        for mutation in ('truncate', 'missing_end', 'duplicate_field', 'reorder',
                         'trailing', 'extra_line', 'bad_hex', 'upper_hex', 'empty',
                         'cr', 'missing_guards', 'bad_guard_width'):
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
            elif mutation == 'cr':
                altered[1] = altered[1] + '\r'
            elif mutation == 'missing_guards':
                del altered[1 + arm.FRAME_ORDER.index('guards')]
            elif mutation == 'bad_guard_width':
                idx = 1 + arm.FRAME_ORDER.index('guards')
                altered[idx] = 'guards=0000000000000ff'
            candidate = '\n'.join(altered) + '\n'
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):
                    arm.verify_frame(candidate, exp)
        for case in arm.CASES:
            other = 'arminitargs' if case == 'arminit' else 'arminit'
            with self.subTest(swap=case):
                with self.assertRaises(ValueError):
                    arm.verify_frame(blob(case), expectation(other))
        for name in arm.FRAME_ORDER[5:]:
            original = exp.field_value(name)
            for bit in (0, 63):
                mutated_value = original ^ (1 << bit)
                if mutated_value == original:
                    continue
                fields = list(lines)
                idx = 1 + arm.FRAME_ORDER.index(name)
                fields[idx] = f'{name}={mutated_value:016x}'
                with self.assertRaises(ValueError):
                    arm.verify_frame('\n'.join(fields) + '\n', exp)
        for name in arm.HASH_LABELS:
            fields = list(lines)
            idx = 1 + len(arm.FRAME_ORDER) + arm.HASH_LABELS.index(name)
            key, _, value = fields[idx].partition('=')
            fields[idx] = f'{key}={int(value, 16) ^ 1:016x}'
            with self.assertRaises(ValueError):
                arm.verify_frame('\n'.join(fields) + '\n', exp)
        guard_idx = 1 + arm.FRAME_ORDER.index('guards')
        for bit in range(len(arm.GUARD_ADDRS)):
            fields = list(lines)
            fields[guard_idx] = 'guards=%016x' % (0xff ^ (1 << bit))
            with self.assertRaises(ValueError):
                arm.verify_frame('\n'.join(fields) + '\n', exp)
        for negative in arm.NEGATIVE_CASES:
            neg_text = blob(negative)
            self.assertNotIn(arm.SUCCESS_MARK, neg_text)
            mutated = neg_text.replace('ok=0000000000000000', 'ok=0000000000000001')
            with self.assertRaises(ValueError):
                arm.verify_frame(mutated, expectation(negative))
            injected = neg_text.replace('ARM-INIT-END\n',
                                        arm.SUCCESS_MARK + '\nARM-INIT-END\n')
            with self.assertRaises(ValueError):
                arm.verify_frame(injected, expectation(negative))
        # Both positive cases require exactly one success marker.
        for positive in ('arminit', 'arminitargs'):
            pos_text = blob(positive)
            self.assertEqual(pos_text.count(arm.SUCCESS_MARK), 1)
            with self.assertRaises(ValueError):
                arm.verify_frame(pos_text.replace(arm.SUCCESS_MARK,
                                                  'ok=0000000000000000'),
                                 expectation(positive))

    # ---- F5 trace --------------------------------------------------------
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
            points = exp.observation_points()
            with self.subTest(case=case):
                self.assertEqual(len(events), total)
                high_events = [pc for pc in events[5:] if pc not in (
                    exp.stop_addr('_thread_bootstrap'), exp.stop_addr('_panic'),
                    arm.V + arm.VECTORS, arm.RAM + arm.REPORT_END)]
                self.assertEqual(len(high_events), high)
                copy_addr = exp.func_addr('_memcpy')
                f_addr = exp.func_addr('_find_entry')
                r_addr = f_addr + exp.bl_ret('dt_reader', '_find_entry', '_find_entry')
                self.assertEqual(high_events.count(copy_addr), copies)
                self.assertEqual(high_events.count(f_addr), f_count)
                self.assertEqual(high_events.count(r_addr), r_count)
                P = exp.func_addr('_PE_init_platform')
                skipped = (0x22c, 0x278, 0x2cc, 0x31c, 0x364)
                forbidden = (0x27c, 0x2d0)
                if case != 'arminittree':
                    for merge in (0x230, 0x320, 0x368):
                        self.assertEqual(events.count(P + merge), 1)
                    for off in skipped:
                        self.assertNotIn(P + off, events)
                    for off in forbidden:
                        self.assertNotIn(P + off, events)
                    for skipped_off, before in ((0x22c, 0x230), (0x278, 0x29c),
                                                (0x2cc, 0x2f0), (0x31c, 0x320),
                                                (0x364, 0x368)):
                        bad = list(events)
                        idx = bad.index(P + before)
                        bad[idx:idx] = [copy_addr, P + skipped_off]
                        with self.assertRaises(ValueError):
                            arm.verify_trace(arm.parse_trace(trace_text(bad), points), exp)
                    for forbidden_off, before in ((0x27c, 0x230), (0x2d0, 0x2f0)):
                        bad = list(events)
                        idx = bad.index(P + before)
                        bad[idx:idx] = [copy_addr, P + forbidden_off]
                        with self.assertRaises(ValueError):
                            arm.verify_trace(arm.parse_trace(trace_text(bad), points), exp)
                    for merge in (0x230, 0x320, 0x368):
                        bad = list(events)
                        bad.remove(P + merge)
                        with self.assertRaises(ValueError):
                            arm.verify_trace(arm.parse_trace(trace_text(bad), points), exp)
                        bad = list(events)
                        idx = bad.index(P + merge)
                        bad.insert(idx, P + merge)
                        with self.assertRaises(ValueError):
                            arm.verify_trace(arm.parse_trace(trace_text(bad), points), exp)
                else:
                    for merge in (0x230, 0x320, 0x368):
                        self.assertNotIn(P + merge, events)
                    for off in skipped + forbidden:
                        self.assertNotIn(P + off, events)
                text = trace_text(events)
                arm.verify_trace(arm.parse_trace(text, points), exp)
                # Without the synthetic filler blocks as well.
                arm.verify_trace(arm.parse_trace(trace_text(events, filler=False), points), exp)

    def test_trace_negatives_and_formats(self):
        exp = expectation('arminit')
        points = exp.observation_points()
        events = exp.events
        valid = trace_text(events, filler=False)
        # Reuse of xnu_smp.trace_events happens exactly once per parse.
        calls = []
        original = arm.xnu_smp.trace_events
        def counting(text, pts):
            calls.append(text)
            return original(text, pts)
        arm.xnu_smp.trace_events = counting
        try:
            data = arm.parse_trace(valid, points)
        finally:
            arm.xnu_smp.trace_events = original
        self.assertEqual(len(calls), 1)
        self.assertEqual(data.pcs, events)
        # Both QEMU formats (with and without symbol names) are accepted.
        for text in (trace_text(events, filler=True, symbol=False),
                     trace_text(events, filler=True, symbol=True),
                     trace_text(events, filler=False, symbol=True)):
            arm.verify_trace(text, exp)
        # Strict raw lines: incomplete tail, CR, blank/unknown lines.
        for bad_text in (valid[:-1], valid.replace('\n', '\r\n', 1),
                         valid + '\n', valid.replace('Trace 0', 'garbage', 1)):
            with self.assertRaises(ValueError):
                arm.verify_trace(bad_text, exp)
        # Cancellation pairs must be adjacent with the same host and PC.
        pc = events[7]
        cancel = ('Trace 0: 0x7000000000 [00005001/%016x/00000521/ff020200] \n'
                  'Stopped execution of TB chain before 0x7000000000 [%016x] '
                  % (pc, pc))
        lines = ['Trace 0: 0x7000000080 [00005001/%016x/00000521/ff020200] ' % p
                 for p in events]
        candidate = '\n'.join(lines[:7] + [cancel] + lines[7:]) + '\n'
        self.assertEqual(arm.parse_trace(candidate, points).cancels, 1)
        arm.verify_trace(candidate, exp)
        with self.assertRaises(ValueError):
            arm.verify_trace(candidate.replace('before 0x7000000000 [%016x]' % pc,
                                               'before 0x7000000000 [%016x]' % (pc + 4)), exp)
        # Rewind lines are accepted only inside the report program.
        report_pc = arm.RAM + arm.REPORT + 0x4
        rewind = ('cpu_io_recompile: rewound execution of TB to %016x\n'
                  'Trace 0: 0x7000000000 [00005001/%016x/00000421/ff031201] text\n'
                  % (report_pc, report_pc))
        # Insert the rewind pair before the final report_end line.
        vlines = valid.splitlines(True)
        appended = ''.join(vlines[:-1]) + rewind + vlines[-1]
        self.assertEqual(arm.parse_trace(appended, points).rewinds, 1)
        arm.verify_trace(appended, exp)
        guest_pc = exp.func_addr('_PE_init_platform')
        with self.assertRaises(ValueError):
            arm.verify_trace(valid + ('cpu_io_recompile: rewound execution of TB to %016x\n'
                                      'Trace 0: 0x7000000000 [00005001/%016x/00000421/ff031201] text\n'
                                      % (guest_pc, guest_pc)), exp)
        with self.assertRaises(ValueError):
            arm.verify_trace(valid + ('cpu_io_recompile: rewound execution of TB to %016x\n'
                                      % report_pc), exp)
        with self.assertRaises(ValueError):
            arm.verify_trace(valid + ('cpu_io_recompile: rewound execution of TB to %016x\n'
                                      'Trace 0: 0x7000000000 [00005001/%016x/00000421/ff031201] text\n'
                                      % (report_pc, report_pc + 4)), exp)
        # Per-event delete/duplicate/swap for every scenario.
        for case in arm.CASES:
            exp_c = expectation(case)
            points_c = exp_c.observation_points()
            ev = exp_c.events
            with self.subTest(case=case):
                for index in range(len(ev)):
                    bad = ev[:index] + ev[index + 1:]
                    with self.assertRaises(ValueError):
                        arm.verify_trace(arm.parse_trace(trace_text(bad), points_c), exp_c)
                    bad = ev[:index] + [ev[index]] + ev[index:]
                    with self.assertRaises(ValueError):
                        arm.verify_trace(arm.parse_trace(trace_text(bad), points_c), exp_c)
                for index in range(len(ev) - 1):
                    if ev[index] != ev[index + 1]:
                        bad = list(ev)
                        bad[index], bad[index + 1] = bad[index + 1], bad[index]
                        with self.assertRaises(ValueError):
                            arm.verify_trace(arm.parse_trace(trace_text(bad), points_c), exp_c)
                for bad in (ev[:-1], ev[:-2], ev + [arm.RAM + arm.REPORT_END],
                            ev + [arm.V + arm.A_OFF],
                            ev[:-1] + [arm.V + arm.A_OFF, ev[-1]]):
                    with self.assertRaises(ValueError):
                        arm.verify_trace(arm.parse_trace(trace_text(bad), points_c), exp_c)
        # Wrong CPU, orphan/mismatched cancellation, unknown lines.
        self._reject(events[:-1], exp, points, extra='Trace 1: 0x7000000000 '
                     '[00005001/%016x/00000521/ff020200]' % events[0])
        self._reject(events, exp, points, extra='garbage line')
        self._reject(events, exp, points,
                     extra='Stopped execution of TB chain before 0x1 [0000000040001000]')
        self._reject(events, exp, points,
                     extra='Trace 0: 0x7000000000 [00005001/%016x/00000521/ff020200]\n'
                           'Stopped execution of TB chain before 0x2 [%016x]' % (events[0], events[0]))
        # Wrong aliases and gaps.
        for bad_pc in (arm.RAM + arm.STOP_TABLE, arm.V + arm.A_OFF + 0xf4,
                       arm.RAM + arm.A_OFF, arm.V + arm.REPORT, arm.V + arm.START):
            bad = list(events)
            bad.insert(-1, bad_pc)
            with self.subTest(alias=hex(bad_pc)):
                with self.assertRaises(ValueError):
                    arm.verify_trace(arm.parse_trace(trace_text(bad), points), exp)
        # Positive traces tolerate a +6c4 TB entry inside the retained block.
        extra_6c4 = list(events)
        extra_6c4.insert(-2, arm.V + arm.A_OFF + 0x6c4)
        arm.verify_trace(arm.parse_trace(trace_text(extra_6c4), points), exp)
        # Negative cases explicitly reject +6c4 and stop 1.
        for case in arm.NEGATIVE_CASES:
            exp_n = expectation(case)
            points_n = exp_n.observation_points()
            ev = list(exp_n.events)
            for where in (-2, -1):
                bad = list(ev)
                bad.insert(where, arm.V + arm.A_OFF + 0x6c4)
                with self.subTest(case=case, where=where):
                    with self.assertRaises(ValueError):
                        arm.verify_trace(arm.parse_trace(trace_text(bad), points_n), exp_n)
            bad = list(ev)
            bad.insert(-1, exp_n.stop_addr('_thread_bootstrap'))
            with self.assertRaises(ValueError):
                arm.verify_trace(arm.parse_trace(trace_text(bad), points_n), exp_n)

    def _reject(self, events, exp, points, extra=None):
        text = trace_text(events)
        if extra:
            text = text + extra + '\n'
        with self.assertRaises(ValueError):
            arm.verify_trace(text, exp)

    def test_negative_cases_forbid_success(self):
        for case in arm.NEGATIVE_CASES:
            exp = expectation(case)
            self.assertNotEqual(exp.kind, 1)
            self.assertNotIn(exp.stop_addr('_thread_bootstrap'), exp.events)
            with self.assertRaises(ValueError):
                arm.verify_frame(blob('arminit'), exp)
            bad = list(exp.events)
            bad.insert(-1, exp.stop_addr('_thread_bootstrap'))
            with self.assertRaises(ValueError):
                arm.verify_trace(trace_text(bad), exp)
        for case in ('arminit', 'arminitargs'):
            exp = expectation(case)
            self.assertEqual(exp.kind, 1)
            self.assertEqual(blob(case).count(arm.SUCCESS_MARK), 1)
        self.assertNotIn(arm.SUCCESS_MARK, blob('arminitmap'))
        self.assertNotIn(arm.SUCCESS_MARK, blob('arminitreloc'))
        self.assertNotIn(arm.SUCCESS_MARK, blob('arminittree'))

    def test_scenario_negatives(self):
        map_exp = expectation('arminitmap')
        bad = list(map_exp.events)
        vector_index = bad.index(arm.V + arm.VECTORS)
        bad[vector_index] = arm.V + arm.VECTORS + 0x80
        with self.assertRaises(ValueError):
            arm.verify_trace(trace_text(bad), map_exp)
        reloc = expectation('arminitreloc')
        for tail in ([reloc.stop_addr('_thread_bootstrap'), arm.RAM + arm.REPORT_END],
                     [reloc.stop_addr('_Assert'), arm.RAM + arm.REPORT_END]):
            bad = list(reloc.events[:-2]) + tail
            with self.assertRaises(ValueError):
                arm.verify_trace(trace_text(bad), reloc)
        tree_exp = expectation('arminittree')
        P = tree_exp.func_addr('_PE_init_platform')
        bad = list(tree_exp.events)
        bad[-1:-1] = [P + 0x36c]
        with self.assertRaises(ValueError):
            arm.verify_trace(trace_text(bad), tree_exp)

    # ---- F1/F7 process and preflight ------------------------------------
    def test_boot_preflight_requires_before_inputs(self):
        original_require = arm.build_manifest.require
        def failing_require(targets):
            raise build_manifest.StaleBuild(build_manifest.RUN_HEADER, [], [])
        arm.build_manifest.require = failing_require
        try:
            with mock.patch.object(arm, 'Expectation',
                                   side_effect=AssertionError('input read')):
                with mock.patch.object(arm, 'Layout',
                                       side_effect=AssertionError('generator used')):
                    with mock.patch.object(arm.subprocess, 'Popen',
                                           side_effect=AssertionError('process started')):
                        with self.assertRaises(build_manifest.StaleBuild):
                            arm.boot('arminit')
        finally:
            arm.build_manifest.require = original_require

    def test_missing_input_reports_relative_path_and_command(self):
        with self.assertRaises(ValueError) as ctx:
            arm.read_blob('out/integration/__missing_input__')
        text = str(ctx.exception)
        self.assertIn('out/integration/__missing_input__', text)
        self.assertIn('python3 -c "import xnu_arminit; xnu_arminit.build()"', text)
        self.assertNotIn(str(arm.ROOT), text)
        self.assertFalse(os.path.isabs(text.split()[2].rstrip(';')))
        # Moving mock.adt away makes boot fail in preflight with relative paths.
        mock_adt = arm.ROOT / 'out/integration/mock.adt'
        backup = mock_adt.with_name('mock.adt.redtest')
        if mock_adt.is_file():
            mock_adt.rename(backup)
            try:
                with self.assertRaises(build_manifest.StaleBuild) as stale:
                    arm.boot('arminit')
                message = str(stale.exception)
                self.assertIn('out/integration/mock.adt missing', message)
                self.assertIn('Rebuild in this order:', message)
                self.assertIn('python3 diagnostic_sources.py --entry', message)
                self.assertIn('python3 -c "import xnu_arminit; xnu_arminit.build()"', message)
                self.assertNotIn(str(arm.ROOT), message)
            finally:
                backup.rename(mock_adt)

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
                self.values = {'kind': kind}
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
                results = arm.run()
        finally:
            arm.build_manifest.require = original_require
            arm.boot = original_boot
        self.assertEqual(len(results), len(arm.CASES))
        self.assertEqual(calls, [('require', images)] +
                         [('boot', case) for case in arm.CASES])
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), len(arm.CASES))
        self.assertIn('arminit', lines[0])
        self.assertIn('arminitreloc', lines[3])

    def test_build_finish_only_after_all_images_verified(self):
        finished = []
        with mock.patch.object(arm.build_manifest, 'begin'), \
                mock.patch.object(arm.build_manifest, 'finish',
                                  side_effect=lambda *a: finished.append(a)), \
                mock.patch.object(arm, 'Layout', return_value=object()), \
                mock.patch.object(arm, 'prepare_constants',
                                  return_value=(b't', b's', 0, 1)), \
                mock.patch.object(arm, 'generate_elf',
                                  side_effect=lambda case, *a: Path('out/virt/' + case + '.elf')), \
                mock.patch.object(arm, 'Expectation', side_effect=lambda case: object()), \
                mock.patch.object(arm, 'check_elf',
                                  side_effect=[None, ValueError('second image bad')]):
            with self.assertRaises(ValueError):
                arm.build()
        self.assertEqual(finished, [])

    def test_boot_process_contract(self):
        if not HAVE_IMAGES:
            self.skipTest('run xnu_arminit.build()')
        exp = expectation('arminit')
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        frame_path = tmp / 'frame.txt'
        trace_path = tmp / 'trace.txt'
        frame_path.write_bytes(exp.expected_frame().encode('ascii'))
        trace_path.write_bytes(trace_text(exp.events, filler=True, symbol=True).encode('ascii'))
        script = tmp / 'qemu-system-aarch64'
        script.write_text('''#!%s
import os, signal, sys, time
mode = os.environ.get('FAKE_MODE', 'valid')
args = sys.argv[1:]
trace_path = None
for i, a in enumerate(args):
    if a == '-D':
        trace_path = args[i + 1]
frame = open(os.environ['FAKE_FRAME'], 'rb').read()
trace = open(os.environ['FAKE_TRACE'], 'rb').read()
def good(sig, frame_obj):
    sys.stderr.write('qemu-system-aarch64: terminating on signal 15 from pid %%d (<unknown process>)\\n' %% os.getppid())
    sys.stderr.flush()
    os._exit(0)
signal.signal(signal.SIGTERM, good)
if mode == 'exit7':
    os.write(1, frame); open(trace_path, 'wb').write(trace); sys.exit(7)
if mode == 'exit0':
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    os.write(1, frame); open(trace_path, 'wb').write(trace); os._exit(0)
if mode == 'cr':
    os.write(1, frame[:5] + b'\\r' + frame[5:]); open(trace_path, 'wb').write(trace)
elif mode == 'extra':
    os.write(1, frame + b'X\\n'); open(trace_path, 'wb').write(trace)
elif mode == 'delayed':
    os.write(1, frame); time.sleep(0.5); open(trace_path, 'wb').write(trace)
elif mode == 'no_end':
    os.write(1, frame); open(trace_path, 'wb').write(trace.replace(b'4007cc40', b'4007c000'))
elif mode == 'ignore':
    os.write(1, frame); open(trace_path, 'wb').write(trace)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
elif mode == 'bad_stderr':
    os.write(1, frame); open(trace_path, 'wb').write(trace)
    def bad(sig, frame_obj):
        sys.stderr.write('qemu-system-aarch64: terminating on signal 15 from pid 1 (<unknown process>)\\n')
        sys.stderr.flush(); os._exit(0)
    signal.signal(signal.SIGTERM, bad)
elif mode == 'noise':
    os.write(1, frame); open(trace_path, 'wb').write(trace)
    sys.stderr.write('qemu: extra diagnostic\\n'); sys.stderr.flush()
else:
    os.write(1, frame); open(trace_path, 'wb').write(trace)
while True:
    time.sleep(0.05)
''' % sys.executable)
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        old_path = os.environ.get('PATH', '')
        old_env = {k: os.environ.get(k) for k in ('FAKE_MODE', 'FAKE_FRAME', 'FAKE_TRACE')}
        os.environ['PATH'] = str(tmp) + os.pathsep + old_path
        os.environ['FAKE_FRAME'] = str(frame_path)
        os.environ['FAKE_TRACE'] = str(trace_path)
        try:
            for mode in ('exit7', 'cr', 'extra', 'bad_stderr', 'noise'):
                os.environ['FAKE_MODE'] = mode
                with self.subTest(mode=mode):
                    with self.assertRaises(ValueError):
                        arm.boot('arminit', timeout=5)
            os.environ['FAKE_MODE'] = 'exit0'
            result = arm.boot('arminit', timeout=5)
            self.assertEqual(result.termination, 'exit')
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.values['kind'], 1)
            os.environ['FAKE_MODE'] = 'valid'
            result = arm.boot('arminit', timeout=5)
            self.assertEqual(result.termination, 'signal')
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.events, exp.events)
            os.environ['FAKE_MODE'] = 'delayed'
            result = arm.boot('arminit', timeout=5)
            self.assertEqual(result.termination, 'signal')
            os.environ['FAKE_MODE'] = 'no_end'
            with self.assertRaises(ValueError):
                arm.boot('arminit', timeout=0.6)
            os.environ['FAKE_MODE'] = 'ignore'
            with self.assertRaises(ValueError):
                arm.boot('arminit', timeout=0.6)
        finally:
            os.environ['PATH'] = old_path
            for key, value in old_env.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_documentation_matches_objects(self):
        text = Path('ARM-INIT.md').read_text()
        xnu = Path('XNU.md').read_text()
        self.assertIn('0x98', text)
        self.assertNotIn('__data`） | 取地址', text)
        self.assertIn('0x36c', text)
        self.assertNotIn('0x5b4', text)
        self.assertNotIn('容量 25', text)
        self.assertNotIn('其余 15 项', text)
        self.assertNotIn('lines 1020', text)
        self.assertIn('__const', text)
        self.assertIn('__common', text)
        self.assertIn('sources', text)
        self.assertIn('startup_phase', text)
        self.assertIn('停点 4', text)
        self.assertIn('--arminit', xnu)
        self.assertNotIn('当前阶段：**T-2-1 已完成**', text)
        self.assertNotIn('尚无 QEMU 结果', text)
        self.assertIn('cpu_io_recompile', text)
        self.assertIn('guard', text)


@unittest.skipUnless(HAVE_OBJECTS and HAVE_IMAGES and HAVE_QEMU,
                     'run xnu_arminit.build() and install QEMU')
class RealRuns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = {case: real(case) for case in arm.CASES}

    def test_real_observations_and_window(self):
        for case in arm.CASES:
            exp = expectation(case)
            res = self.runs[case]
            with self.subTest(case=case):
                self.assertEqual(res.case, case)
                self.assertEqual(res.termination, 'signal')
                self.assertEqual(res.returncode, 0)
                self.assertEqual(res.values['kind'], exp.kind)
                self.assertEqual(res.values['guards'], 0xff)
                self.assertEqual(res.values['scenario'], arm.SCENARIO[case])
                self.assertEqual(res.values['length'], arm.WINDOW_SIZE)
                self.assertEqual(res.events, exp.events)
                self.assertEqual(res.window, exp.win_bytes)
                self.assertIsNone(arm.compare_window(res.window, exp.win_bytes))
                self.assertGreaterEqual(res.trace.rewinds, 0)
                self.assertGreaterEqual(len(res.events), 21)
                if exp.kind == 1:
                    self.assertEqual(res.values['ok'], 1)
                    text = (arm.ROOT / 'out' / f'arminit-{case}.log').read_text()
                    self.assertEqual(text.count(arm.SUCCESS_MARK), 1)
                else:
                    self.assertEqual(res.values['ok'], 0)
                    text = (arm.ROOT / 'out' / f'arminit-{case}.log').read_text()
                    self.assertNotIn(arm.SUCCESS_MARK, text)

    def test_real_window_byte_flips(self):
        for case in arm.CASES:
            exp = expectation(case)
            res = self.runs[case]
            work = bytearray(res.window)
            with self.subTest(case=case):
                for pos in range(arm.WINDOW_SIZE):
                    work[pos] ^= 1
                    with self.assertRaises(ValueError):
                        arm.compare_window(work, exp.win_bytes)
                    work[pos] ^= 1
                self.assertIsNone(arm.compare_window(work, exp.win_bytes))
                other = expectation('arminitargs' if case == 'arminit' else 'arminit')
                with self.assertRaises(ValueError):
                    arm.compare_window(res.window, other.win_bytes)

    def test_real_frame_mutations(self):
        exp = expectation('arminit')
        text = (arm.ROOT / 'out' / 'arminit-arminit.log').read_text()
        values, data = arm.verify_frame(text, exp)
        self.assertEqual(data, self.runs['arminit'].window)
        self.assertEqual(values['kind'], 1)
        other = (arm.ROOT / 'out' / 'arminit-arminitargs.log').read_text()
        with self.assertRaises(ValueError):
            arm.verify_frame(other, exp)
        with self.assertRaises(ValueError):
            arm.verify_frame(text[:-20], exp)
        lines = text[:-1].split('\n')
        base_row = 2 + len(arm.FRAME_FIELDS)
        original_row = lines[base_row + 10]
        row_bytes = bytearray.fromhex(original_row)
        row_bytes[0] ^= 0x10
        lines[base_row + 10] = bytes(row_bytes).hex()
        with self.assertRaises(ValueError):
            arm.verify_frame('\n'.join(lines) + '\n', exp)
        lines[base_row + 10] = original_row
        arm.verify_frame('\n'.join(lines) + '\n', exp)
        guard_row = 1 + arm.FRAME_ORDER.index('guards')
        fields = text[:-1].split('\n')
        fields[guard_row] = 'guards=%016x' % (0xff ^ 1)
        with self.assertRaises(ValueError):
            arm.verify_frame('\n'.join(fields) + '\n', exp)

    def test_ac11_arminit(self):
        res = self.runs['arminit']
        exp = expectation('arminit')
        values, win = res.values, res.window
        self.assertEqual(values['kind'], 1)
        self.assertEqual(values['lr'], arm.V + arm.A_OFF + 0x6c8)
        self.assertEqual(values['cnktctl'], 0x4f)
        self.assertEqual(struct.unpack_from('<I', win, exp.data_off['_arm64_eventi'])[0], 4)
        self.assertEqual(struct.unpack_from('<I', win, exp.data_off['_topology_info'] + 4)[0], 8)
        clusters = exp.data_off['_topology_cluster_array']
        self.assertEqual(struct.unpack_from('<Q', win, clusters + 0x10)[0], 0x0f)
        self.assertEqual(struct.unpack_from('<Q', win, clusters + 0x48 + 0x10)[0], 0xf0)
        # CPU slot table entry is derived from the boot CPU and input bases.
        C = exp.addr('_percpu_slot_cpu_data')
        phys, virt = arm.cpu_slot_pair(C, exp.virt_base, exp.phys_base)
        entry = exp.data_off['_CpuDataEntries'] + exp.boot_cpu_id * 16
        self.assertEqual(struct.unpack_from('<QQ', win, entry), (phys, virt))
        table = exp.data_off['_CpuDataEntries']
        self.assertEqual(win[table + 16:table + 0x80], bytes(0x70))
        mutated = bytearray(win)
        mutated[exp.data_off['_topology_cpu_array'] + 0x10] ^= 1
        with self.assertRaises(ValueError):
            arm.compare_window(mutated, exp.win_bytes)

    def test_ac12_arminitargs(self):
        res = self.runs['arminitargs']
        exp = expectation('arminitargs')
        values, win = res.values, res.window
        self.assertEqual(res.events, exp.events)
        self.assertEqual(values['kind'], 1)
        self.assertEqual(values['lr'], arm.V + arm.A_OFF + 0x6c8)
        self.assertEqual(values['cnktctl'], 0x7f)
        self.assertEqual(struct.unpack_from('<I', win, exp.data_off['_arm64_eventi'])[0], 7)
        self.assertEqual(struct.unpack_from('<I', win, exp.data_off['_topology_info'] + 4)[0], 4)
        self.assertEqual(struct.unpack_from('<I', win, exp.data_off['_topology_info'] + 0xc)[0], 1)
        cpu_array = win[exp.data_off['_topology_cpu_array']:
                        exp.data_off['_topology_cpu_array'] + 0x3c0]
        self.assertEqual(bytes(cpu_array[4 * 0x78:]), bytes(0x78 * 4))
        self.assertEqual(struct.unpack_from(
            '<Q', win, exp.data_off['_topology_cluster_array'] + 0x10)[0], 0x0f)
        mutated = bytearray(win)
        mutated[exp.data_off['_arm64_eventi']] = 4
        with self.assertRaises(ValueError):
            arm.compare_window(mutated, exp.win_bytes)

    def test_ac13_arminitmap(self):
        res = self.runs['arminitmap']
        exp = expectation('arminitmap')
        values, win = res.values, res.window
        self.assertEqual(values['kind'], 8)
        self.assertEqual(values['esr'], 0x96000046)
        self.assertEqual(values['far'], arm.F)
        self.assertEqual(values['elr'], arm.V + arm.A_OFF + 0x6c0)
        self.assertEqual(values['lr'], arm.V + arm.A_OFF + 0x674)
        self.assertEqual(values['sp'], arm.V + arm.S0)
        self.assertEqual(win[exp.data_off['_CpuDataEntries']:
                             exp.data_off['_CpuDataEntries'] + 0x80], bytes(0x80))
        mutated = bytearray(win)
        mutated[exp.data_off['_CpuDataEntries'] + 8] = 0xa0
        with self.assertRaises(ValueError):
            arm.compare_window(mutated, exp.win_bytes)
        with self.assertRaises(ValueError):
            arm.verify_frame(blob('arminit'), exp)

    def test_ac14_arminitreloc(self):
        res = self.runs['arminitreloc']
        base = self.runs['arminit']
        exp = expectation('arminitreloc')
        values, win = res.values, res.window
        self.assertEqual(values['kind'], 2)
        self.assertEqual(values['lr'], arm.V + arm.A_OFF + 0xab4)
        self.assertEqual(values['cnktctl'], 0x4f)
        self.assertEqual(values['sp'], arm.V + arm.S0)
        L = layout()
        diff = {i for i in range(arm.WINDOW_SIZE) if win[i] != base.window[i]}
        allowed = set()
        ranges = [(exp.data_off['_page_shift_user32'], 4),
                  (exp.data_off['_PAGE_SHIFT_CONST'], 4),
                  (exp.data_off['_master_cpu'], 4),
                  (exp.data_off['_CpuDataEntries'], 0x80),
                  (exp.data_off['_percpu_slot_cpu_data'] + 0x0, 2),
                  (exp.data_off['_percpu_slot_cpu_data'] + 0x10, 0x18),
                  (exp.data_off['_topology_cpu_array'], 0x3c0),
                  (exp.data_off['_topology_cluster_array'], 0x90),
                  (exp.data_off['_topology_info'], 0x58),
                  (exp.data_off['_cluster_offsets'], 0x10)]
        for start, length in ranges:
            allowed.update(range(start, start + length))
        self.assertTrue(diff)
        self.assertTrue(diff <= allowed)
        for name in ('_PE_state', '_gPEClockFrequencyInfo', '_gPESoCDeviceTypeBuffer',
                     '_gPESoCDeviceType', '_gPESoCBasePhys', '_gTargetTypeBuffer',
                     '_gModelTypeBuffer', '_arm64_eventi', '_DTRootNode', '_DTSize',
                     '_DTEnd', '_DTInitialized', '_const_boot_args', '_vm_kernel_slide'):
            start = exp.data_off[name]
            length = {'_gPEClockFrequencyInfo': 0xc8, '_PE_state': 0xb0,
                      '_gPESoCDeviceTypeBuffer': 0x20, '_const_boot_args': 0x480,
                      '_arm64_eventi': 4}.get(name, 8)
            self.assertEqual(win[start:start + length],
                             base.window[start:start + length], name)
        self.assertEqual(len(res.events), 82)
        self.assertEqual(len(base.events), 87)

    def test_ac15_arminittree(self):
        res = self.runs['arminittree']
        exp = expectation('arminittree')
        values, win = res.values, res.window
        self.assertEqual(values['kind'], 8)
        self.assertEqual(values['esr'], 0x96000006)
        self.assertEqual(values['far'], arm.F)
        self.assertEqual(values['elr'], arm.V + exp.func['_find_entry'] + 0x44)
        self.assertEqual(values['lr'], arm.V + exp.func['_pe_arm_get_soc_base_phys'] + 0x24)
        self.assertEqual(values['sp'], arm.V + 0x35d90)
        self.assertEqual(struct.unpack_from('<Q', win, exp.data_off['_DTRootNode'])[0], arm.F)
        self.assertEqual(struct.unpack_from('<Q', win, exp.data_off['_DTSize'])[0], len(exp.tree))
        self.assertEqual(struct.unpack_from('<Q', win, exp.data_off['_DTEnd'])[0],
                         arm.F + len(exp.tree))
        start = exp.data_off['_gPEClockFrequencyInfo']
        self.assertEqual(win[start:start + 0xc8], bytes(0xc8))
        self.assertEqual(struct.unpack_from('<I', win, exp.data_off['_arm64_eventi'])[0],
                         0xffffffff)
        data = IMAGES[arm.CASES.index('arminittree')].read_bytes()
        self.assertEqual(data.count(exp.tree), 1)
        mutated = bytearray(win)
        struct.pack_into('<Q', mutated, exp.data_off['_DTSize'], len(exp.tree) - 4)
        with self.assertRaises(ValueError):
            arm.compare_window(mutated, exp.win_bytes)


if __name__ == '__main__':
    unittest.main()
