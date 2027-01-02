"""Host model, strict linker, frame and trace checks for the arm_init chain."""
import copy
import hashlib
import json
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
        exp = arm.Expectation(case)
        index = arm.CASES.index(case)
        if IMAGES[index].is_file():
            arm.check_elf(IMAGES[index], case, exp)
        _EXPECTATIONS[case] = exp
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
        lines.append(line(arm.RAM + arm.ENTRY, 'text' if symbol else ''))
    high_filler = False
    for index, pc in enumerate(events):
        if filler and index and not high_filler and arm.V <= pc < arm.V + arm.IMAGE_END:
            lines.append(line(arm.V + arm.STOP_ENTRY + 4, 'text' if symbol else ''))
            high_filler = True
        if (filler and index == len(events) - 1 and pc == arm.RAM + arm.REPORT_END):
            lines.append(line(arm.RAM + arm.REPORT + 0x40, 'text' if symbol else ''))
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
        self.assertEqual(exp.code_end, L.code_end)
        self.assertEqual(exp.window_end, L.window_end)
        self.assertEqual(exp.raw_code, bytes(L.code))
        self.assertEqual(exp.raw_arminit, bytes(L.arminit))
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

    def test_contract_rejects_pinned_instruction_and_addend_mutations(self):
        """Review r2 finding 2: full instruction word and ADDEND flags are pinned."""
        L = layout()

        def reject_object(obj, mutator):
            data = bytearray((OBJECTS / (obj + '.o')).read_bytes())
            mutator(data)
            mods = copy.deepcopy(L.modules)
            mods[obj] = arm.parse_macho(bytes(data))
            with self.assertRaises(ValueError):
                L.validate_objects(mods)

        def unit_base(m, name):
            if name == '_arm_init':
                return arm.find_symbol(m, '_arm_init')[2]
            return arm.function_span(m, name)[0]

        def mutate_word(obj, name, rel, new_word=None, transform=None):
            m = L.modules[obj]
            base = unit_base(m, name)
            text = m['sections'][0]['offset']

            def mutate(data):
                pos = text + base + rel
                word, = struct.unpack_from('<I', data, pos)
                struct.pack_into('<I', data, pos,
                                 transform(word) if transform else new_word)
            return mutate

        def mutate_addend_info(obj, name, rel, new_info):
            m = L.modules[obj]
            base = unit_base(m, name)
            sec = m['sections'][0]
            target = base + rel

            def mutate(data):
                for i in range(sec['nreloc']):
                    pos = sec['reloff'] + 8 * i
                    addr, info = struct.unpack_from('<II', data, pos)
                    if addr == target and (info >> 28) == arm.ADDEND:
                        struct.pack_into('<I', data, pos + 4, new_info)
                        return
                raise AssertionError('ADDEND record not found')
            return mutate

        pe = L.modules['pe']
        pe_base = arm.function_span(pe, '_PE_init_platform')[0]
        reloc = {rec[0]: rec for rec in arm.RELOC_CONTRACT[('pe', '_PE_init_platform')]
                 if rec[1] != arm.ADDEND}
        with self.subTest(mutation='pe.P+c8 addend pcrel'):
            reject_object('pe', mutate_addend_info('pe', '_PE_init_platform', 0xc8,
                                                    0xa5000098))
        with self.subTest(mutation='pe.P+c8 addend width'):
            reject_object('pe', mutate_addend_info('pe', '_PE_init_platform', 0xc8,
                                                    0xa6000098))
        with self.subTest(mutation='pe.P+c8 addend extern'):
            reject_object('pe', mutate_addend_info('pe', '_PE_init_platform', 0xc8,
                                                    0xac000098))
        with self.subTest(mutation='pe.P+c8 addend value'):
            reject_object('pe', mutate_addend_info('pe', '_PE_init_platform', 0xc8,
                                                    0xa4000099))
        self.assertIn(0x40, reloc)
        with self.subTest(mutation='pe.P+40 BL immediate'):
            reject_object('pe', mutate_word('pe', '_PE_init_platform', 0x40,
                                             new_word=0x94000001))
        with self.subTest(mutation='pe.P+60 load instead of store'):
            reject_object('pe', mutate_word('pe', '_PE_init_platform', 0x60,
                                             new_word=0xb9400180))
        with self.subTest(mutation='pe.P+60 nonzero pageoff immediate'):
            reject_object('pe', mutate_word(
                'pe', '_PE_init_platform', 0x60,
                transform=lambda w: w | (1 << 10)))
        with self.subTest(mutation='pe.P+44 nonzero adrp immediate'):
            def add_adrp_imm(w):
                return w | (1 << 5)
            reject_object('pe', mutate_word('pe', '_PE_init_platform', 0x44,
                                             transform=add_adrp_imm))
        with self.subTest(mutation='arm_init.A+688 add instead of ldr'):
            reject_object('arm_init', mutate_word('arm_init', '_arm_init', 0x688,
                                                  new_word=0x91000108))
        with self.subTest(mutation='arm_init.A+688 store instead of ldr'):
            reject_object('arm_init', mutate_word('arm_init', '_arm_init', 0x688,
                                                  new_word=0xf9000108))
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

    def test_scenario_constant_matrix_and_tree_state(self):
        specs = {
            'arminit': dict(kind=1, cnk=0x4f, eventi=4, sp=arm.V + arm.S0, cores=8,
                            masks=(0x0f, 0xf0), lr=arm.V + arm.A_OFF + 0x6c8,
                            cluster_offsets=(0, arm.M64)),
            'arminitargs': dict(kind=1, cnk=0x7f, eventi=7, sp=arm.V + arm.S0, cores=4,
                                masks=(0x0f, 0), lr=arm.V + arm.A_OFF + 0x6c8,
                                cluster_offsets=(0, arm.M64)),
            'arminitmap': dict(kind=8, cnk=0x4f, eventi=4, sp=arm.V + arm.S0, cores=8,
                               masks=(0x0f, 0xf0), lr=arm.V + arm.A_OFF + 0x674,
                               cluster_offsets=(0, arm.M64)),
            'arminitreloc': dict(kind=2, cnk=0x4f, eventi=4, sp=arm.V + arm.S0, cores=0,
                                 masks=(0, 0), lr=arm.V + arm.A_OFF + 0xab4,
                                 cluster_offsets=(0, 0)),
            'arminittree': dict(kind=8, cnk=0, eventi=None, sp=arm.V + 0x35d90, cores=0,
                                masks=(0, 0),
                                lr=arm.V + arm.FIXED_FUNC['_pe_arm_get_soc_base_phys'] + 0x24,
                                cluster_offsets=(0, 0)),
        }
        off = arm.FIXED_DATA
        for case, spec in specs.items():
            exp = expectation(case)
            win = exp.win_bytes
            with self.subTest(case=case):
                self.assertEqual(exp.kind, spec['kind'])
                self.assertEqual(exp.registers['sp'], spec['sp'])
                self.assertEqual(exp.registers['lr'], spec['lr'])
                self.assertEqual(exp.registers['cnktctl'], spec['cnk'])

                def word32(name, delta):
                    return struct.unpack_from('<I', win, off[name] + delta)[0]

                if spec['cores']:
                    self.assertEqual(word32('_topology_info', 4), spec['cores'])
                    self.assertEqual(word32('_topology_cpu_array', 0), 0)
                    self.assertEqual(word32('_topology_cpu_array', 0x10), 1)
                if spec['eventi'] is not None:
                    self.assertEqual(word32('_arm64_eventi', 0), spec['eventi'])
                masks = tuple(struct.unpack_from(
                    '<Q', win, off['_topology_cluster_array'] + i * 0x48 + 0x10)[0]
                    for i in range(2))
                self.assertEqual(masks, spec['masks'])
                self.assertEqual(struct.unpack_from('<QQ', win, off['_cluster_offsets']),
                                 spec['cluster_offsets'])
                self.assertEqual(exp.hashes()['tree'],
                                 arm.Expectation.hash_bytes(exp.tree))
        for case in ('arminit', 'arminitargs', 'arminitmap'):
            exp = expectation(case)
            got = exp.got_values(case)
            with self.subTest(case=case, stacks=True):
                self.assertEqual(got['_intstack_top'], arm.V + arm.INT_STACK)
                self.assertEqual(got['_excepstack_top'], arm.V + arm.EXCEP_STACK)
        base = expectation('arminit').win_bytes
        tree_win = expectation('arminittree').win_bytes
        pe = off['_PE_state']
        diffs = [i for i in range(0xb0) if tree_win[pe + i] != base[pe + i]]
        self.assertEqual(diffs, [0x99, 0x9b])
        self.assertEqual(struct.unpack_from('<Q', tree_win, pe + 0x98)[0], arm.F)

    def test_host_window_constant_positions(self):
        off = arm.FIXED_DATA
        exp = expectation('arminit')
        args = expectation('arminitargs')
        self.assertEqual(exp.win_bytes[off['_master_cpu'] + 4], 0xa5)
        self.assertEqual(exp.win_bytes[off['_master_cpu'] + 7], 0xa5)
        self.assertEqual(args.win_bytes[off['_cluster_offsets']], 0)
        self.assertEqual(struct.unpack_from('<QQ', args.win_bytes,
                                            off['_cluster_offsets']), (0, arm.M64))
        start = off['_topology_cpu_array'] + 4 * 0x78
        self.assertEqual(args.win_bytes[start:off['_topology_cpu_array'] + 8 * 0x78],
                         bytes(4 * 0x78))
        self.assertEqual(args.win_bytes[off['_topology_cluster_array'] + 0x48:
                                        off['_topology_cluster_array'] + 0x90],
                         bytes(0x48))
        self.assertEqual(struct.unpack_from('<IIII', exp.win_bytes,
                                            off['_topology_cpu_array']), (0, 0, 0, 0))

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
        for index, name in enumerate(arm.GOT_NAMES):
            def bump_got(b, index=index):
                pos = addr_offset(arm.GOT + 8 * index)
                value, = struct.unpack_from('<Q', b, pos)
                struct.pack_into('<Q', b, pos, value + 8)
            with self.subTest(got=name):
                reject(bump_got)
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
        phdr += struct.pack('<IIQQQQQQ', 1, 5, 0x800, arm.RAM + 0x800, arm.RAM + 0x800,
                            0x1000, 0x1000, 0x1000)
        with self.assertRaisesRegex(ValueError, 'Overlapping load segments'):
            arm.load_elf(bytes(header) + phdr + bytes(0x2000))
        with self.assertRaisesRegex(ValueError, 'Overlapping load segments'):
            arm.check_elf(bytes(header) + phdr + bytes(0x2000), 'arminit',
                          expectation('arminit'))

    def test_linker_encoder_and_target_rejections(self):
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
        for insn, target in ((0xb9000003, 0x101), (0xf9400000, 0x1004),
                             (0x3dc00000, 0x123)):
            with self.subTest(insn=hex(insn)):
                with self.assertRaises(ValueError):
                    L.patch_pageoff(insn, target)
        state = {19: ('_PE_state', arm.PAGE21, 0)}
        with self.assertRaises(ValueError):
            L.require_base(state, 0xf9400268, '_PE_state', arm.PAGEOFF12, 8)
        with self.assertRaises(ValueError):
            L.require_base(state, 0xf9400268, '_other', arm.PAGEOFF12, 0)
        with self.assertRaises(ValueError):
            L.require_base({}, 0xf9400268, '_PE_state', arm.PAGEOFF12, 0)
        with self.assertRaises(ValueError):
            L.require_base(state, 0xf9400268, '_PE_state', arm.GOT_PAGEOFF12, 0)
        with self.assertRaises(ValueError):
            L.target_address('pe', '_missing_symbol', 0)
        with self.assertRaises(ValueError):
            L.patch_unit(('pe', '_PE_init_platform'), arm.CODE, bytes(16), 'arminit')

    def test_relocation_table_mutations_rejected(self):
        L = layout()
        pe0 = (OBJECTS / 'pe.o').read_bytes()
        m0 = L.modules['pe']
        base = arm.function_span(m0, '_PE_init_platform')[0]
        sec = m0['sections'][0]

        def record_pos(data, rel, kind):
            for i in range(sec['nreloc']):
                pos = sec['reloff'] + 8 * i
                addr, info = struct.unpack_from('<II', data, pos)
                if addr == base + rel and (info >> 28) == kind:
                    return pos, info
            raise AssertionError('record not found')

        def reject(label, mutator):
            data = bytearray(pe0)
            mutator(data)
            mods = copy.deepcopy(L.modules)
            mods['pe'] = arm.parse_macho(bytes(data))
            with self.subTest(mutation=label):
                with self.assertRaises(ValueError):
                    L.validate_objects(mods)

        def zero_symbol(data):
            pos, info = record_pos(data, 0x40, arm.BRANCH26)
            struct.pack_into('<I', data, pos + 4, info & 0xff000000)

        def addend_99(data):
            pos, info = record_pos(data, 0xc8, arm.ADDEND)
            struct.pack_into('<I', data, pos + 4, (info & 0xff000000) | 0x99)

        mods = copy.deepcopy(L.modules)
        idx = next(i for i, item in enumerate(mods['pe']['relocs'][1])
                   if item[0] == base + 0x40)
        item = mods['pe']['relocs'][1][idx]
        mods['pe']['relocs'][1][idx] = (item[0], 99) + item[2:]
        with self.subTest(mutation='unknown kind 99'):
            with self.assertRaises(ValueError):
                L.validate_objects(mods)
        reject('symbol index 0', zero_symbol)
        reject('addend 0x99', addend_99)
        mods = copy.deepcopy(L.modules)
        dup = next(i for i, item in enumerate(mods['pe']['relocs'][1])
                   if item[0] == base + 0x40)
        mods['pe']['relocs'][1].append(mods['pe']['relocs'][1][dup])
        with self.subTest(mutation='duplicate site'):
            with self.assertRaises(ValueError):
                L.validate_objects(mods)
        with self.subTest(mutation='short patch input'):
            with self.assertRaises(ValueError):
                L.patch_unit(('pe', '_PE_init_platform'), arm.CODE, bytes(4), 'arminit')
        mods = copy.deepcopy(L.modules)
        idx = next(i for i, s in enumerate(mods['pe']['syms'])
                   if s['name'] == '_PE_init_platform')
        mods['pe']['syms'].append(dict(mods['pe']['syms'][idx]))
        with self.subTest(mutation='duplicate symbol definition'):
            with self.assertRaises(ValueError):
                L.validate_objects(mods)
        mods = copy.deepcopy(L.modules)
        mods['pe']['sections'][0]['sect'] = '__data'
        with self.subTest(mutation='wrong section name'):
            with self.assertRaises(ValueError):
                L.validate_objects(mods)
        strnlen = bytearray((OBJECTS / 'strnlen.o').read_bytes())
        m = L.modules['strnlen']
        sec = m['sections'][0]
        strnlen[sec['offset']:sec['offset'] + 16] = bytes(16)
        mods = copy.deepcopy(L.modules)
        mods['strnlen'] = arm.parse_macho(bytes(strnlen))
        with self.subTest(mutation='strnlen head mask truncated'):
            with self.assertRaises(ValueError):
                L.validate_objects(mods)
        strnlen = bytearray((OBJECTS / 'strnlen.o').read_bytes())
        struct.pack_into('<I', strnlen, sec['offset'] + 0xd0, 0xd503201f)
        mods = copy.deepcopy(L.modules)
        mods['strnlen'] = arm.parse_macho(bytes(strnlen))
        with self.subTest(mutation='strnlen ADR replaced'):
            with self.assertRaises(ValueError):
                L.validate_objects(mods)

    def test_macho_parser_rejections(self):
        data = (OBJECTS / 'pe.o').read_bytes()
        with self.assertRaises(ValueError):
            arm.parse_macho(data[:10])
        broken = bytearray(data)
        struct.pack_into('<I', broken, 4, 0x1000007)
        with self.assertRaises(ValueError):
            arm.parse_macho(bytes(broken))
        broken = bytearray(data)
        magic, cpu, _, kind, count, size, _, _ = struct.unpack_from('<8I', broken)
        pos = 32
        while pos < 32 + size:
            cmd, n = struct.unpack_from('<II', broken, pos)
            if cmd == 0x32:
                struct.pack_into('<I', broken, pos + 8, 0)
                break
            pos += n
        with self.assertRaises(ValueError):
            arm.parse_macho(bytes(broken))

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

    def test_generator_mutations_leave_expectation_unchanged_and_fail_check_elf(self):
        """Review r2 finding 1: pin layout/targets and reject broken generator output."""
        cases = ('arminit', 'arminitreloc')

        def snapshot():
            result = {}
            for case in cases:
                exp = arm.Expectation(case)
                result[case] = (
                    exp.hashes(),
                    hashlib.sha256(exp.win_bytes).hexdigest(),
                    tuple(exp.events),
                    hashlib.sha256(exp.expected_low_image()).hexdigest())
            return result

        baseline = snapshot()
        data = IMAGES[0].read_bytes()
        ph = struct.unpack_from('<Q', data, 32)[0]
        seg_off, vaddr = struct.unpack_from('<QQ', data, ph + 8)

        def offset(addr):
            return seg_off + (addr - vaddr)

        def with_payload(layout, case='arminit', words=()):
            image = bytearray(data)
            for addr, blob in (
                    (arm.CODE, layout.patched_code()),
                    (arm.WINDOW, bytes(layout.win)),
                    (arm.GOT, b''.join(struct.pack('<Q', layout.got_values(case)[name])
                                       for name in layout.got_names)),
                    (arm.A_OFF, layout.patched_arminit(case))):
                pos = offset(arm.RAM + addr)
                image[pos:pos + len(blob)] = blob
            for addr, word in words:
                struct.pack_into('<I', image, offset(arm.RAM + addr), word)
            return bytes(image)

        def reject(name, payload):
            with self.subTest(mutation=name):
                with self.assertRaises(ValueError):
                    arm.check_elf(payload, 'arminit', expectation('arminit'))

        def bad_align(value, alignment):
            result = (value + alignment - 1) & ~(alignment - 1)
            return result + 16 if value == arm.WINDOW else result

        with mock.patch.object(arm, 'align_up', bad_align):
            self.assertEqual(snapshot(), baseline)
            reject('align_up', with_payload(arm.Layout()))

        original_literals = arm.Layout.literal_symbols

        def reversed_literals(self):
            return list(reversed(original_literals(self)))

        with mock.patch.object(arm.Layout, 'literal_symbols', reversed_literals):
            self.assertEqual(snapshot(), baseline)
            reject('layout planning', with_payload(arm.Layout()))

        original_got = arm.Layout.got_values

        def bad_got(self, case):
            values = original_got(self, case)
            values['_PE_state'] = (values['_PE_state'] + 8) & arm.M64
            return values

        with mock.patch.object(arm.Layout, 'got_values', bad_got):
            self.assertEqual(snapshot(), baseline)
            reject('GOT generation', with_payload(arm.Layout()))

        original_target = arm.Layout.target_address

        def bad_target(self, obj, sym, addend=0):
            value = original_target(self, obj, sym, addend)
            return value + 4 if sym == '_ml_page_protection_type' else value

        with mock.patch.object(arm.Layout, 'target_address', bad_target):
            self.assertEqual(snapshot(), baseline)
            reject('symbol resolution', with_payload(arm.Layout()))

        def bad_branch(self, insn, pc, target):
            if (insn & 0x7c000000) != 0x14000000:
                raise ValueError('Not a branch instruction')
            delta = target - pc
            if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
                raise ValueError('BRANCH26 out of range')
            return (insn & 0xfc000000) | (((delta // 4) + 1) & 0x3ffffff)

        site = arm.FIXED_FUNC['_PE_init_platform'] + 0x40
        pc_off = arm.FIXED_FUNC['_PE_init_platform'] + 0x40
        target_off = arm.FIXED_FUNC['_ml_page_protection_type']
        base_layout = layout()
        with mock.patch.object(arm.Layout, 'patch_branch', bad_branch):
            self.assertEqual(snapshot(), baseline)
            with self.assertRaises(ValueError):
                arm.Layout()
            wrong = bad_branch(None, 0x94000000, pc_off, target_off)
            reject('instruction encoding', with_payload(
                base_layout, words=[(site, wrong)]))
        self.assertEqual(snapshot(), baseline)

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
                            arm.verify_trace(arm.parse_trace(trace_text(bad), points, exp.report_end), exp)
                    for forbidden_off, before in ((0x27c, 0x230), (0x2d0, 0x2f0)):
                        bad = list(events)
                        idx = bad.index(P + before)
                        bad[idx:idx] = [copy_addr, P + forbidden_off]
                        with self.assertRaises(ValueError):
                            arm.verify_trace(arm.parse_trace(trace_text(bad), points, exp.report_end), exp)
                    for merge in (0x230, 0x320, 0x368):
                        bad = list(events)
                        bad.remove(P + merge)
                        with self.assertRaises(ValueError):
                            arm.verify_trace(arm.parse_trace(trace_text(bad), points, exp.report_end), exp)
                        bad = list(events)
                        idx = bad.index(P + merge)
                        bad.insert(idx, P + merge)
                        with self.assertRaises(ValueError):
                            arm.verify_trace(arm.parse_trace(trace_text(bad), points, exp.report_end), exp)
                else:
                    for merge in (0x230, 0x320, 0x368):
                        self.assertNotIn(P + merge, events)
                    for off in skipped + forbidden:
                        self.assertNotIn(P + off, events)
                text = trace_text(events)
                arm.verify_trace(arm.parse_trace(text, points, exp.report_end), exp)
                # Without the synthetic filler blocks as well.
                arm.verify_trace(arm.parse_trace(trace_text(events, filler=False), points, exp.report_end), exp)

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
            data = arm.parse_trace(valid, points, exp.report_end)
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
        self.assertEqual(arm.parse_trace(candidate, points, exp.report_end).cancels, 1)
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
        self.assertEqual(arm.parse_trace(appended, points, exp.report_end).rewinds, 1)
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
                        arm.verify_trace(arm.parse_trace(trace_text(bad), points_c, exp_c.report_end), exp_c)
                    bad = ev[:index] + [ev[index]] + ev[index:]
                    with self.assertRaises(ValueError):
                        arm.verify_trace(arm.parse_trace(trace_text(bad), points_c, exp_c.report_end), exp_c)
                for index in range(len(ev) - 1):
                    if ev[index] != ev[index + 1]:
                        bad = list(ev)
                        bad[index], bad[index + 1] = bad[index + 1], bad[index]
                        with self.assertRaises(ValueError):
                            arm.verify_trace(arm.parse_trace(trace_text(bad), points_c, exp_c.report_end), exp_c)
                for bad in (ev[:-1], ev[:-2], ev + [arm.RAM + arm.REPORT_END],
                            ev + [arm.V + arm.A_OFF],
                            ev[:-1] + [arm.V + arm.A_OFF, ev[-1]]):
                    with self.assertRaises(ValueError):
                        arm.verify_trace(arm.parse_trace(trace_text(bad), points_c, exp_c.report_end), exp_c)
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
                    arm.verify_trace(arm.parse_trace(trace_text(bad), points, exp.report_end), exp)
        # Folding the whole high sequence onto the physical alias is rejected.
        folded = [arm.RAM + (pc - arm.V) if arm.V <= pc < arm.V + arm.IMAGE_END else pc
                  for pc in events]
        with self.assertRaises(ValueError):
            arm.verify_trace(arm.parse_trace(trace_text(folded), points, exp.report_end), exp)
        # Positive traces tolerate a +6c4 TB entry inside the retained block.
        extra_6c4 = list(events)
        extra_6c4.insert(-2, arm.V + arm.A_OFF + 0x6c4)
        arm.verify_trace(arm.parse_trace(trace_text(extra_6c4), points, exp.report_end), exp)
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
                        arm.verify_trace(arm.parse_trace(trace_text(bad), points_n, exp_n.report_end), exp_n)
            bad = list(ev)
            bad.insert(-1, exp_n.stop_addr('_thread_bootstrap'))
            with self.assertRaises(ValueError):
                arm.verify_trace(arm.parse_trace(trace_text(bad), points_n, exp_n.report_end), exp_n)

    def _reject(self, events, exp, points, extra=None):
        text = trace_text(events)
        if extra:
            text = text + extra + '\n'
        with self.assertRaises(ValueError):
            arm.verify_trace(text, exp)

    def test_trace_stage_bounds_alignment_and_strict_host(self):
        """Review r2 finding 3: real code bounds per phase, alignment and raw hosts."""
        exp = expectation('arminit')
        events = exp.events

        def with_extra(pc):
            bad = list(events)
            bad.insert(-1, pc)
            return trace_text(bad)

        def reject_text(text, label):
            with self.subTest(label=label):
                with self.assertRaises(ValueError):
                    arm.verify_trace(text, exp)

        for pc in (arm.V + 0x7cb80, arm.V + 0x7cc40, arm.V + arm.TRAP + 0x1c,
                   arm.RAM + 0x7fffc, arm.RAM + 0x7d001, arm.V + 0x7d001,
                   arm.V + 0x7cb00, arm.V + 0x395cc,
                   arm.V + arm.A_OFF + 0x6c6, arm.V + arm.A_OFF + 0xf4,
                   arm.V + arm.FIXED_LITERALS[('pe', 'l_.str.17')]):
            reject_text(with_extra(pc), 'pc=' + hex(pc))

        report_pc = arm.RAM + arm.REPORT + 4

        def rewind_pair(pc, host='0x70000000f0'):
            return ('cpu_io_recompile: rewound execution of TB to %016x\n'
                    'Trace 0: %s [00005001/%016x/00000421/ff031201] text\n'
                    % (pc, host, pc))

        valid = trace_text(events)
        lines = valid.splitlines(True)
        for pc in (arm.RAM + 0x7fffc, arm.RAM + 0x7d001, arm.V + 0x7d001):
            candidate = ''.join(lines[:-1]) + rewind_pair(pc) + lines[-1]
            reject_text(candidate, 'rewind=' + hex(pc))
        accepted = ''.join(lines[:-1]) + rewind_pair(report_pc) + lines[-1]
        arm.verify_trace(accepted, exp)

        filler_pc = arm.RAM + arm.ENTRY
        mismatched = ('Trace 0: 0x7ABCD [00005001/%016x/00000521/ff020200] \n'
                      'Stopped execution of TB chain before 0x7abcd [%016x]\n'
                      % (filler_pc, filler_pc)
                      + trace_text(events, filler=False, symbol=True))
        reject_text(mismatched, 'host case mismatch')

        early = trace_text([arm.RAM + arm.REPORT + 0x40] + list(events))
        reject_text(early, 'early report TB')

        late_entry = list(events[:-1]) + [arm.RAM + arm.ENTRY, events[-1]]
        reject_text(trace_text(late_entry), 'entry TB after high phase')

        arm.verify_trace(trace_text(events, filler=True), exp)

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
        exp = expectation('arminit')
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        frame_path = tmp / 'frame.txt'
        trace_path = tmp / 'trace.txt'
        status_path = tmp / 'status.json'
        frame_path.write_bytes(exp.expected_frame().encode('ascii'))
        trace_path.write_bytes(trace_text(exp.events, filler=True, symbol=True).encode('ascii'))
        script = tmp / 'qemu-system-aarch64'
        script.write_text("""#!@PY@
import json, os, signal, sys, time
mode = os.environ.get('FAKE_MODE', 'valid_unknown')
status_path = os.environ['FAKE_STATUS']
def write_status(**kw):
    with open(status_path, 'w') as handle:
        json.dump(kw, handle)
def line(proc='<unknown process>', pid=None, suffix='\\n'):
    if pid is None:
        pid = os.getppid()
    return ('qemu-system-aarch64: terminating on signal 15 from pid %d (%s)%s'
            % (pid, proc, suffix))
def finish(code):
    write_status(started=True, exit=code, term=0)
    try:
        os.close(1)
        os.close(2)
    except OSError:
        pass
    os._exit(code)
HANDLERS = {
    'valid': 'name', 'valid_extra_lf': 'extra_lf',
    'valid_no_newline': 'no_newline', 'valid_extra_bytes': 'extra_bytes',
    'valid_wrong_pid': 'wrong_pid', 'valid_empty_stderr': 'empty',
    'valid_bad_proc': 'bad_proc', 'valid_noise': 'noise',
    'exit0': 'ignore', 'exit7': 'ignore', 'cr': 'ignore', 'extra': 'ignore',
    'no_output_exit7': 'ignore', 'tail_marker': 'ignore', 'delayed': 'name',
    'no_end': 'name', 'ignore': 'ignore', 'silent_hang': 'ignore',
}
kind = HANDLERS[mode]
if kind == 'ignore':
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
else:
    def handler(signum, frame_obj):
        if kind == 'name':
            text = line(os.environ.get('FAKE_PROC', '<unknown process>'))
        elif kind == 'extra_lf':
            text = line() + '\\n'
        elif kind == 'no_newline':
            text = line(suffix='')
        elif kind == 'extra_bytes':
            text = line() + 'x\\n'
        elif kind == 'wrong_pid':
            text = line(pid=1)
        elif kind == 'empty':
            text = ''
        elif kind == 'bad_proc':
            text = line('other-process')
        elif kind == 'noise':
            text = line() + 'qemu: extra diagnostic\\n'
        else:
            raise AssertionError(kind)
        if text:
            sys.stderr.write(text)
            sys.stderr.flush()
        write_status(started=True, exit=0, term=1)
        os._exit(0)
    signal.signal(signal.SIGTERM, handler)
write_status(started=True)
args = sys.argv[1:]
trace_path = None
for i, a in enumerate(args):
    if a == '-D':
        trace_path = args[i + 1]
frame = open(os.environ['FAKE_FRAME'], 'rb').read()
trace = open(os.environ['FAKE_TRACE'], 'rb').read()
def write_trace(data=None):
    with open(trace_path, 'wb') as handle:
        handle.write(trace if data is None else data)
if mode == 'exit0':
    write_trace(); os.write(1, frame); finish(0)
elif mode == 'exit7':
    write_trace(); os.write(1, frame); finish(7)
elif mode == 'cr':
    write_trace(); os.write(1, frame[:5] + b'\\r' + frame[5:]); finish(0)
elif mode == 'extra':
    write_trace(); os.write(1, frame + b'X\\n'); finish(0)
elif mode == 'no_output_exit7':
    finish(7)
elif mode == 'tail_marker':
    os.write(1, b'ARM-INIT-END\\n'); finish(0)
elif mode == 'delayed':
    os.write(1, frame); time.sleep(0.15); write_trace()
    while True:
        time.sleep(1)
elif mode == 'no_end':
    write_trace(trace.replace(b'4007cc40', b'4007c000')); os.write(1, frame)
    while True:
        time.sleep(1)
elif mode == 'silent_hang':
    while True:
        time.sleep(1)
else:
    write_trace(); os.write(1, frame)
    while True:
        time.sleep(1)
""".replace('@PY@', sys.executable))
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        status_path.write_text('{}')
        old_path = os.environ.get('PATH', '')
        keys = ('FAKE_MODE', 'FAKE_FRAME', 'FAKE_TRACE', 'FAKE_STATUS', 'FAKE_PROC')
        old_env = {k: os.environ.get(k) for k in keys}
        os.environ['PATH'] = str(tmp) + os.pathsep + old_path
        os.environ['FAKE_FRAME'] = str(frame_path)
        os.environ['FAKE_TRACE'] = str(trace_path)
        os.environ['FAKE_STATUS'] = str(status_path)

        def reset(mode):
            status_path.write_text('{}')
            os.environ['FAKE_MODE'] = mode

        def status():
            return json.loads(status_path.read_text())

        try:
            for mode, expected in (
                    ('valid_extra_lf', {'exit': 0, 'term': 1}),
                    ('valid_no_newline', {'exit': 0, 'term': 1}),
                    ('valid_extra_bytes', {'exit': 0, 'term': 1}),
                    ('valid_wrong_pid', {'exit': 0, 'term': 1}),
                    ('valid_empty_stderr', {'exit': 0, 'term': 1}),
                    ('valid_bad_proc', {'exit': 0, 'term': 1}),
                    ('valid_noise', {'exit': 0, 'term': 1}),
                    ('exit7', {'exit': 7, 'term': 0}),
                    ('cr', {'exit': 0, 'term': 0}),
                    ('extra', {'exit': 0, 'term': 0}),
                    ('no_output_exit7', {'exit': 7, 'term': 0}),
                    ('tail_marker', {'exit': 0, 'term': 0})):
                reset(mode)
                with self.subTest(mode=mode):
                    with self.assertRaises(ValueError):
                        arm.boot('arminit', timeout=5)
                    got = status()
                    self.assertEqual(got['exit'], expected['exit'])
                    self.assertEqual(got['term'], expected['term'])
            allowed = arm._sender_names(os.getpid())
            self.assertIn('<unknown process>', allowed)
            for index, name in enumerate(allowed):
                reset('valid')
                os.environ['FAKE_PROC'] = name
                with self.subTest(sender=index):
                    result = arm.boot('arminit', timeout=5)
                    self.assertEqual(result.termination, 'signal')
                    self.assertEqual(result.returncode, 0)
                    self.assertEqual(result.events, exp.events)
                    self.assertEqual(status()['exit'], 0)
                    self.assertEqual(status()['term'], 1)
            # Direct contract checks for exact single-line diagnostics.
            pid = os.getpid()
            line = 'qemu-system-aarch64: terminating on signal 15 from pid %d (%%s)' % pid
            for name in allowed:
                self.assertTrue(arm._signal_stderr(pid, (line % name + '\n').encode(),
                                                   allowed))
            for bad in (line % allowed[0], line % allowed[0] + '\n\n',
                        line % 'other-process' + '\n',
                        ('qemu-system-aarch64: terminating on signal 15 from pid %d (%s)\n'
                         % (pid + 1, allowed[0])), b''):
                self.assertFalse(arm._signal_stderr(pid, bad.encode()
                                                    if isinstance(bad, str) else bad, allowed))
            reset('valid')
            os.environ['FAKE_PROC'] = 'other-process'
            with self.assertRaises(ValueError):
                arm.boot('arminit', timeout=5)
            os.environ['FAKE_PROC'] = '<unknown process>'
            reset('exit0')
            result = arm.boot('arminit', timeout=5)
            self.assertEqual(result.termination, 'exit')
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.values['kind'], 1)
            self.assertEqual(status()['exit'], 0)
            self.assertEqual(status()['term'], 0)
            reset('delayed')
            result = arm.boot('arminit', timeout=5)
            self.assertEqual(result.termination, 'signal')
            self.assertEqual(status()['exit'], 0)
            self.assertEqual(status()['term'], 1)
            reset('no_end')
            with self.assertRaises(ValueError):
                arm.boot('arminit', timeout=0.6)
            self.assertTrue(status().get('started'))
            reset('ignore')
            with self.assertRaises(ValueError):
                arm.boot('arminit', timeout=0.6)
            self.assertTrue(status().get('started'))
            reset('silent_hang')
            with self.assertRaises(ValueError):
                arm.boot('arminit', timeout=0.5)
            self.assertTrue(status().get('started'))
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
        self.assertIn('含 26 条紧邻同一站点的 ADDEND', text)
        self.assertNotIn('含 24 条', text)
        self.assertIn('128 个小写十六进制字符', text)
        self.assertNotIn('128 位小写十六进制', text)
        self.assertIn('0x94000000', text)
        self.assertIn('+0x53c…+0x574', text)
        self.assertIn('+0x578/+0x584', text)
        self.assertIn('FIXED_UNITS', text)
        self.assertIn('反向解码', text)
        self.assertIn('共享函数', text)
        self.assertNotIn('逐字节测试覆盖每个保护字', text)
        self.assertIn('<unknown process>', text)
        self.assertIn('/proc/<pid>/cmdline', text)
        self.assertIn('发送者进程名', text)
        block = text[text.index('## 验证命令'):]
        self.assertLess(block.index('xnu_arminit.build()'),
                        block.index('unittest test_xnu_arminit'))
        self.assertLess(block.index('unittest test_xnu_arminit'),
                        block.index('qemu_check.py'))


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
