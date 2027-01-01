import copy
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check_placements
import evidence
from test_handoff import LOG as HANDOFF_LOG

ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / 'evidence.py'
DEVICE = 'c2q'
FIRMWARE = 'N9860ZCSDHYD1'
RUN = '0123456789abcdef0123456789abcdef'
OTHER_RUN = 'fedcba9876543210fedcba9876543210'
DYNAMIC_TABLE = json.loads((ROOT / 'rev07c-dynamic.json').read_text())['requests']
DYNAMIC_NAMES = [entry['node'] for entry in DYNAMIC_TABLE]
ITEMS = ['efi_memory_map', 'ram_banks', 'runtime_reserved', 'framebuffer', 'payload'] + DYNAMIC_NAMES
ALLOWED_NEGATIVE = ['framebuffer', 'payload'] + DYNAMIC_NAMES
Z_STARTS = [0x400000, 0x180000000, 0x1000000, 0x1400000, 0x3000000, 0x5000000,
            0x5400000, 0x7c00000, 0x9800000, 0xc800000, 0xd000000, 0x1a800000,
            0x1b800000]
Z_LOG = HANDOFF_LOG.replace('BANK 1000 2000', 'BANK 1000 1fffff000')
A_LOG = Z_LOG.split('mode')[0] + 'GOP unavailable'
BASIS_REF = hashlib.sha256(b'synthetic complete enumeration of display outputs').hexdigest()


def sha(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def entry(role, node, start, size):
    return dict(role=role, node=node, start=start, bytes=size, end_exclusive=start + size)


def z_entries():
    entries = [entry('payload', 'p0001', 0x1000, 0x1000),
               entry('reserved', 'r0001', 0x4000, 0x1000)]
    for request, start in zip(DYNAMIC_TABLE, Z_STARTS):
        entries.append(entry('dynamic', request['node'], start, request['bytes']))
    return entries


def ranges_text(entries, negatives=None):
    document = {'ranges': entries}
    if negatives is not None:
        document['negatives'] = negatives
    return json.dumps(document, separators=(',', ':'))


def basis(item='framebuffer'):
    if item == 'framebuffer':
        return dict(ref=BASIS_REF, scope='all_display_outputs', target=item,
                    examined=2, excluded_by='every_output_no_buffer')
    if item == 'payload':
        return dict(ref=BASIS_REF, scope='all_load_records', target=item,
                    examined=3, excluded_by='every_record_excludes_payload')
    return dict(ref=BASIS_REF, scope='all_runtime_requests', target=item,
                examined=4, excluded_by='every_record_excludes_target')


def negative(item):
    return dict(item=item, basis=basis(item))


class Workspace:
    def __init__(self, case):
        self.tmp = tempfile.TemporaryDirectory()
        case.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, name, content):
        data = content.encode() if isinstance(content, str) else content
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return data

    def source(self, source_id, kind, name, content, stage='uefi', complete=True,
               run=RUN, **overrides):
        data = self.write(name, content)
        record = dict(id=source_id, stage=stage, run=run, type=kind, unit='bytes',
                      complete=complete, file=name, sha256=sha(data))
        record.update(overrides)
        return record

    def manifest(self, sources, failures=None, name='manifest.json', **overrides):
        document = dict(schema=1, device=DEVICE, firmware=FIRMWARE,
                        sources=sources, failures=failures or [])
        document.update(overrides)
        path = self.root / name
        path.write_text(json.dumps(document))
        return path

    def raw_manifest(self, text, name='manifest.json'):
        path = self.root / name
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
        return path

    def z(self, log=Z_LOG, entries=None, extra_sources=(), failures=None,
          log_complete=True, manifest_sources=None):
        z_source = self.source('s0001', 'efi-console', 'a.log', log, complete=log_complete)
        ranges_source = self.source('s0002', 'ranges', 'b.json',
                                    ranges_text(entries if entries is not None else z_entries()))
        sources = manifest_sources if manifest_sources is not None else [z_source, ranges_source]
        sources = list(sources) + list(extra_sources)
        path = self.manifest(sources, failures)
        return path, z_source, ranges_source

    def cli(self, manifest_path):
        return subprocess.run([sys.executable, str(SCRIPT), str(manifest_path)],
                              capture_output=True, text=True, timeout=30)

    def error_of(self, manifest_path):
        try:
            evidence.evaluate(str(manifest_path))
        except evidence.Invalid as error:
            return error.source, error.reason
        raise AssertionError('expected Invalid')


def cli_error(case, result, source, reason):
    case.assertEqual(result.returncode, 1)
    case.assertEqual(result.stdout, '')
    case.assertEqual(result.stderr, evidence.canon(dict(source=source, reason=reason)) + '\n')
    case.assertNotIn('Traceback', result.stderr)


def report_of(case, manifest_path):
    result = case.ws.cli(manifest_path)
    case.assertEqual(result.stderr, '')
    case.assertIn(result.returncode, (0, 2))
    report = json.loads(result.stdout)
    case.assertEqual(result.stdout, evidence.canon(report) + '\n')
    return result.returncode, report


def observations(report, item):
    for entry_item in report['items']:
        if entry_item['item'] == item:
            return entry_item['observations']
    raise AssertionError(item)


def gaps_set(report):
    return {(g['item'], g['stage'], g['run'], g['state']) for g in report['gaps']}


class DefaultCli(unittest.TestCase):
    def test_default_manifest_report(self):
        with tempfile.TemporaryDirectory() as cwd:
            result = subprocess.run([sys.executable, str(SCRIPT)],
                                    capture_output=True, text=True, cwd=cwd, timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr, '')
        report = json.loads(result.stdout)
        self.assertEqual(result.stdout, evidence.canon(report) + '\n')
        self.assertEqual(set(report), {'schema', 'device', 'firmware', 'addresses_confirmed',
                                       'boot_validated', 'sources', 'items', 'gaps',
                                       'intervals', 'unchecked', 'conflicts', 'differences'})
        self.assertEqual(report['schema'], 1)
        self.assertEqual(report['device'], DEVICE)
        self.assertEqual(report['firmware'], FIRMWARE)
        self.assertIs(report['addresses_confirmed'], False)
        self.assertIs(report['boot_validated'], False)
        self.assertEqual(report['sources'], [])
        self.assertEqual(len(report['intervals']), 29)
        for interval in report['intervals']:
            self.assertEqual(interval['source'], 'static')
            self.assertEqual(interval['stage'], 'firmware-image')
            self.assertIsNone(interval['run'])
            self.assertEqual(interval['role'], 'fixed')
        self.assertEqual(len(report['items']), 18)
        self.assertEqual({item['item'] for item in report['items']}, set(ITEMS))
        default_failure = dict(source='failure', stage='linux', run=None,
                               state='unreadable', reasons=['denied'], values=[])
        default_absent = dict(source=None, stage=None, run=None,
                              state='not_collected', reasons=[], values=[])
        dynamic_default = dict(source='static', stage='firmware-image', run=None,
                               state='unlocated', reasons=[], values=[])
        for item in ITEMS:
            found = observations(report, item)
            if item in DYNAMIC_NAMES:
                self.assertEqual(found, [dynamic_default])
            elif item == 'ram_banks':
                self.assertEqual(found, [default_failure])
            else:
                self.assertEqual(found, [default_absent])
        self.assertEqual(len(report['gaps']), 18)
        expected_gaps = {('ram_banks', 'linux', None, 'unreadable')}
        expected_gaps |= {(name, 'firmware-image', None, 'unlocated') for name in DYNAMIC_NAMES}
        expected_gaps |= {(name, None, None, 'not_collected')
                          for name in ('efi_memory_map', 'runtime_reserved', 'framebuffer', 'payload')}
        self.assertEqual(gaps_set(report), expected_gaps)
        self.assertEqual(report['conflicts'], [])
        self.assertEqual(report['unchecked'], [])
        self.assertEqual(report['differences'], [])

    def test_baseline_manifest_is_json(self):
        result = subprocess.run([sys.executable, '-m', 'json.tool',
                                 str(ROOT / 'device-evidence.json')],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0)
        document = json.loads(result.stdout)
        self.assertEqual(document['sources'], [])
        self.assertEqual(document['failures'], [dict(item='ram_banks', stage='linux',
                                                     run=None, reason='denied')])

    def test_removing_history_changes_bank_state(self):
        self.ws = Workspace(self)
        ws = self.ws
        text = (ROOT / 'device-evidence.json').read_text()
        document = json.loads(text)
        document['failures'] = []
        path = ws.raw_manifest(json.dumps(document))
        code, report = report_of(self, path)
        self.assertEqual(code, 2)
        self.assertEqual(observations(report, 'ram_banks'),
                         [dict(source=None, stage=None, run=None, state='not_collected',
                               reasons=[], values=[])])
        self.assertIn(('ram_banks', None, None, 'not_collected'), gaps_set(report))

    def test_missing_script_also_exits_two(self):
        result = subprocess.run([sys.executable, str(ROOT / 'missing_evidence.py')],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, '')
        with self.assertRaises(ValueError):
            json.loads(result.stdout)


class ManifestValidation(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace(self)
        self.payload = ranges_text([entry('payload', 'p0001', 0x1000, 0x1000)])
        self.log = self.ws.source('s0004', 'efi-console', 'a.log', Z_LOG)
        self.range = self.ws.source('s0001', 'ranges', 'b.json', self.payload)

    def assert_invalid(self, manifest_path, source, reason, cli=True):
        self.assertEqual(self.ws.error_of(manifest_path), (source, reason))
        if cli:
            cli_error(self, self.ws.cli(manifest_path), source, reason)

    def test_valid_kinds_and_stages(self):
        ws = self.ws
        sources = [self.log,
                   ws.source('s0002', 'ranges', 'c.json', self.payload, stage='bootloader'),
                   ws.source('s0003', 'ranges', 'd.json', self.payload, stage='linux'),
                   self.range]
        path = ws.manifest(sources)
        result = ws.cli(path)
        self.assertEqual(result.stderr, '')
        self.assertIn(result.returncode, (0, 2))
        report = json.loads(result.stdout)
        self.assertEqual([s['id'] for s in report['sources']],
                         ['s0001', 's0002', 's0003', 's0004'])

    def test_historical_null_keeps_gap(self):
        ws = self.ws
        source = ws.source('s0002', 'ranges', 'h.json', self.payload, stage='uefi')
        path = ws.manifest([source], [dict(item='payload', stage='uefi', run=None,
                                           reason='denied')])
        code, report = report_of(self, path)
        self.assertEqual(code, 2)
        self.assertIn(('payload', 'uefi', None, 'unreadable'), gaps_set(report))
        self.assertNotIn(('payload', 'uefi', RUN, 'unreadable'), gaps_set(report))
        found = observations(report, 'payload')
        self.assertEqual(len(found), 2)
        self.assertEqual({obs['state'] for obs in found}, {'located', 'unreadable'})

    def test_source_field_mutations(self):
        ws = self.ws
        fields = ['stage', 'run', 'type', 'unit', 'complete', 'file', 'sha256']
        for field in fields:
            record = copy.deepcopy(self.range)
            del record[field]
            with self.subTest(field=field, mode='missing'):
                self.assert_invalid(ws.manifest([record]), 's0001', 'schema', cli=False)
        record = copy.deepcopy(self.range)
        del record['id']
        self.assert_invalid(ws.manifest([record]), 'global', 'schema')
        mutations = {
            'stage': ['firmware-image', None, 1],
            'run': ['A' * 32, '0' * 31, 'g' * 32, None, 5],
            'type': ['raw', None, 3],
            'unit': ['KiB', None, True],
            'complete': ['yes', 1, None],
            'file': [None, 5, []],
            'sha256': ['A' * 64, 'a' * 63, 'z' * 64, None, {}],
            'state': ['located', 'unreadable', None, []],
            'value': [1, None],
        }
        for field, values in mutations.items():
            for value in values:
                record = copy.deepcopy(self.range)
                record[field] = value
                with self.subTest(field=field, value=value):
                    self.assert_invalid(ws.manifest([record]), 's0001', 'schema', cli=False)
        record = copy.deepcopy(self.range)
        record['stage'] = 'bootloader'
        record['type'] = 'efi-console'
        self.assert_invalid(ws.manifest([record]), 's0001', 'schema', cli=False)
        for bad_id in ['S0001', 's001', 's00001', 'x0001', 1, None, '']:
            record = copy.deepcopy(self.range)
            record['id'] = bad_id
            with self.subTest(bad_id=bad_id):
                self.assert_invalid(ws.manifest([record]), 'global', 'schema', cli=False)

    def test_duplicate_and_run_mutations(self):
        ws = self.ws
        duplicate = copy.deepcopy(self.range)
        self.assert_invalid(ws.manifest([self.range, duplicate]), 's0001', 'duplicate')
        second = copy.deepcopy(self.range)
        second['id'] = 's0002'
        second['run'] = OTHER_RUN
        self.assert_invalid(ws.manifest([self.range, second]), 's0002', 'run')
        swapped = [dict(second, run=OTHER_RUN), dict(self.range, run=RUN)]
        self.assert_invalid(ws.manifest(swapped), 's0001', 'run')
        failure = dict(item='payload', stage='uefi', run=OTHER_RUN, reason='denied')
        self.assert_invalid(ws.manifest([self.range], [failure]), 'global', 'run')

    def test_top_level_and_identity_mutations(self):
        ws = self.ws
        base = dict(schema=1, device=DEVICE, firmware=FIRMWARE,
                    sources=[self.range], failures=[])
        for key, value in [('schema', 2), ('schema', True), ('schema', '1'),
                           ('device', 'other'), ('firmware', 'other'),
                           ('device', 1), ('firmware', None), ('sources', {}),
                           ('failures', 'x'), ('extra', [])]:
            document = dict(base)
            document[key] = value
            with self.subTest(key=key, value=value):
                path = ws.raw_manifest(json.dumps(document))
                if key in ('device', 'firmware') and isinstance(value, str):
                    self.assert_invalid(path, 'global', 'identity', cli=False)
                elif key == 'device' and value == 1:
                    self.assertEqual(ws.error_of(path), ('global', 'schema'))
                else:
                    self.assert_invalid(path, 'global', 'schema', cli=False)
        document = dict(base)
        del document['failures']
        self.assert_invalid(ws.raw_manifest(json.dumps(document)), 'global', 'schema', cli=False)

    def test_failure_schema_mutations(self):
        ws = self.ws
        good = dict(item='payload', stage='uefi', run=RUN, reason='denied')
        valid_path = ws.manifest([self.range], [good])
        self.assertIn(ws.cli(valid_path).returncode, (0, 2))
        mutations = [
            dict(good, item='unknown'), dict(good, item=None),
            dict(good, stage='firmware-image'), dict(good, stage=None),
            dict(good, reason='missing'), dict(good, reason=None),
            dict(good, run='A' * 32), dict(good, run='0' * 31), dict(good, run=1),
            dict(good, state='unreadable'), dict(good, value=0),
            dict(item='efi_memory_map', stage='linux', run=RUN, reason='denied'),
        ]
        for failure in mutations:
            with self.subTest(failure=failure):
                self.assert_invalid(ws.manifest([self.range], [failure]),
                                    'global', 'schema', cli=False)
        broken = dict(item='payload', stage='uefi', run=RUN)
        self.assert_invalid(ws.manifest([self.range], [broken]), 'global', 'schema', cli=False)

    def test_json_manifest_errors(self):
        ws = self.ws
        self.assert_invalid(ws.raw_manifest('{"schema":1,"schema":1}'), 'global', 'json')
        self.assert_invalid(ws.raw_manifest(
            '{"schema":1,"device":"c2q","firmware":"N9860ZCSDHYD1",'
            '"sources":[{"id":"s0001","id":"s0002"}],"failures":[]}'), 'global', 'json')
        self.assert_invalid(ws.raw_manifest(
            '{"schema":1,"device":"c2q","firmware":"N9860ZCSDHYD1","sources":[],'
            '"failures":[],"x":NaN}'), 'global', 'json')
        self.assert_invalid(ws.raw_manifest(
            '{"schema":1,"device":"c2q","firmware":"N9860ZCSDHYD1","sources":[],'
            '"failures":[]} trailing'), 'global', 'json')
        self.assert_invalid(ws.raw_manifest(b'\xff\xfe'), 'global', 'encoding')
        self.assert_invalid(ws.root / 'missing.json', 'global', 'file')

    def test_source_inner_duplicate_key(self):
        ws = self.ws
        text = ('{"schema":1,"device":"c2q","firmware":"N9860ZCSDHYD1","sources":['
                '{"id":"s0001","stage":"uefi","run":"' + RUN + '","type":"ranges",'
                '"unit":"bytes","complete":true,"file":"b.json","file":"b.json",'
                '"sha256":"' + self.range['sha256'] + '"}],"failures":[]}')
        self.assert_invalid(ws.raw_manifest(text), 'global', 'json')


class ConsoleParsing(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace(self)

    def console_case(self, log, complete=True, calls=None):
        ws = self.ws
        source = ws.source('s0001', 'efi-console', 'a.log', log, complete=complete)
        path = ws.manifest([source])
        if calls is None:
            result = ws.cli(path)
            self.assertEqual(result.stderr, '')
            self.assertIn(result.returncode, (0, 2))
            return result.returncode, json.loads(result.stdout)
        real = evidence.check_map.check

        def wrapped(*args, **kwargs):
            calls.append(kwargs.get('handoff'))
            return real(*args, **kwargs)

        with mock.patch.object(evidence.check_map, 'check', side_effect=wrapped):
            report = evidence.evaluate(str(path))
        code = 2 if (report['gaps'] or report['conflicts'] or report['unchecked']) else 0
        return code, report

    def test_valid_gop_located(self):
        calls = []
        code, report = self.console_case(Z_LOG, calls=calls)
        self.assertEqual(code, 2)
        self.assertEqual(calls, [True])
        self.assertEqual(observations(report, 'efi_memory_map')[0]['state'], 'located')
        self.assertEqual(len(observations(report, 'efi_memory_map')[0]['values']), 2)
        self.assertEqual(observations(report, 'ram_banks')[0]['state'], 'located')
        self.assertEqual(observations(report, 'framebuffer')[0]['state'], 'located')
        self.assertEqual(observations(report, 'framebuffer')[0]['values'][0]['format'], 1)
        self.assertEqual(len(report['intervals']), 33)

    def test_fdt_failure_hints(self):
        for hint, reason in [('FDT not supplied', 'fdt_not_supplied'),
                             ('FDT memory unavailable', 'fdt_memory_unavailable')]:
            tail = Z_LOG.split('BANK')[0] + hint + '\n' + '\n'.join(Z_LOG.splitlines()[6:])
            with self.subTest(hint=hint):
                calls = []
                code, report = self.console_case(tail, calls=calls)
                self.assertEqual(calls, [False])
                self.assertEqual(code, 2)
                self.assertEqual(observations(report, 'efi_memory_map')[0]['state'], 'located')
                self.assertEqual(observations(report, 'ram_banks')[0]['state'], 'unreadable')
                self.assertEqual(observations(report, 'ram_banks')[0]['reasons'], [reason])
                self.assertEqual(observations(report, 'framebuffer')[0]['state'], 'unreadable')
                self.assertEqual(observations(report, 'framebuffer')[0]['reasons'], ['gop_unchecked'])
                self.assertEqual(len(report['intervals']), 29 + 2)
        tail = Z_LOG.split('BANK')[0] + 'FDT not supplied\nGOP unavailable'
        code, report = self.console_case(tail)
        self.assertEqual(observations(report, 'framebuffer')[0]['reasons'], ['gop_unavailable'])
        self.assertEqual(len(report['intervals']), 29 + 2)

    def test_map_failure_sequences(self):
        good_tail = ('BANK 1000 1fffff000\nFDT END\n'
                     'mode 0/1 32x32 pitch_px=32 format=1\nbase=0x2000 bytes=4096')
        logs = [
            ('MAP error=0x2 bytes=4096', 'map_error',
             dict(efi_memory_map=['map_error'], ram_banks=['map_error'],
                  framebuffer=['map_error'])),
            ('MAP invalid header', 'map_invalid_header',
             dict(efi_memory_map=['map_invalid_header'], ram_banks=['map_invalid_header'],
                  framebuffer=['map_invalid_header'])),
            ('MAP v1 count=2 stride=48\nMAP invalid descriptor', 'map_invalid_descriptor',
             dict(efi_memory_map=['map_invalid_descriptor'], ram_banks=['map_invalid_descriptor'],
                  framebuffer=['map_invalid_descriptor'])),
            ('MAP v1 count=2 stride=48\nMEM 7 1000 2000 8\nMAP invalid descriptor',
             'map_invalid_descriptor',
             dict(efi_memory_map=['map_invalid_descriptor'], ram_banks=['map_invalid_descriptor'],
                  framebuffer=['map_invalid_descriptor'])),
        ]
        for head, _, expected in logs:
            with self.subTest(head=head):
                ws_case = Workspace(self)
                source = ws_case.source('s0001', 'efi-console', 'a.log',
                                        head + '\n' + good_tail)
                path = ws_case.manifest([source])
                calls = []
                with mock.patch.object(evidence.check_map, 'check',
                                       side_effect=AssertionError('called')):
                    try:
                        report = evidence.evaluate(str(path))
                    except AssertionError:
                        self.fail('check_map should not run for MAP failure')
                calls.append('x')
                code = 2 if (report['gaps'] or report['conflicts'] or report['unchecked']) else 0
                self.assertEqual(code, 2)
                for item, reasons in expected.items():
                    self.assertEqual(observations(report, item)[0]['state'], 'unreadable')
                    self.assertEqual(observations(report, item)[0]['reasons'], reasons)
                    self.assertEqual(observations(report, item)[0]['values'], [])
                self.assertEqual(len(report['intervals']), 29)
        combined = ('MAP error=0x2 bytes=4096\nFDT not supplied\nGOP unavailable')
        code, report = self.console_case(combined)
        self.assertEqual(observations(report, 'efi_memory_map')[0]['reasons'], ['map_error'])
        self.assertEqual(observations(report, 'ram_banks')[0]['reasons'],
                         ['map_error', 'fdt_not_supplied'])
        self.assertEqual(observations(report, 'framebuffer')[0]['reasons'],
                         ['map_error', 'gop_unavailable'])
        self.assertEqual(len(report['intervals']), 29)
        numeric = ('MAP error=0x2 bytes=4096\nBANK 1000 2000\nFDT END\n'
                   'mode 0/1 32x32 pitch_px=32 format=1\nbase=0x2000 bytes=4096')
        code, report = self.console_case(numeric)
        self.assertEqual(observations(report, 'framebuffer')[0]['reasons'], ['map_error'])

    def test_console_rejections(self):
        lines = Z_LOG.splitlines()
        bad_logs = [
            '\n'.join(lines[:2]),
            '\n'.join(lines[:4]) + '\nBANK 1000 1fffff000',
            '\n'.join(lines[:6]),
            '\n'.join(lines[:6]) + '\nGOP unavailable\nextra',
            'c2q / memory + GOP 0.3\n' + 'c2q / memory + GOP 0.3\n' + Z_LOG,
            'unexpected prefix\n' + Z_LOG,
            Z_LOG.replace('END pages=1 largest=1', 'END pages=2 largest=1'),
            Z_LOG.replace('format=1', 'format=3'),
            Z_LOG.replace('pitch_px=32', 'pitch_px=31'),
            Z_LOG.replace('mode 0/1', 'mode 1/1'),
            Z_LOG.replace('base=0x2000', 'base=0x0'),
            Z_LOG.replace('bytes=4096', 'bytes=4095'),
            Z_LOG.replace('BANK 1000 1fffff000', 'BANK 1000 0'),
            Z_LOG.replace('BANK 1000 1fffff000', 'BANK 1000 fffffffffffff001'),
            Z_LOG.replace('FDT END', 'BANK 2000 1000\nFDT END'),
            Z_LOG.replace('BANK 1000 1fffff000\n', ''),
            Z_LOG.replace('MAP v1 count=2 stride=48', 'MAP error=0x2'),
            Z_LOG.replace('MAP v1 count=2 stride=48', 'MAP v1 count=2 stride=41'),
            'MAP v1 count=0 stride=48\nEND pages=0 largest=0',
            'MAP v1 count=2 stride=48\nMEM 0 1000 2000 8\nMAP invalid descriptor',
            'MAP v1 count=1 stride=48\nMEM 7 1000 2000 8\nMAP invalid descriptor\n'
            'BANK 1000 2000\nFDT END\nGOP unavailable',
            'MAP error=0x2 bytes=4096\nMAP invalid header\nBANK 1000 2000\nFDT END\n'
            'GOP unavailable',
            'MAP v1 count=2 stride=48\nMEM 7 1000 1000 8\nMEM 0 2000 3000 8\n'
            'END pages=0 largest=0\nBANK 1000 2000\nFDT END\nGOP unavailable',
            'MAP v1 count=2 stride=48\nMEM 7 0 1000 8\nMEM 0 2000 3000 8\n'
            'END pages=1 largest=1\nBANK 1000 2000\nFDT END\nGOP unavailable',
            Z_LOG + '\nGOP unavailable',
            Z_LOG.replace('FDT END', 'FDT END\nFDT END'),
        ]
        for index, log in enumerate(bad_logs):
            with self.subTest(index=index):
                ws = self.ws
                source = ws.source('s0001', 'efi-console', 'a.log', log)
                path = ws.manifest([source])
                self.assertEqual(ws.error_of(path), ('s0001', 'console'))
                if index in (0, 17, 22):
                    cli_error(self, ws.cli(path), 's0001', 'console')

    def test_partial_console(self):
        ws = self.ws
        source = ws.source('s0001', 'efi-console', 'a.log', Z_LOG, complete=False)
        path = ws.manifest([source])
        code, report = report_of(self, path)
        self.assertEqual(code, 2)
        self.assertEqual(len(report['intervals']), 29 + 4)
        for item in ('efi_memory_map', 'ram_banks', 'framebuffer'):
            found = observations(report, item)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]['state'], 'unreadable')
            self.assertEqual(found[0]['reasons'], ['partial'])
            self.assertEqual(found[0]['values'], [])
            self.assertIn((item, 'uefi', RUN, 'unreadable'), gaps_set(report))
        self.assertEqual([u['item'] for u in report['unchecked']],
                         ['efi_memory_map', 'framebuffer', 'ram_banks'])
        self.assertTrue(all(u['reason'] == 'partial' for u in report['unchecked']))
        ws_a = Workspace(self)
        source = ws_a.source('s0001', 'efi-console', 'a.log', A_LOG, complete=False)
        report = evidence.evaluate(str(ws_a.manifest([source])))
        self.assertEqual(len(report['intervals']), 29 + 3)
        self.assertEqual(observations(report, 'framebuffer')[0]['reasons'],
                         ['gop_unavailable', 'partial'])
        self.assertEqual(observations(report, 'efi_memory_map')[0]['reasons'], ['partial'])
        self.assertEqual(len(report['unchecked']), 3)

    def test_shortened_last_line_and_high_boundary(self):
        short = ('MAP v1 count=2 stride=48\n'
                 'MEM 7 1000 2000 8\n'
                 'MEM 0 2000 20000 8\n'
                 'END pages=1 largest=1\n'
                 'BANK 1000 1fffff000\nFDT END\n'
                 'mode 0/1 32x32 pitch_px=32 format=1\n'
                 'base=0x2000 bytes=4096')
        code, report = self.console_case(short)
        self.assertEqual(observations(report, 'framebuffer')[0]['state'], 'located')
        self.assertEqual(observations(report, 'framebuffer')[0]['values'][0]['bytes'], 4096)
        self.assertEqual(len(report['conflicts']), 0)
        start = 2 ** 64 - 8192
        end = start + 4096
        boundary = ('MAP v1 count=2 stride=48\n'
                    'MEM 7 1000 2000 8\n'
                    'MEM 0 %x %x 8\n'
                    'END pages=1 largest=1\n'
                    'BANK 1000 2000\nFDT END\n'
                    'mode 0/1 32x32 pitch_px=32 format=1\n'
                    'base=0x%x bytes=4096') % (start, end, start)
        code, report = self.console_case(boundary)
        self.assertEqual(observations(report, 'framebuffer')[0]['state'], 'located')
        self.assertIs(observations(report, 'framebuffer')[0]['values'][0]['inside_ram'], False)
        self.assertEqual(report['conflicts'], [])
        moved = boundary.replace('base=0x%x' % start, 'base=0x%x' % (2 ** 64 - 4096))
        ws = self.ws
        source = ws.source('s0001', 'efi-console', 'a.log', moved)
        path = ws.manifest([source])
        self.assert_invalid_console(path)
        hint = moved.split('BANK')[0] + 'FDT not supplied\n' + '\n'.join(moved.splitlines()[6:])
        source = ws.source('s0001', 'efi-console', 'a.log', hint)
        path = ws.manifest([source])
        code, report = self.console_case(hint)
        self.assertEqual(observations(report, 'efi_memory_map')[0]['state'], 'located')
        self.assertEqual(observations(report, 'ram_banks')[0]['reasons'], ['fdt_not_supplied'])
        self.assertEqual(observations(report, 'framebuffer')[0]['reasons'], ['gop_unchecked'])
        larger = hint.replace('bytes=4096', 'bytes=4097')
        source = ws.source('s0001', 'efi-console', 'a.log', larger)
        self.assert_invalid_console(ws.manifest([source]))

    def assert_invalid_console(self, path):
        self.assertEqual(self.ws.error_of(path), ('s0001', 'console'))
        cli_error(self, self.ws.cli(path), 's0001', 'console')


class EvidenceClearAndNegative(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace(self)

    def test_z_all_clear(self):
        path, _, _ = self.ws.z()
        code, report = report_of(self, path)
        self.assertEqual(code, 0)
        self.assertEqual(report['gaps'], [])
        self.assertEqual(report['conflicts'], [])
        self.assertEqual(report['unchecked'], [])
        self.assertEqual(report['differences'], [])
        self.assertIs(report['addresses_confirmed'], False)
        self.assertIs(report['boot_validated'], False)
        self.assertEqual(len(report['sources']), 2)
        for source in report['sources']:
            self.assertEqual(set(source), {'id', 'stage', 'run', 'type', 'unit', 'complete',
                                           'sha256'})
        self.assertEqual(len(report['intervals']), 48)
        roles = {}
        for interval in report['intervals']:
            roles[interval['role']] = roles.get(interval['role'], 0) + 1
        self.assertEqual(roles, {'fixed': 29, 'mem': 2, 'bank': 1, 'framebuffer': 1,
                                 'payload': 1, 'reserved': 1, 'dynamic': 13})
        total_located = 0
        for item in report['items']:
            for obs in item['observations']:
                if obs['state'] == 'located':
                    total_located += 1
        self.assertEqual(total_located, 18)

    def test_z_copy_log_stays_clear(self):
        ws = self.ws
        extra = ws.source('s0003', 'efi-console', 'c.log', Z_LOG)
        path, _, _ = ws.z(extra_sources=[extra])
        code, report = report_of(self, path)
        self.assertEqual(code, 0)
        self.assertEqual(report['conflicts'], [])
        self.assertEqual(report['gaps'], [])
        self.assertEqual(report['unchecked'], [])
        self.assertEqual(len(report['intervals']), 52)
        self.assertEqual(len(observations(report, 'efi_memory_map')), 2)
        self.assertEqual(len(observations(report, 'ram_banks')), 2)
        self.assertEqual(len(observations(report, 'framebuffer')), 2)
        self.assertEqual(len(observations(report, 'efi_memory_map')[0]['values']), 2)

    def test_a_has_display_gap_and_b_clears_it(self):
        ws = self.ws
        path_a, _, _ = ws.z(log=A_LOG)
        code_a, report_a = report_of(self, path_a)
        self.assertEqual(code_a, 2)
        self.assertEqual(report_a['gaps'], [dict(item='framebuffer', stage='uefi', run=RUN,
                                                 state='unreadable')])
        self.assertEqual(report_a['conflicts'], [])
        self.assertEqual(report_a['unchecked'], [])
        self.assertEqual(report_a['differences'], [])
        obs = observations(report_a, 'framebuffer')
        self.assertEqual(obs, [dict(source='s0001', stage='uefi', run=RUN,
                                    state='unreadable', reasons=['gop_unavailable'],
                                    values=[])])
        entries = z_entries()
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(entries))
        neg_source = ws.source('s0003', 'ranges', 'c.json',
                               ranges_text([], [negative('framebuffer')]))
        log_source = ws.source('s0001', 'efi-console', 'a.log', A_LOG)
        code_b, report_b = report_of(self, ws.manifest([log_source, ranges_source, neg_source]))
        self.assertEqual(code_b, 0)
        self.assertEqual(report_b['gaps'], [])
        self.assertEqual(report_b['conflicts'], [])
        self.assertEqual(report_b['unchecked'], [])
        self.assertEqual(report_b['differences'], [])
        found = observations(report_b, 'framebuffer')
        self.assertEqual(len(found), 2)
        states = {entry_obs['state']: entry_obs for entry_obs in found}
        self.assertEqual(states['unreadable']['reasons'], ['gop_unavailable'])
        self.assertEqual(states['unreadable']['source'], 's0001')
        self.assertEqual(states['absent']['source'], 's0003')
        self.assertEqual(states['absent']['basis'], basis('framebuffer'))

    def test_same_stage_contradiction(self):
        ws = self.ws
        log_source = ws.source('s0001', 'efi-console', 'a.log', Z_LOG)
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        negative_source = ws.source('s0003', 'ranges', 'c.json',
                                    ranges_text([], [negative('framebuffer')]))
        code, report = report_of(self, ws.manifest([log_source, ranges_source,
                                                    negative_source]))
        self.assertEqual(code, 2)
        self.assertEqual([c['reason'] for c in report['conflicts']], ['contradiction'])
        self.assertEqual(report['gaps'], [])
        self.assertEqual(report['unchecked'], [])
        self.assertEqual(report['differences'], [])
        found = observations(report, 'framebuffer')
        self.assertEqual({obs['state'] for obs in found}, {'located', 'absent'})
        conflict = report['conflicts'][0]
        self.assertIs(conflict['same_stage'], True)
        self.assertEqual(conflict['intersections'], [])
        roles = {conflict['left']['role']: conflict['left'],
                 conflict['right']['role']: conflict['right']}
        self.assertEqual(roles['negative']['basis'], basis('framebuffer'))
        self.assertEqual(roles['framebuffer']['values'][0]['start'], 0x2000)

    def test_negative_different_run_rejected(self):
        ws = self.ws
        log_source = ws.source('s0001', 'efi-console', 'a.log', A_LOG)
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        negative_source = ws.source('s0003', 'ranges', 'c.json',
                                    ranges_text([], [negative('framebuffer')]),
                                    run=OTHER_RUN)
        result = ws.cli(ws.manifest([log_source, ranges_source, negative_source]))
        cli_error(self, result, 's0003', 'run')

    def test_b_counterexamples_keep_gap(self):
        ws = self.ws
        entries = z_entries()
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(entries))
        log_source = ws.source('s0001', 'efi-console', 'a.log', A_LOG)
        variants = [
            ('partial', 'uefi', False, [], [negative('framebuffer')]),
            ('other_stage', 'linux', True, [], [negative('framebuffer')]),
            ('other_item', 'uefi', True, [], [negative('payload')]),
            ('empty_list', 'uefi', True, [], []),
            ('omitted', 'uefi', True, [], None),
        ]
        for label, stage, complete, entries_list, negatives in variants:
            with self.subTest(label=label):
                c_text = ranges_text(entries_list, negatives)
                neg_source = ws.source('s0003', 'ranges', 'c_%s.json' % label, c_text,
                                       stage=stage, complete=complete)
                path = ws.manifest([log_source, ranges_source, neg_source])
                code, report = report_of(self, path)
                self.assertEqual(code, 2)
                self.assertIn(('framebuffer', 'uefi', RUN, 'unreadable'), gaps_set(report))
        for label, stage, complete, entries_list, negatives in variants:
            with self.subTest(label=label, order='swapped'):
                c_text = ranges_text(entries_list, negatives)
                neg_source = ws.source('s0003', 'ranges', 'c_swap_%s.json' % label, c_text,
                                       stage=stage, complete=complete)
                path = ws.manifest([neg_source, ranges_source, log_source])
                code, report = report_of(self, path)
                self.assertEqual(code, 2)
                self.assertIn(('framebuffer', 'uefi', RUN, 'unreadable'), gaps_set(report))

    def test_allowed_negative_items(self):
        ws = self.ws
        all_negatives = [negative(item) for item in ALLOWED_NEGATIVE]
        source = ws.source('s0001', 'ranges', 'c.json', ranges_text([], all_negatives))
        path = ws.manifest([source])
        report = evidence.evaluate(str(path))
        for item in ALLOWED_NEGATIVE:
            found = observations(report, item)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]['state'], 'absent')
            self.assertEqual(found[0]['basis'], basis(item))
            self.assertFalse([g for g in report['gaps'] if g['item'] == item])
        self.assertEqual({g['item'] for g in report['gaps']},
                         {'efi_memory_map', 'ram_banks', 'runtime_reserved'})
        for item in ALLOWED_NEGATIVE:
            with self.subTest(item=item):
                ws_item = Workspace(self)
                source = ws_item.source('s0001', 'ranges', 'c.json',
                                        ranges_text([], [negative(item)]))
                report = evidence.evaluate(str(ws_item.manifest([source])))
                self.assertEqual(observations(report, item)[0]['state'], 'absent')

    def test_negative_rejections(self):
        ws = self.ws
        base_entry = negative('framebuffer')

        def case(name, negatives):
            with self.subTest(name=name):
                source = ws.source('s0003', 'ranges', 'c_%s.json' % name,
                                   ranges_text([], negatives))
                self.assertEqual(ws.error_of(ws.manifest([source])), ('s0003', name_reason))
                cli_error(self, ws.cli(ws.manifest([source])), 's0003', name_reason)

        name_reason = 'negative'
        for bad_item in ['ram_banks', 'efi_memory_map', 'runtime_reserved']:
            mutated = copy.deepcopy(base_entry)
            mutated['item'] = bad_item
            case('forbidden_' + bad_item, [mutated])
            matching = dict(item=bad_item, basis=dict(
                ref=BASIS_REF, scope='all_runtime_requests', target=bad_item,
                examined=2, excluded_by='every_record_excludes_target'))
            case('forbidden_matching_' + bad_item, [matching])
        mutated = copy.deepcopy(base_entry)
        mutated['basis']['target'] = 'payload'
        case('target', [mutated])
        mutated = copy.deepcopy(base_entry)
        mutated['basis']['scope'] = 'all_load_records'
        case('scope_pair', [mutated])
        mutated = copy.deepcopy(base_entry)
        mutated['basis']['ref'] = '0' * 64
        case('zero_ref', [mutated])
        mutated = copy.deepcopy(base_entry)
        mutated['basis']['examined'] = 0
        case('exam_zero', [mutated])
        mutated = copy.deepcopy(base_entry)
        mutated['basis']['examined'] = -2
        case('exam_negative', [mutated])
        name_reason = 'duplicate'
        case('duplicate', [base_entry, copy.deepcopy(base_entry)])

        name_reason = 'schema'
        case('unknown_item', [dict(item='mystery', basis=basis('framebuffer'))])
        missing_basis = {'item': 'framebuffer'}
        case('missing_basis', [missing_basis])
        case('empty_basis', [{'item': 'framebuffer', 'basis': {}}])
        for label, mutate in [
            ('bad_ref', lambda b: b.update(ref='xyz')),
            ('upper_ref', lambda b: b.update(ref='A' * 64)),
            ('short_ref', lambda b: b.update(ref='a' * 63)),
            ('exam_bool', lambda b: b.update(examined=True)),
            ('exam_float', lambda b: b.update(examined=2.0)),
            ('exam_str', lambda b: b.update(examined='2')),
            ('failure_excluded', lambda b: b.update(excluded_by='GOP unavailable')),
            ('failure_scope', lambda b: b.update(scope='GOP unavailable')),
            ('scope_universe', lambda b: b.update(scope='every_output_no_buffer')),
            ('excluded_universe', lambda b: b.update(excluded_by='all_display_outputs')),
            ('unknown_target', lambda b: b.update(target='mystery')),
            ('missing_field', lambda b: b.pop('target')),
            ('extra_field', lambda b: b.update(extra='x')),
        ]:
            mutated = negative('framebuffer')
            mutate(mutated['basis'])
            case(label, [mutated])
        case('duplicate_missing_basis', [base_entry, {'item': 'framebuffer'}])
        name_reason = 'duplicate'
        dup_target = copy.deepcopy(base_entry)
        dup_target['basis']['target'] = 'payload'
        case('duplicate_target', [base_entry, dup_target])

    def test_negative_self_reference(self):
        fixed = evidence._load_fixed()
        ref = 'a' * 64
        source = dict(id='s0003', stage='uefi', run=RUN, type='ranges', unit='bytes',
                      complete=True, file='c.json', sha256=ref)
        document = {'ranges': [], 'negatives': [dict(item='payload', basis=dict(
            ref=ref, scope='all_load_records', target='payload', examined=1,
            excluded_by='every_record_excludes_payload'))]}
        with self.assertRaises(evidence.Invalid) as context:
            evidence._ranges_entries(document, source, fixed)
        self.assertEqual((context.exception.source, context.exception.reason),
                         ('s0003', 'negative'))


class RangesRules(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace(self)

    def ranges_source(self, entries, complete=True, stage='uefi', negatives=None,
                      transform=None):
        text = ranges_text(entries, negatives)
        if transform:
            text = transform(text)
        return self.ws.source('s0001', 'ranges', 'b.json', text,
                              complete=complete, stage=stage)

    def assert_ranges_error(self, source, reason, cli=False, ws=None):
        ws = ws or self.ws
        path = ws.manifest([source])
        self.assertEqual(ws.error_of(path), ('s0001', reason))
        if cli:
            cli_error(self, ws.cli(path), 's0001', reason)

    def test_valid_boundaries(self):
        entries = [entry('bank', 'bank', 0x1000, 0x1000),
                   entry('bank', 'bank', 0x2000, 0x1000)]
        ws = self.ws
        source = self.ranges_source(entries)
        report = evidence.evaluate(str(ws.manifest([source])))
        self.assertEqual(observations(report, 'ram_banks')[0]['state'], 'located')
        self.assertEqual(len(observations(report, 'ram_banks')[0]['values']), 2)
        top = [entry('bank', 'bank', 0x1000, 0x1000),
               entry('bank', 'bank', 2 ** 64 - 0x1000, 0x1000)]
        ws2 = Workspace(self)
        source = ws2.source('s0001', 'ranges', 'b.json', ranges_text(top))
        report = evidence.evaluate(str(ws2.manifest([source])))
        self.assertEqual(observations(report, 'ram_banks')[0]['values'][-1]['end_exclusive'],
                         2 ** 64)

    def test_range_semantic_mutations(self):
        ws = self.ws
        base = entry('payload', 'p0001', 0x1000, 0x1000)
        cases = {
            'zero_start': [dict(base, start=0, bytes=0x1000, end_exclusive=0x1000)],
            'zero_length': [dict(base, start=0x1000, bytes=0, end_exclusive=0x1000)],
            'overflow': [dict(base, start=2 ** 64 - 0x1000, bytes=0x2000,
                              end_exclusive=2 ** 64)],
            'length_as_end': [dict(base, bytes=0x2000, end_exclusive=0x2000)],
            'arithmetic': [dict(base, end_exclusive=0x3000)],
        }
        for label, entries in cases.items():
            with self.subTest(label=label):
                ws_case = Workspace(self)
                source = ws_case.source('s0001', 'ranges', 'b.json', ranges_text(entries))
                self.assert_ranges_error(source, 'range', ws=ws_case)
        for label, mutate in [
            ('bool_start', lambda e: e.update(start=True)),
            ('bool_bytes', lambda e: e.update(bytes=True)),
            ('bool_end', lambda e: e.update(end_exclusive=True)),
            ('float_start', lambda e: e.update(start=4096.0)),
            ('float_bytes', lambda e: e.update(bytes=4096.0)),
            ('string_start', lambda e: e.update(start='4096')),
        ]:
            with self.subTest(label=label):
                mutated = copy.deepcopy(base)
                mutate(mutated)
                ws_case = Workspace(self)
                source = ws_case.source('s0001', 'ranges', 'b.json', ranges_text([mutated]))
                self.assert_ranges_error(source, 'schema', ws=ws_case)
        dynamic = entry('dynamic', 'adsp_region', 0x400000, 12582912)
        ws_case = Workspace(self)
        source = ws_case.source('s0001', 'ranges', 'b.json', ranges_text([dynamic, dynamic]))
        self.assert_ranges_error(source, 'duplicate', ws=ws_case)
        reserved = entry('reserved', 'r0001', 0x4000, 0x1000)
        ws_case = Workspace(self)
        source = ws_case.source('s0001', 'ranges', 'b.json', ranges_text([reserved, reserved]))
        self.assert_ranges_error(source, 'duplicate', ws=ws_case)
        for label, entries in [
            ('overlap_bank', [entry('bank', 'bank', 0x1000, 0x2000),
                              entry('bank', 'bank', 0x2000, 0x2000)]),
            ('duplicate_bank', [entry('bank', 'bank', 0x1000, 0x1000),
                                entry('bank', 'bank', 0x1000, 0x1000)]),
        ]:
            with self.subTest(label=label):
                ws_case = Workspace(self)
                source = ws_case.source('s0001', 'ranges', 'b.json', ranges_text(entries))
                self.assert_ranges_error(source, 'range', ws=ws_case)

    def test_ranges_schema_and_json_errors(self):
        base = entry('payload', 'p0001', 0x1000, 0x1000)
        mutations = [
            ('bank_node', [entry('bank', 'other', 0x1000, 0x1000)]),
            ('reserved_node', [entry('reserved', 'x0001', 0x1000, 0x1000)]),
            ('payload_node', [entry('payload', 'r0001', 0x1000, 0x1000)]),
            ('dynamic_unknown', [entry('dynamic', 'mystery', 0x400000, 0x1000)]),
            ('framebuffer_node', [entry('framebuffer', 'screen', 0x1000, 0x1000)]),
            ('bad_role', [dict(base, role='other')]),
            ('extra_field', [dict(base, extra=1)]),
            ('missing_field', [{'role': 'payload', 'node': 'p0001', 'start': 0x1000,
                                'bytes': 0x1000}]),
        ]
        for label, entries in mutations:
            with self.subTest(label=label):
                ws = Workspace(self)
                source = ws.source('s0001', 'ranges', 'b.json', ranges_text(entries))
                self.assert_ranges_error(source, 'schema', ws=ws)
        bad_documents = ['[]', '{}', '{"ranges":{}}', '{"ranges":[],"extra":[]}',
                         '{"ranges":[],"negatives":{}}']
        for label, text in enumerate(bad_documents):
            with self.subTest(label='doc%s' % label):
                ws = Workspace(self)
                source = ws.source('s0001', 'ranges', 'b.json', text)
                self.assert_ranges_error(source, 'schema', ws=ws)
        json_bad = ['', '{', '{"ranges":[],"ranges":[]}', '{"ranges":[NaN]}',
                    '{"ranges":[]} extra']
        for label, text in enumerate(json_bad):
            with self.subTest(label='json%s' % label):
                ws = Workspace(self)
                source = ws.source('s0001', 'ranges', 'b.json', text)
                self.assert_ranges_error(source, 'json', ws=ws)

    def test_partial_ranges(self):
        ws = self.ws
        entries = [entry('bank', 'bank', 0x1000, 0x1000),
                   entry('bank', 'bank', 0x2000, 0x1000),
                   entry('payload', 'p0001', 0x4000, 0x1000)]
        source = self.ranges_source(entries, complete=False, negatives=[negative('framebuffer')])
        path = ws.manifest([source])
        code, report = report_of(self, path)
        self.assertEqual(code, 2)
        for item in ('ram_banks', 'payload', 'framebuffer'):
            found = observations(report, item)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]['state'], 'unreadable')
            self.assertEqual(found[0]['reasons'], ['partial'])
            self.assertEqual(found[0]['values'], [])
        self.assertEqual([u['item'] for u in report['unchecked']],
                         ['framebuffer', 'payload', 'ram_banks'])
        self.assertTrue(all(u['reason'] == 'partial' and u['source'] == 's0001'
                            for u in report['unchecked']))
        self.assertEqual(len(report['intervals']), 29 + 3)
        empty = self.ranges_source([], complete=False, transform=None)
        ws_empty = Workspace(self)
        source = ws_empty.source('s0001', 'ranges', 'b.json', ranges_text([]), complete=False)
        report_empty = evidence.evaluate(str(ws_empty.manifest([source])))
        self.assertEqual(report_empty['unchecked'], [])
        for item in report_empty['items']:
            if item['item'] not in ('efi_memory_map', 'ram_banks', 'runtime_reserved',
                                    'framebuffer', 'payload') and item['item'] not in DYNAMIC_NAMES:
                self.fail('unexpected item')
        self.assertEqual(observations(report_empty, 'payload')[0]['state'], 'not_collected')

    def test_partial_plus_complete_keeps_unchecked(self):
        ws = self.ws
        log_source = ws.source('s0001', 'efi-console', 'a.log', Z_LOG)
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        partial = ws.source('s0003', 'ranges', 'p.json',
                            ranges_text([entry('payload', 'p0001', 0x1000, 0x1000)]),
                            complete=False)
        code, report = report_of(self, ws.manifest([log_source, ranges_source, partial]))
        self.assertEqual(code, 2)
        self.assertEqual(report['gaps'], [])
        self.assertEqual(report['conflicts'], [])
        self.assertEqual(report['differences'], [])
        self.assertEqual([u['item'] for u in report['unchecked']], ['payload'])
        self.assertEqual(report['unchecked'][0]['reason'], 'partial')
        self.assertEqual(len(observations(report, 'payload')), 2)
        self.assertEqual({obs['state'] for obs in observations(report, 'payload')},
                         {'located', 'unreadable'})

    def test_dynamic_unchecked_cases(self):
        ws = self.ws
        dynamic = entry('dynamic', 'adsp_region', 0x400000, 12582912)
        ws_case = Workspace(self)
        source = ws_case.source('s0001', 'ranges', 'b.json', ranges_text([dynamic]))
        path = ws_case.manifest([source])
        code, report = report_of(self, path)
        self.assertEqual(code, 2)
        obs = observations(report, 'adsp_region')[0]
        self.assertEqual(obs['state'], 'unlocated')
        self.assertEqual(obs['values'], [])
        self.assertEqual(report['unchecked'], [dict(item='adsp_region', source='s0001',
                                                    stage='uefi', run=RUN, reason='no_bank')])
        self.assertIn(('adsp_region', 'uefi', RUN, 'unlocated'), gaps_set(report))
        ws_stage = Workspace(self)
        dyn_source = ws_stage.source('s0001', 'ranges', 'b.json', ranges_text([dynamic]))
        bank_source = ws_stage.source('s0002', 'ranges', 'c.json',
                                      ranges_text([entry('bank', 'bank', 0x1000, 0x200000000)]),
                                      stage='bootloader')
        code, report = report_of(self, ws_stage.manifest([dyn_source, bank_source]))
        self.assertEqual(code, 2)
        self.assertEqual(observations(report, 'adsp_region')[0]['state'], 'unlocated')
        self.assertIn(dict(item='adsp_region', source='s0001', stage='uefi', run=RUN,
                           reason='no_bank'), report['unchecked'])
        ws_disagree = Workspace(self)
        dyn_source = ws_disagree.source('s0001', 'ranges', 'b.json',
                                        ranges_text([dynamic, entry('bank', 'bank', 0x1000,
                                                                   0x1fffff000)]))
        bank_source = ws_disagree.source('s0002', 'ranges', 'c.json',
                                         ranges_text([entry('bank', 'bank', 0x1000,
                                                            0x2fffff000)]))
        code, report = report_of(self, ws_disagree.manifest([dyn_source, bank_source]))
        self.assertEqual(code, 2)
        self.assertEqual(observations(report, 'adsp_region')[0]['state'], 'unlocated')
        self.assertIn(dict(item='adsp_region', source='s0001', stage='uefi', run=RUN,
                           reason='bank_disagreement'), report['unchecked'])
        reasons = [c['reason'] for c in report['conflicts']]
        self.assertIn('bank_difference', reasons)

    def test_check_placements_arguments(self):
        ws = self.ws
        path, _, _ = ws.z()
        calls = []
        real = check_placements.check

        def wrapped(banks, placements):
            calls.append((copy.deepcopy(banks), copy.deepcopy(placements)))
            return real(banks, placements)

        with mock.patch.object(evidence.check_placements, 'check', side_effect=wrapped):
            report = evidence.evaluate(str(path))
        self.assertEqual(len(calls), 13)
        for banks, placements in calls:
            self.assertEqual(banks, [[0x1000, 0x200000000]])
            self.assertEqual(len(placements), 1)
            node = next(iter(placements))
            self.assertIn(node, DYNAMIC_NAMES)
            self.assertEqual(len(placements[node]), 2)
        self.assertEqual(report['unchecked'], [])

    def test_constraint_details_and_continuation(self):
        ws = self.ws
        cases = [
            ('size_alignment', 'size_alignment',
             [entry('dynamic', 'cdsp_region', 0x400000, 0x200000),
              entry('bank', 'bank', 0x1000, 0x200000000)]),
            ('window', 'window',
             [entry('dynamic', 'camera_mem_region', 0x2000000, 1073741824),
              entry('bank', 'bank', 0x1000, 0x200000000)]),
            ('outside_bank', 'outside_bank',
             [entry('dynamic', 'adsp_region', 0x400000, 12582912),
              entry('bank', 'bank', 0x1000, 0x1000)]),
            ('outside_bank_cross', 'outside_bank',
             [entry('dynamic', 'adsp_region', 0x400000, 0xc00000),
              entry('bank', 'bank', 0x400000, 0x400000),
              entry('bank', 'bank', 0x800000, 0x1800000)]),
            ('fixed_overlap', 'fixed_overlap',
             [entry('dynamic', 'cdsp_region', 0x80000000, 4194304),
              entry('bank', 'bank', 0x1000, 0x200000000)]),
        ]
        for label, detail, entries in cases:
            with self.subTest(label=label, detail=detail):
                ws_case = Workspace(self)
                source = ws_case.source('s0001', 'ranges', 'b.json', ranges_text(entries))
                report = evidence.evaluate(str(ws_case.manifest([source])))
                constraints = [c for c in report['conflicts'] if c['reason'] == 'constraint']
                self.assertEqual(len(constraints), 1)
                self.assertEqual(constraints[0]['detail'], detail)
                self.assertIs(constraints[0]['same_stage'], False)
                self.assertEqual(constraints[0]['intersections'], [])
                self.assertEqual(constraints[0]['left']['role'], 'dynamic')
                self.assertEqual(constraints[0]['right']['role'], 'request')
                self.assertEqual(constraints[0]['right']['source'], 'static')
                self.assertEqual(constraints[0]['right']['stage'], 'firmware-image')
                self.assertIsNone(constraints[0]['right']['run'])

    def test_overlapping_dynamic_continues_and_lists_all(self):
        ws = self.ws
        entries = [entry('payload', 'p0001', 0x1000, 0x1000),
                   entry('reserved', 'r0001', 0x4000, 0x1000),
                   entry('dynamic', 'adsp_region', 0x80000000, 12582912),
                   entry('dynamic', 'cdsp_region', 0x80000000, 4194304),
                   entry('dynamic', 'sp_region', 0x400000, 16777216),
                   entry('dynamic', 'user_contig_region', 0x1c00000, 16777216),
                   entry('bank', 'bank', 0x1000, 0x200000000)]
        source = ws.source('s0001', 'ranges', 'b.json', ranges_text(entries))
        code, report = report_of(self, ws.manifest([source]))
        self.assertEqual(code, 2)
        constraints = [c for c in report['conflicts'] if c['reason'] == 'constraint']
        self.assertEqual(len(constraints), 2)
        self.assertTrue(all(c['detail'] == 'fixed_overlap' for c in constraints))
        overlaps = [c for c in report['conflicts'] if c['reason'] == 'overlap']
        self.assertEqual(len(overlaps), 7)
        self.assertTrue(all(c['intersections'] for c in overlaps))
        self.assertEqual(observations(report, 'adsp_region')[0]['state'], 'unlocated')
        self.assertEqual(observations(report, 'cdsp_region')[0]['state'], 'unlocated')
        self.assertEqual(observations(report, 'sp_region')[0]['state'], 'located')
        self.assertEqual(observations(report, 'user_contig_region')[0]['state'], 'located')


class ComparisonsAndStability(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace(self)

    def z_with_logs(self, logs):
        ws = self.ws
        sources = []
        for index, log in enumerate(logs, start=1):
            sid = 's%04d' % index
            name = 'log%d.log' % index
            sources.append(ws.source(sid, 'efi-console', name, log))
        sources.append(ws.source('s0099', 'ranges', 'b.json', ranges_text(z_entries())))
        path = ws.manifest(sources)
        report = evidence.evaluate(str(path))
        code = 2 if (report['gaps'] or report['conflicts'] or report['unchecked']) else 0
        return code, report

    def test_map_difference_and_interpretation(self):
        end_changed = Z_LOG.replace('MEM 0 2000 3000 8', 'MEM 0 2000 4000 8')
        code, report = self.z_with_logs([Z_LOG, end_changed])
        self.assertEqual(code, 2)
        self.assertEqual([c['reason'] for c in report['conflicts']], ['map_difference'])
        conflict = report['conflicts'][0]
        self.assertIs(conflict['same_stage'], True)
        self.assertNotIn('value_difference', [c['reason'] for c in report['conflicts']])
        pairs = sorted((i['left_index'], i['right_index'], i['start'], i['end_exclusive'])
                       for i in conflict['intersections'])
        self.assertEqual(pairs, [(0, 0, 0x1000, 0x2000), (1, 1, 0x2000, 0x3000)])
        attr_changed = Z_LOG.replace('MEM 0 2000 3000 8', 'MEM 0 2000 3000 9')
        code, report = self.z_with_logs([Z_LOG, attr_changed])
        self.assertEqual(code, 2)
        self.assertEqual(sorted(c['reason'] for c in report['conflicts']),
                         ['interpretation', 'map_difference'])
        for conflict in report['conflicts']:
            self.assertIs(conflict['same_stage'], True)
        interp = [c for c in report['conflicts'] if c['reason'] == 'interpretation'][0]
        self.assertEqual(interp['left']['values'][0]['attr'], 8)
        self.assertEqual(interp['right']['values'][0]['attr'], 9)
        self.assertEqual(interp['intersections'][0]['start'], 0x2000)
        self.assertNotIn('value_difference', [c['reason'] for c in report['conflicts']])

    def test_format_only_difference(self):
        changed = Z_LOG.replace('format=1', 'format=0')
        code, report = self.z_with_logs([Z_LOG, changed])
        self.assertEqual(code, 2)
        self.assertEqual([c['reason'] for c in report['conflicts']], ['value_difference'])
        conflict = report['conflicts'][0]
        self.assertIs(conflict['same_stage'], True)
        formats = sorted(side['values'][0]['format'] for side in (conflict['left'],
                                                                 conflict['right']))
        self.assertEqual(formats, [0, 1])

    def test_ranges_framebuffer_same_and_short(self):
        ws = self.ws
        entries = z_entries()

        def run_with_framebuffer(extra):
            ws_case = Workspace(self)
            log_source = ws_case.source('s0001', 'efi-console', 'a.log', Z_LOG)
            combined = entries + [extra]
            ranges_source = ws_case.source('s0002', 'ranges', 'b.json', ranges_text(combined))
            return report_of(self, ws_case.manifest([log_source, ranges_source]))

        code, report = run_with_framebuffer(entry('framebuffer', 'framebuffer', 0x2000, 0x1000))
        self.assertEqual(code, 0)
        self.assertEqual(report['conflicts'], [])
        self.assertEqual(report['differences'], [])
        self.assertEqual(report['gaps'], [])
        self.assertEqual(report['unchecked'], [])
        code, report = run_with_framebuffer(entry('framebuffer', 'framebuffer', 0x2000, 0x800))
        self.assertEqual(code, 2)
        self.assertEqual(sorted(c['reason'] for c in report['conflicts']),
                         ['overlap', 'value_difference'])
        for conflict in report['conflicts']:
            self.assertIs(conflict['same_stage'], True)

    def test_cross_stage_value_difference_disjoint(self):
        ws = self.ws
        log_source = ws.source('s0001', 'efi-console', 'a.log', Z_LOG)
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        other = ws.source('s0003', 'ranges', 'c.json',
                          ranges_text([entry('payload', 'p0001', 0x20000000, 0x1000)]),
                          stage='linux')
        code, report = report_of(self, ws.manifest([log_source, ranges_source, other]))
        value_diffs = [c for c in report['conflicts'] if c['reason'] == 'value_difference']
        self.assertEqual(len(value_diffs), 1)
        conflict = value_diffs[0]
        self.assertIs(conflict['same_stage'], False)
        self.assertEqual(conflict['intersections'], [])
        values = [side['values'] for side in (conflict['left'], conflict['right'])]
        starts = sorted(side[0]['start'] for side in values)
        self.assertEqual(starts, [0x1000, 0x20000000])
        phases = [d for d in report['differences'] if d['reason'] == 'phase_presence']
        self.assertEqual(len(phases), 1)
        self.assertIs(phases[0]['same_stage'], False)

    def test_bank_difference(self):
        ws = self.ws
        first = ws.source('s0001', 'efi-console', 'a.log', Z_LOG)
        changed = Z_LOG.replace('BANK 1000 1fffff000', 'BANK 1000 2fffff000')
        second = ws.source('s0002', 'efi-console', 'b.log', changed)
        code, report = report_of(self, ws.manifest([first, second]))
        self.assertEqual(code, 2)
        reasons = [c['reason'] for c in report['conflicts']]
        self.assertEqual(reasons, ['bank_difference'])
        conflict = report['conflicts'][0]
        self.assertEqual(conflict['left']['node'], 'ram_banks')
        self.assertEqual(conflict['right']['role'], 'bank')
        self.assertEqual(len(conflict['intersections']), 1)

    def test_same_address_different_objects_and_vx(self):
        ws = self.ws
        entries = [entry('bank', 'bank', 0x1000, 0x200000000),
                   entry('payload', 'p0001', 0x400000, 0x1000),
                   entry('dynamic', 'adsp_region', 0x400000, 12582912)]
        source = ws.source('s0001', 'ranges', 'b.json', ranges_text(entries))
        report = evidence.evaluate(str(ws.manifest([source])))
        overlaps = [c for c in report['conflicts'] if c['reason'] == 'overlap']
        self.assertEqual(len(overlaps), 1)
        self.assertEqual(overlaps[0]['intersections'][0]['start'], 0x400000)
        self.assertEqual(overlaps[0]['intersections'][0]['bytes'], 0x1000)
        ws_vx = Workspace(self)
        source = ws_vx.source('s0001', 'ranges', 'v.json',
                              ranges_text([entry('framebuffer', 'framebuffer',
                                                 0x9c000000, 0x1000)]))
        report = evidence.evaluate(str(ws_vx.manifest([source])))
        overlaps = [c for c in report['conflicts'] if c['reason'] == 'overlap']
        nodes = set()
        for conflict in overlaps:
            for side in (conflict['left'], conflict['right']):
                nodes.add(side['node'])
        self.assertIn('framebuffer', nodes)
        self.assertTrue({'cont_splash_region@9c000000', 'disp_rdump_region@9c000000'} <= nodes)
        self.assertEqual(len(overlaps), 2)

    def test_repeat_and_reorder_stability(self):
        ws = self.ws
        path, z_source, ranges_source = ws.z(
            failures=[dict(item='ram_banks', stage='linux', run=RUN, reason='denied'),
                      dict(item='payload', stage='linux', run=RUN, reason='unavailable')])
        first = ws.cli(path)
        second = ws.cli(path)
        self.assertEqual(first.returncode, second.returncode)
        self.assertEqual(first.stdout, second.stdout)
        report = json.loads(first.stdout)
        reordered = ws.manifest([ranges_source, z_source],
                                [dict(item='payload', stage='linux', run=RUN, reason='unavailable'),
                                 dict(item='ram_banks', stage='linux', run=RUN, reason='denied')])
        third = ws.cli(reordered)
        self.assertEqual(third.stdout, first.stdout)
        raw = json.loads(path.read_text())
        keys = list(raw)
        raw_text = json.dumps({key: raw[key] for key in reversed(keys)}, sort_keys=False)
        reversed_path = ws.raw_manifest(raw_text, 'reversed.json')
        fourth = ws.cli(reversed_path)
        self.assertEqual(fourth.stdout, first.stdout)
        shuffled = list(z_entries())
        shuffled.reverse()
        new_ranges = ranges_text(shuffled)
        new_ranges_source = ws.source('s0002', 'ranges', 'b2.json', new_ranges)
        new_sources = [dict(z_source), new_ranges_source]
        ranged_path = ws.manifest(new_sources,
                                  [dict(item='ram_banks', stage='linux', run=RUN,
                                        reason='denied'),
                                   dict(item='payload', stage='linux', run=RUN,
                                        reason='unavailable')])
        fifth = ws.cli(ranged_path)
        stripped_first = json.loads(first.stdout)
        stripped_fifth = json.loads(fifth.stdout)
        for report_doc in (stripped_first, stripped_fifth):
            for source in report_doc['sources']:
                source.pop('sha256')
        self.assertEqual(evidence.canon(stripped_first), evidence.canon(stripped_fifth))
        self.assertEqual(report['sources'][1]['id'], 's0002')

    def test_r6_matrix_combinations(self):
        ws = self.ws
        log_source = ws.source('s0001', 'efi-console', 'a.log', Z_LOG)
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        basis_entry = negative('payload')

        def build(sources, failures):
            return evidence.evaluate(str(ws.manifest(sources, failures)))

        located = ws.source('s0003', 'ranges', 'l.json',
                            ranges_text([entry('payload', 'p0001', 0x2000, 0x1000)]))
        absent = ws.source('s0004', 'ranges', 'a.json', ranges_text([], [basis_entry]))
        absent2 = ws.source('s0005', 'ranges', 'a2.json', ranges_text([], [basis_entry]))
        located2 = ws.source('s0006', 'ranges', 'l2.json',
                             ranges_text([entry('payload', 'p0001', 0x2000, 0x1000)]))
        failure = dict(item='payload', stage='uefi', run=RUN, reason='denied')
        failure2 = dict(item='payload', stage='uefi', run=RUN, reason='read_error')

        report = build([located], [failure])
        self.assertNotIn(('payload', 'uefi', RUN, 'unreadable'), gaps_set(report))
        self.assertEqual({obs['state'] for obs in observations(report, 'payload')},
                         {'located', 'unreadable'})
        report = build([absent], [failure])
        self.assertNotIn(('payload', 'uefi', RUN, 'unreadable'), gaps_set(report))
        self.assertEqual({obs['state'] for obs in observations(report, 'payload')},
                         {'absent', 'unreadable'})
        report = build([located, absent], [])
        self.assertNotIn(('payload', 'uefi', RUN, 'unreadable'), gaps_set(report))
        self.assertEqual([c['reason'] for c in report['conflicts']], ['contradiction'])
        report = build([absent, absent2], [])
        self.assertNotIn(('payload', 'uefi', RUN, 'unreadable'), gaps_set(report))
        self.assertEqual(report['conflicts'], [])
        report = build([located, located2], [])
        self.assertEqual(report['conflicts'], [])
        self.assertNotIn(('payload', 'uefi', RUN, 'unreadable'), gaps_set(report))
        report = build([], [failure, failure2])
        self.assertIn(('payload', 'uefi', RUN, 'unreadable'), gaps_set(report))
        self.assertEqual(len(observations(report, 'payload')), 2)
        self.assertEqual(sorted(obs['reasons'][0] for obs in observations(report, 'payload')),
                         ['denied', 'read_error'])
        report = build([], [failure])
        self.assertIn(('payload', 'uefi', RUN, 'unreadable'), gaps_set(report))

        dynamic = entry('dynamic', 'adsp_region', 0x400000, 12582912)
        bank = entry('bank', 'bank', 0x1000, 0x200000000)
        valid_source = ws.source('s0007', 'ranges', 'd.json',
                                 ranges_text([bank, dynamic]))
        failing_source = ws.source('s0008', 'ranges', 'e.json',
                                   ranges_text([bank, entry('dynamic', 'adsp_region',
                                                            0x80000000, 12582912)]))
        neg_dynamic = ws.source('s0009', 'ranges', 'n.json',
                                ranges_text([], [negative('adsp_region')]))
        report = build([valid_source], [])
        self.assertEqual(observations(report, 'adsp_region')[0]['state'], 'located')
        report = build([valid_source, failing_source], [])
        self.assertFalse([g for g in report['gaps'] if g['item'] == 'adsp_region'])
        self.assertIn('constraint', [c['reason'] for c in report['conflicts']])
        self.assertEqual({obs['state'] for obs in observations(report, 'adsp_region')},
                         {'located', 'unlocated'})
        report = build([failing_source, neg_dynamic], [])
        self.assertFalse([g for g in report['gaps'] if g['item'] == 'adsp_region'])
        self.assertEqual({obs['state'] for obs in observations(report, 'adsp_region')},
                         {'unlocated', 'absent'})
        failing_source2 = ws.source('s0010', 'ranges', 'f.json',
                                    ranges_text([entry('dynamic', 'adsp_region',
                                                       0x80000000, 12582912)]))
        report = build([failing_source, failing_source2], [])
        self.assertEqual({obs['state'] for obs in observations(report, 'adsp_region')},
                         {'unlocated'})
        self.assertIn(('adsp_region', 'uefi', RUN, 'unlocated'), gaps_set(report))
        report = build([failing_source], [dict(item='adsp_region', stage='uefi', run=RUN,
                                               reason='denied')])
        self.assertIn(('adsp_region', 'uefi', RUN, 'unreadable'), gaps_set(report))
        report = build([], [dict(item='payload', stage='uefi', run=None, reason='denied'),
                            dict(item='payload', stage='uefi', run=None, reason='read_error')])
        self.assertEqual(len(observations(report, 'payload')), 2)
        self.assertIn(('payload', 'uefi', None, 'unreadable'), gaps_set(report))
        self.assertEqual(len([g for g in report['gaps'] if g['item'] == 'payload']), 1)
        report = build([located], [dict(item='payload', stage='linux', run=RUN,
                                        reason='denied')])
        self.assertIn(('payload', 'linux', RUN, 'unreadable'), gaps_set(report))
        self.assertNotIn(('payload', 'uefi', RUN, 'unreadable'), gaps_set(report))

    def test_three_blockers_and_bad_digest_order(self):
        ws = self.ws
        mutated = Z_LOG.replace('MEM 0 2000 3000 8', 'MEM 0 2000 3000 9')
        conflict_source = ws.source('s0003', 'efi-console', 'c.log', mutated)
        gap_failure = dict(item='payload', stage='linux', run=RUN, reason='denied')
        partial_source = ws.source('s0004', 'ranges', 'p.json',
                                   ranges_text([], [negative('framebuffer')]), complete=False)
        log_source = ws.source('s0001', 'efi-console', 'a.log', Z_LOG)
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        path = ws.manifest([log_source, ranges_source, conflict_source, partial_source],
                           [gap_failure])
        code, report = report_of(self, path)
        self.assertEqual(code, 2)
        self.assertTrue(report['conflicts'])
        self.assertTrue(report['gaps'])
        self.assertTrue(report['unchecked'])
        code, report = report_of(self, ws.manifest([log_source, ranges_source],
                                                   [gap_failure]))
        self.assertEqual(code, 2)
        self.assertEqual(report['conflicts'], [])
        self.assertEqual(report['unchecked'], [])
        self.assertTrue(report['gaps'])
        code, report = report_of(self, ws.manifest([log_source, ranges_source,
                                                    conflict_source]))
        self.assertEqual(code, 2)
        self.assertEqual(report['gaps'], [])
        self.assertEqual(report['unchecked'], [])
        self.assertTrue(report['conflicts'])

        bad_file = ws.source('s0005', 'ranges', 'good.json',
                             ranges_text([entry('payload', 'p0001', 0x9000, 0x1000)]),
                             sha256='0' * 64)
        forward = ws.manifest([bad_file, log_source, ranges_source, conflict_source,
                               partial_source], [gap_failure])
        result = ws.cli(forward)
        cli_error(self, result, 's0005', 'digest')
        backward = ws.manifest([log_source, ranges_source, conflict_source,
                                partial_source, bad_file], [gap_failure])
        result = ws.cli(backward)
        cli_error(self, result, 's0005', 'digest')

    def test_reordered_map_mutations_do_not_reverse(self):
        ws = self.ws
        end_changed = Z_LOG.replace('MEM 0 2000 3000 8', 'MEM 0 2000 4000 8')
        for changed in (end_changed, Z_LOG.replace('MEM 0 2000 3000 8', 'MEM 0 2000 3000 9'),
                        Z_LOG):
            report_a = evidence.evaluate(str(ws.manifest([
                ws.source('s0001', 'efi-console', 'a1.log', Z_LOG),
                ws.source('s0002', 'efi-console', 'a2.log', changed),
                ws.source('s0003', 'ranges', 'b.json', ranges_text(z_entries()))])))
            report_b = evidence.evaluate(str(ws.manifest([
                ws.source('s0003', 'ranges', 'b.json', ranges_text(z_entries())),
                ws.source('s0002', 'efi-console', 'a2.log', changed),
                ws.source('s0001', 'efi-console', 'a1.log', Z_LOG)])))
            self.assertEqual(evidence.canon(report_a), evidence.canon(report_b))

    def test_phase_presence_only(self):
        ws = self.ws
        log_source = ws.source('s0001', 'efi-console', 'a.log', Z_LOG)
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        linux_negative = ws.source('s0003', 'ranges', 'c.json',
                                   ranges_text([], [negative('framebuffer')]), stage='linux')
        code, report = report_of(self, ws.manifest([log_source, ranges_source,
                                                    linux_negative]))
        self.assertEqual(code, 0)
        self.assertEqual(report['gaps'], [])
        self.assertEqual(report['conflicts'], [])
        self.assertEqual(report['unchecked'], [])
        self.assertEqual([d['reason'] for d in report['differences']], ['phase_presence'])
        difference = report['differences'][0]
        self.assertIs(difference['same_stage'], False)
        self.assertEqual(difference['intersections'], [])
        roles = {difference['left']['role']: difference['left'],
                 difference['right']['role']: difference['right']}
        self.assertEqual(roles['negative']['basis'], basis('framebuffer'))
        self.assertEqual(roles['framebuffer']['source'], 's0001')

    def test_isolated_unchecked_from_partial_negative(self):
        ws = self.ws
        log_source = ws.source('s0001', 'efi-console', 'a.log', Z_LOG)
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        partial = ws.source('s0003', 'ranges', 'p.json',
                            ranges_text([], [negative('framebuffer')]), complete=False)
        code, report = report_of(self, ws.manifest([log_source, ranges_source, partial]))
        self.assertEqual(code, 2)
        self.assertEqual(report['gaps'], [])
        self.assertEqual(report['conflicts'], [])
        self.assertEqual(report['differences'], [])
        self.assertEqual(len(report['unchecked']), 1)
        self.assertEqual(report['unchecked'][0]['reason'], 'partial')


class PathsAndErrors(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace(self)
        self.payload = ranges_text([entry('payload', 'p0001', 0x1000, 0x1000)])

    def assert_path_error(self, file_name, source, reason, files=None, symlinks=None,
                          complete=True):
        ws = self.ws
        for name, content in (files or {}).items():
            ws.write(name, content)
        for name, target in (symlinks or {}).items():
            link = ws.root / name
            link.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, link)
        data = (files or {}).get(file_name, (files or {}).get('sub/a.json', self.payload))
        if isinstance(data, str):
            data = data.encode()
        record = dict(id='s0001', stage='uefi', run=RUN, type='ranges', unit='bytes',
                      complete=complete, file=file_name, sha256=sha(data))
        path = ws.manifest([record])
        self.assertEqual(ws.error_of(path), ('s0001', reason))
        cli_error(self, ws.cli(path), 's0001', reason)

    def test_valid_subdirectory_and_inside_link(self):
        ws = self.ws
        record_a = ws.source('s0001', 'ranges', 'sub/a.json', self.payload)
        ws.write_link = os.symlink('sub/a.json', ws.root / 'link.json')
        record_b = dict(record_a, id='s0002', file='link.json')
        result = ws.cli(ws.manifest([record_a, record_b]))
        self.assertEqual(result.stderr, '')
        self.assertEqual(result.returncode, 2)
        report = json.loads(result.stdout)
        self.assertEqual(len(observations(report, 'payload')), 2)

    def test_alias_reads_original_bytes_once(self):
        ws = self.ws
        data = self.payload.encode()
        real = os.open
        calls = []
        target = str((ws.root / 'sub' / 'a.json').resolve())
        ws.write('sub/a.json', data)
        os.symlink('sub/a.json', ws.root / 'link.json')
        source_a = dict(id='s0001', stage='uefi', run=RUN, type='ranges', unit='bytes',
                        complete=True, file='sub/a.json', sha256=sha(data))
        source_b = dict(id='s0002', stage='uefi', run=RUN, type='ranges', unit='bytes',
                        complete=True, file='link.json', sha256=sha(data))
        path = ws.manifest([source_a, source_b])

        def fake_open(name, flags, *args, **kwargs):
            fd = real(name, flags, *args, **kwargs)
            try:
                matches = os.path.realpath(name) == target
            except OSError:
                matches = False
            if matches:
                calls.append(str(name))
                if len(calls) == 1:
                    replacement = ws.root / 'short.tmp'
                    replacement.write_bytes(b'{}')
                    os.replace(replacement, ws.root / 'sub' / 'a.json')
            return fd

        with mock.patch('os.open', side_effect=fake_open):
            report = evidence.evaluate(str(path))
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(observations(report, 'payload')), 2)
        self.assertEqual(observations(report, 'payload')[0]['source'], 's0001')

    def test_digest_before_encoding_and_content(self):
        ws = self.ws
        bad_bytes = b'\xff\xfe\x00'
        source = dict(id='s0001', stage='uefi', run=RUN, type='ranges', unit='bytes',
                      complete=True, file='bad.bin', sha256='a' * 64)
        ws.write('bad.bin', bad_bytes)
        path = ws.manifest([source])
        self.assertEqual(ws.error_of(path), ('s0001', 'digest'))
        cli_error(self, ws.cli(path), 's0001', 'digest')
        source = dict(source, file='bad.json', sha256='b' * 64)
        ws.write('bad.json', b'{} extra')
        self.assertEqual(ws.error_of(ws.manifest([source])), ('s0001', 'digest'))
        bad_log = b'MAP invalid header\n\xff'
        source = dict(source, type='efi-console', file='bad.log', sha256=sha(bad_log))
        ws.write('bad.log', bad_log)
        path = ws.manifest([source])
        self.assertEqual(ws.error_of(path), ('s0001', 'encoding'))
        cli_error(self, ws.cli(path), 's0001', 'encoding')

    def test_path_forms_and_filesystem_errors(self):
        ws = self.ws
        files = {'sub/a.json': self.payload}
        for name, reason in [('../outside.json', 'path'), ('/etc/passwd', 'path'),
                             ('C:file', 'path'), ('sub\\a.json', 'path'),
                             ('', 'path'), ('sub//a.json', 'path'), ('./a.json', 'path'),
                             ('sub/../a.json', 'path'), ('missing.json', 'file')]:
            with self.subTest(name=name):
                case_ws = Workspace(self)
                for file_name, content in files.items():
                    case_ws.write(file_name, content)
                data = self.payload.encode()
                record = dict(id='s0001', stage='uefi', run=RUN, type='ranges', unit='bytes',
                              complete=True, file=name, sha256=sha(data))
                path = case_ws.manifest([record])
                self.assertEqual(case_ws.error_of(path), ('s0001', reason))
                cli_error(self, case_ws.cli(path), 's0001', reason)
        case_ws = Workspace(self)
        outside = case_ws.root.parent / (case_ws.root.name + '_outside.json')
        outside.write_text(self.payload)
        self.addCleanup(lambda: outside.unlink() if outside.exists() else None)
        os.symlink(str(outside), case_ws.root / 'escape.json')
        os.symlink('b', case_ws.root / 'a')
        os.symlink('a', case_ws.root / 'b')
        os.symlink('nowhere', case_ws.root / 'broken')
        (case_ws.root / 'folder').mkdir()
        os.mkfifo(case_ws.root / 'pipe')
        data = self.payload.encode()
        outside_dir = case_ws.root.parent / (case_ws.root.name + '_outside_dir')
        outside_dir.mkdir()
        self.addCleanup(lambda: outside_dir.rmdir() if outside_dir.exists() else None)
        os.symlink(str(outside_dir), case_ws.root / 'escape_dir')
        for name, reason in [('escape.json', 'path'), ('escape_dir', 'path'), ('a', 'file'),
                             ('broken', 'file'), ('folder', 'file'), ('pipe', 'file')]:
            with self.subTest(name=name):
                record = dict(id='s0001', stage='uefi', run=RUN, type='ranges', unit='bytes',
                              complete=True, file=name, sha256=sha(data))
                path = case_ws.manifest([record])
                self.assertEqual(case_ws.error_of(path), ('s0001', reason))
                if name in ('escape.json', 'pipe'):
                    cli_error(self, case_ws.cli(path), 's0001', reason)

    def test_permission_failure(self):
        ws = self.ws
        source = ws.source('s0001', 'ranges', 'blocked.json', self.payload)
        path = ws.manifest([source])
        data = self.payload.encode()
        target = str((ws.root / 'blocked.json').resolve())
        real_open = os.open

        def fake_open(name, flags, *args, **kwargs):
            if os.path.realpath(name) == target:
                raise PermissionError('denied')
            return real_open(name, flags, *args, **kwargs)

        with mock.patch('os.open', side_effect=fake_open):
            try:
                evidence.evaluate(str(path))
            except evidence.Invalid as error:
                self.assertEqual((error.source, error.reason), ('s0001', 'file'))
            else:
                self.fail('expected Invalid')
        os.chmod(ws.root / 'blocked.json', 0)
        if os.geteuid() != 0:
            self.assertEqual(ws.error_of(path), ('s0001', 'file'))
            cli_error(self, ws.cli(path), 's0001', 'file')

    def test_no_marker_echo(self):
        ws = self.ws
        marker = 'MARKER_ECHO_TEST'
        cases = []
        source = ws.source('s0001', 'ranges', '1' + marker + '.json', '{}')
        cases.append(([source], [], ('s0001', 'schema')))
        bad_log = ws.source('s0001', 'efi-console', 'log.txt',
                            'MAP invalid header\n' + marker)
        cases.append(([bad_log], [], ('s0001', 'console')))
        bad_ranges = ws.source('s0001', 'ranges', 'r.json',
                               json.dumps({'ranges': [{'role': marker, 'node': 'p0001',
                                                       'start': 4096, 'bytes': 4096,
                                                       'end_exclusive': 8192}]}))
        cases.append(([bad_ranges], [], ('s0001', 'schema')))
        bad_id = ws.source(marker, 'ranges', 'ok.json', self.payload)
        cases.append(([bad_id], [], ('global', 'schema')))
        encoding_file = ws.write('bad_encoding_' + marker + '.json', b'\xff\xfe')
        source = dict(id='s0001', stage='uefi', run=RUN, type='ranges', unit='bytes',
                      complete=True, file='bad_encoding_' + marker + '.json',
                      sha256=sha(encoding_file))
        cases.append(([source], [], ('s0001', 'encoding')))
        for index, (sources, failures, expected) in enumerate(cases):
            source_name, reason = expected
            with self.subTest(source=source_name, reason=reason, index=index):
                path = ws.manifest(sources, failures, name='marker%d.json' % index)
                result = ws.cli(path)
                cli_error(self, result, source_name, reason)
                text = result.stdout + result.stderr
                self.assertNotIn(marker, text)
                self.assertNotIn(str(ws.root), text)

    def test_exception_boundaries(self):
        ws = self.ws
        source = ws.source('s0001', 'efi-console', 'a.log', Z_LOG)
        path = ws.manifest([source])
        with mock.patch.object(evidence.check_map, 'check',
                               side_effect=RuntimeError('MARKER_EXC')):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch('sys.stdout', out), mock.patch('sys.stderr', err):
                code = evidence.main([str(path)])
        self.assertEqual(code, 1)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(),
                         evidence.canon(dict(source='s0001', reason='internal')) + '\n')
        self.assertNotIn('MARKER_EXC', err.getvalue())
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        path = ws.manifest([source, ranges_source])
        with mock.patch.object(evidence.check_placements, 'check',
                               side_effect=RuntimeError('MARKER_SUMMARY')):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch('sys.stdout', out), mock.patch('sys.stderr', err):
                code = evidence.main([str(path)])
        self.assertEqual(code, 1)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(),
                         evidence.canon(dict(source='global', reason='internal')) + '\n')
        self.assertNotIn('MARKER_SUMMARY', err.getvalue())
        with mock.patch.object(evidence, '_load_fixed',
                               side_effect=RuntimeError('MARKER_BOOT')):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch('sys.stdout', out), mock.patch('sys.stderr', err):
                code = evidence.main([])
        self.assertEqual(code, 1)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(),
                         evidence.canon(dict(source='global', reason='internal')) + '\n')

    def test_usage_and_repository_errors(self):
        ws = self.ws
        path, _, _ = ws.z()
        result = ws.cli(path)
        self.assertIn(result.returncode, (0, 2))
        result = subprocess.run([sys.executable, str(SCRIPT), str(path), 'extra'],
                                capture_output=True, text=True, timeout=30)
        cli_error(self, result, 'global', 'usage')
        result = subprocess.run([sys.executable, str(SCRIPT), str(path), 'a', 'b'],
                                capture_output=True, text=True, timeout=30)
        cli_error(self, result, 'global', 'usage')
        repo = ws.root / 'repo_copy'
        repo.mkdir()
        for name in ('evidence.py', 'check_map.py', 'check_placements.py',
                     'rev07c-reservations.json', 'rev07c-dynamic.json'):
            (repo / name).write_bytes((ROOT / name).read_bytes())
        (repo / 'c2q.json').write_text('{bad json')
        result = subprocess.run([sys.executable, str(repo / 'evidence.py')],
                                capture_output=True, text=True, timeout=30)
        cli_error(self, result, 'global', 'repository')
        (repo / 'c2q.json').write_bytes((ROOT / 'c2q.json').read_bytes())
        dynamic = json.loads((ROOT / 'rev07c-dynamic.json').read_text())
        dynamic['unknown'] = ['mystery']
        (repo / 'rev07c-dynamic.json').write_text(json.dumps(dynamic))
        result = subprocess.run([sys.executable, str(repo / 'evidence.py')],
                                capture_output=True, text=True, timeout=30)
        cli_error(self, result, 'global', 'repository')
        (repo / 'rev07c-dynamic.json').write_bytes((ROOT / 'rev07c-dynamic.json').read_bytes())
        reservations = json.loads((ROOT / 'rev07c-reservations.json').read_text())
        reservations['unresolved'] = reservations['unresolved'][:-1]
        (repo / 'rev07c-reservations.json').write_text(json.dumps(reservations))
        result = subprocess.run([sys.executable, str(repo / 'evidence.py')],
                                capture_output=True, text=True, timeout=30)
        cli_error(self, result, 'global', 'repository')

    def test_manifest_entry_errors(self):
        ws = self.ws
        self.assertEqual(ws.error_of(ws.root / 'absent.json'), ('global', 'file'))
        (ws.root / 'folder').mkdir()
        self.assertEqual(ws.error_of(ws.root / 'folder'), ('global', 'file'))
        fifo = ws.root / 'pipe'
        os.mkfifo(fifo)
        self.assertEqual(ws.error_of(fifo), ('global', 'file'))
        bad = ws.raw_manifest(b'\xff\xfe')
        self.assertEqual(ws.error_of(bad), ('global', 'encoding'))
        trailing = ws.raw_manifest('{"schema":1} trailing')
        self.assertEqual(ws.error_of(trailing), ('global', 'json'))
        missing = ws.raw_manifest('{}')
        self.assertEqual(ws.error_of(missing), ('global', 'schema'))

    def test_ac13_order_sequences(self):
        ws = self.ws
        ws.write('a.log', Z_LOG)
        ws.write('b.json', ranges_text(z_entries()))
        good_range = dict(id='s0002', stage='uefi', run=RUN, type='ranges', unit='bytes',
                          complete=True, file='b.json', sha256=sha(ranges_text(z_entries())))
        bad_digest = dict(id='s0001', stage='uefi', run=RUN, type='efi-console',
                          unit='bytes', complete=True, file='a.log', sha256='1' * 64)
        missing_unit = dict(good_range)
        del missing_unit['unit']
        for order in ([bad_digest, missing_unit], [missing_unit, bad_digest]):
            path = ws.manifest(order)
            cli_error(self, ws.cli(path), 's0002', 'schema')
        fixed_unit = dict(good_range)
        for order in ([bad_digest, fixed_unit], [fixed_unit, bad_digest]):
            path = ws.manifest(order)
            cli_error(self, ws.cli(path), 's0001', 'digest')
        missing_file = dict(fixed_unit, file='absent.json')
        for order, source, reason in [([bad_digest, missing_file], 's0001', 'digest'),
                                      ([missing_file, bad_digest], 's0002', 'file')]:
            path = ws.manifest(order)
            cli_error(self, ws.cli(path), source, reason)
        parent = dict(bad_digest, file='../a.log')
        for order in ([parent, missing_unit], [missing_unit, parent]):
            path = ws.manifest(order)
            cli_error(self, ws.cli(path), 's0002', 'schema')
        restored = dict(bad_digest, sha256=sha(Z_LOG))
        for name, reason in [('../a.log', 'path'), ('sub/../../a.log', 'path')]:
            path = ws.manifest([dict(restored, file=name)])
            cli_error(self, ws.cli(path), 's0001', reason)
        outside = ws.root.parent / (ws.root.name + '_outside.log')
        outside.write_text(Z_LOG)
        self.addCleanup(lambda: outside.unlink() if outside.exists() else None)
        os.symlink(str(outside), ws.root / 'escape.log')
        os.symlink('loop_b', ws.root / 'loop_a')
        os.symlink('loop_a', ws.root / 'loop_b')
        os.symlink('missing_target', ws.root / 'broken.log')
        for name, reason in [('escape.log', 'path'), ('loop_a', 'file'),
                             ('broken.log', 'file')]:
            path = ws.manifest([dict(restored, file=name)])
            cli_error(self, ws.cli(path), 's0001', reason)


if __name__ == '__main__':
    unittest.main()
