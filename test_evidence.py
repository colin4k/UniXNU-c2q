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

try:
    import resource
except ImportError:
    resource = None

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


def spec_json(value):
    """Encode with the serialization parameters fixed by spec R8."""
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(',', ':'), allow_nan=False)


def run_script(script, *arguments, timeout=30):
    return subprocess.run([sys.executable, str(script), *arguments],
                          capture_output=True, timeout=timeout)


def run_with_address_limit(script, *arguments, limit_mib=48, timeout=60):
    """Run under RLIMIT_AS when the platform enforces it; otherwise return None."""
    if resource is None or not hasattr(resource, 'RLIMIT_AS'):
        return None
    limit = limit_mib << 20

    def apply_limit():
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

    try:
        return subprocess.run([sys.executable, str(script), *arguments],
                              capture_output=True, timeout=timeout,
                              preexec_fn=apply_limit)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def error_bytes(source, reason):
    return (spec_json(dict(source=source, reason=reason)) + '\n').encode('ascii')


def assert_error_raw(case, result, source, reason):
    case.assertEqual(result.returncode, 1)
    case.assertEqual(result.stdout, b'')
    case.assertEqual(result.stderr, error_bytes(source, reason))


TABLE_SENTINEL = '__FIXED_TABLE_TARGET__'


def pick_path(document, path):
    node = document
    for part in path:
        node = node[part]
    return node


def duplicate_key_text(document, key, path=()):
    """Return JSON text with key duplicated in the object at path."""
    document = copy.deepcopy(document)
    if not path:
        return '{"%s":%s,%s' % (key, json.dumps(document[key]), json.dumps(document)[1:])
    parent = pick_path(document, path[:-1])
    target = parent[path[-1]]
    parent[path[-1]] = TABLE_SENTINEL
    duplicate = '{"%s":%s,%s' % (key, json.dumps(target[key]), json.dumps(target)[1:])
    return json.dumps(document).replace(json.dumps(TABLE_SENTINEL), duplicate)


def fixed_intervals():
    """Expected static intervals derived from the fixed reservation table."""
    table = json.loads((ROOT / 'rev07c-reservations.json').read_text())
    items = []
    for entry in table['fixed']:
        start = int(entry['start'], 16)
        end = int(entry['end_exclusive'], 16)
        items.append(dict(role='fixed', node=entry['node'], start=start,
                          bytes=end - start, end_exclusive=end, source='static',
                          stage='firmware-image', run=None))
    items.sort(key=lambda item: (item['start'], item['end_exclusive'], spec_json(item)))
    return items


def default_observation(item):
    if item in DYNAMIC_NAMES:
        return dict(source='static', stage='firmware-image', run=None,
                    state='unlocated', reasons=[], values=[])
    if item == 'ram_banks':
        return dict(source='failure', stage='linux', run=None,
                    state='unreadable', reasons=['denied'], values=[])
    return dict(source=None, stage=None, run=None, state='not_collected',
                reasons=[], values=[])


def expected_items(overrides):
    """Items sorted by name, default observations unless overridden."""
    items = []
    for name in sorted(ITEMS):
        observations = overrides.get(name, [default_observation(name)])
        items.append(dict(item=name, observations=observations))
    return items


def default_gaps():
    gaps = []
    for name in ITEMS:
        if name in DYNAMIC_NAMES:
            gaps.append(dict(item=name, stage='firmware-image', run=None,
                             state='unlocated'))
        elif name == 'ram_banks':
            gaps.append(dict(item=name, stage='linux', run=None, state='unreadable'))
        else:
            gaps.append(dict(item=name, stage=None, run=None, state='not_collected'))
    return sorted(gaps, key=spec_json)


def default_report():
    return dict(schema=1, device=DEVICE, firmware=FIRMWARE,
                addresses_confirmed=False, boot_validated=False, sources=[],
                items=expected_items({}), gaps=default_gaps(),
                intervals=fixed_intervals(), unchecked=[], conflicts=[],
                differences=[])


REPO_FILES = ('evidence.py', 'check_map.py', 'check_placements.py', 'c2q.json',
              'rev07c-reservations.json', 'rev07c-dynamic.json')


def copy_repo(dest):
    dest.mkdir(parents=True, exist_ok=True)
    for name in REPO_FILES:
        (dest / name).write_bytes((ROOT / name).read_bytes())
    return dest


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
    case.assertEqual(result.stderr, spec_json(dict(source=source, reason=reason)) + '\n')
    case.assertNotIn('Traceback', result.stderr)


def report_of(case, manifest_path):
    result = case.ws.cli(manifest_path)
    case.assertEqual(result.stderr, '')
    case.assertIn(result.returncode, (0, 2))
    report = json.loads(result.stdout)
    case.assertEqual(result.stdout, spec_json(report) + '\n')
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
            raw = subprocess.run([sys.executable, str(SCRIPT)],
                                 capture_output=True, cwd=cwd, timeout=30)
            result = subprocess.run([sys.executable, str(SCRIPT)],
                                    capture_output=True, text=True, cwd=cwd, timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr, '')
        report = json.loads(result.stdout)
        self.assertEqual(result.stdout, spec_json(report) + '\n')
        self.assertEqual(raw.returncode, 2)
        self.assertEqual(raw.stderr, b'')
        self.assertEqual(raw.stdout, (spec_json(default_report()) + '\n').encode('ascii'))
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
            return report_of(self, path)
        real = evidence.check_map.check

        def wrapped(*args, **kwargs):
            calls.append(kwargs.get('handoff'))
            return real(*args, **kwargs)

        with mock.patch.object(evidence.check_map, 'check', side_effect=wrapped):
            evidence.evaluate(str(path))
        return report_of(self, path)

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
                result = ws_case.cli(path)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stderr, '')
                report = json.loads(result.stdout)
                self.assertEqual(result.stdout, spec_json(report) + '\n')
                with mock.patch.object(evidence.check_map, 'check',
                                       side_effect=AssertionError('called')):
                    try:
                        evidence.evaluate(str(path))
                    except evidence.Invalid:
                        self.fail('check_map should not run for MAP failure')
                for item, reasons in expected.items():
                    self.assertEqual(observations(report, item)[0]['state'], 'unreadable')
                    self.assertEqual(observations(report, item)[0]['reasons'], reasons)
                    self.assertEqual(observations(report, item)[0]['values'], [])
                self.assertEqual(len(report['intervals']), 29)
        combined = ('MAP error=0x2 bytes=4096\nFDT not supplied\nGOP unavailable')
        code, report = self.console_case(combined)
        self.assertEqual(observations(report, 'efi_memory_map')[0]['reasons'], ['map_error'])
        self.assertEqual(observations(report, 'ram_banks')[0]['reasons'],
                         ['fdt_not_supplied', 'map_error'])
        self.assertEqual(observations(report, 'framebuffer')[0]['reasons'],
                         ['gop_unavailable', 'map_error'])
        self.assertEqual(len(report['intervals']), 29)
        numeric = ('MAP error=0x2 bytes=4096\nBANK 1000 2000\nFDT END\n'
                   'mode 0/1 32x32 pitch_px=32 format=1\nbase=0x2000 bytes=4096')
        code, report = self.console_case(numeric)
        self.assertEqual(observations(report, 'framebuffer')[0]['reasons'], ['map_error'])

    def test_failure_reason_arrays_sorted_with_raw_bytes(self):
        ws = self.ws
        log = 'MAP invalid header\nFDT not supplied\nGOP unavailable'
        source = ws.source('s0001', 'efi-console', 'a.log', log)
        path = ws.manifest([source])
        result = ws.cli(path)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr, '')
        report = json.loads(result.stdout)
        self.assertEqual(observations(report, 'efi_memory_map')[0]['reasons'],
                         ['map_invalid_header'])
        self.assertEqual(observations(report, 'ram_banks')[0]['reasons'],
                         ['fdt_not_supplied', 'map_invalid_header'])
        self.assertEqual(observations(report, 'framebuffer')[0]['reasons'],
                         ['gop_unavailable', 'map_invalid_header'])
        overrides = {
            'efi_memory_map': [dict(source='s0001', stage='uefi', run=RUN,
                                    state='unreadable',
                                    reasons=['map_invalid_header'], values=[])],
            'ram_banks': [dict(source='s0001', stage='uefi', run=RUN,
                               state='unreadable',
                               reasons=['fdt_not_supplied', 'map_invalid_header'],
                               values=[])],
            'framebuffer': [dict(source='s0001', stage='uefi', run=RUN,
                                 state='unreadable',
                                 reasons=['gop_unavailable', 'map_invalid_header'],
                                 values=[])],
        }
        gaps = [g for g in default_gaps()
                if g['item'] not in ('efi_memory_map', 'ram_banks', 'framebuffer')]
        for name in ('efi_memory_map', 'ram_banks', 'framebuffer'):
            gaps.append(dict(item=name, stage='uefi', run=RUN, state='unreadable'))
        expected = dict(
            schema=1, device=DEVICE, firmware=FIRMWARE,
            addresses_confirmed=False, boot_validated=False,
            sources=[dict(id='s0001', stage='uefi', run=RUN, type='efi-console',
                          unit='bytes', complete=True, sha256=sha(log))],
            items=expected_items(overrides), gaps=sorted(gaps, key=spec_json),
            intervals=fixed_intervals(), unchecked=[], conflicts=[], differences=[])
        self.assertEqual(result.stdout, spec_json(expected) + '\n')
        raw = subprocess.run([sys.executable, str(SCRIPT), str(path)],
                             capture_output=True, timeout=30)
        self.assertEqual(raw.returncode, 2)
        self.assertEqual(raw.stderr, b'')
        self.assertEqual(raw.stdout, (spec_json(expected) + '\n').encode('ascii'))

    def test_partial_failure_reason_arrays_sorted(self):
        ws = self.ws
        log = 'MAP invalid header\nFDT not supplied\nGOP unavailable'
        source = ws.source('s0001', 'efi-console', 'a.log', log, complete=False)
        code, report = report_of(self, ws.manifest([source]))
        self.assertEqual(code, 2)
        self.assertEqual(observations(report, 'efi_memory_map')[0]['reasons'],
                         ['map_invalid_header', 'partial'])
        self.assertEqual(observations(report, 'ram_banks')[0]['reasons'],
                         ['fdt_not_supplied', 'map_invalid_header', 'partial'])
        self.assertEqual(observations(report, 'framebuffer')[0]['reasons'],
                         ['gop_unavailable', 'map_invalid_header', 'partial'])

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
        raw = subprocess.run([sys.executable, str(SCRIPT), str(path)],
                             capture_output=True, timeout=30)
        self.assertEqual(raw.returncode, 0)
        self.assertEqual(raw.stderr, b'')
        self.assertEqual(raw.stdout, (spec_json(report) + '\n').encode('ascii'))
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
        real = check_placements.check_tables

        def wrapped(banks, placements, requests, occupied, unresolved):
            calls.append((copy.deepcopy(banks), copy.deepcopy(placements)))
            self.assertEqual(len(requests), 13)
            self.assertEqual(len(occupied), 29)
            self.assertEqual(len(unresolved), 13)
            return real(banks, placements, requests, occupied, unresolved)

        with mock.patch.object(evidence.check_placements, 'check_tables',
                               side_effect=wrapped), \
                mock.patch.object(evidence.check_placements, 'check',
                                  side_effect=AssertionError('fixed tables reopened')):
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
        return report_of(self, path)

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
        self.assertEqual(report['differences'], [])

    def test_cross_stage_same_value_payload_no_phase_presence(self):
        ws = self.ws
        log_source = ws.source('s0001', 'efi-console', 'a.log', Z_LOG)
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        other = ws.source('s0003', 'ranges', 'c.json',
                          ranges_text([entry('payload', 'p0001', 0x1000, 0x1000)]),
                          stage='linux')
        code, report = report_of(self, ws.manifest([log_source, ranges_source, other]))
        self.assertEqual(code, 0)
        self.assertEqual(report['conflicts'], [])
        self.assertEqual(report['differences'], [])
        self.assertEqual(report['gaps'], [])
        self.assertEqual(report['unchecked'], [])
        self.assertEqual(len(observations(report, 'payload')), 2)
        self.assertEqual({obs['state'] for obs in observations(report, 'payload')},
                         {'located'})

    def test_cross_stage_absent_pairs_no_phase_presence(self):
        ws = self.ws
        log_source = ws.source('s0001', 'efi-console', 'a.log', A_LOG)
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        neg_uefi = ws.source('s0003', 'ranges', 'c.json',
                             ranges_text([], [negative('framebuffer')]))
        neg_linux = ws.source('s0004', 'ranges', 'd.json',
                              ranges_text([], [negative('framebuffer')]), stage='linux')
        code, report = report_of(self, ws.manifest([log_source, ranges_source,
                                                    neg_uefi, neg_linux]))
        self.assertEqual(code, 0)
        self.assertEqual(report['conflicts'], [])
        self.assertEqual(report['differences'], [])
        self.assertEqual(report['gaps'], [])
        states = [(obs['source'], obs['stage'], obs['state'])
                  for obs in observations(report, 'framebuffer')]
        self.assertEqual(sorted(states), [('s0001', 'uefi', 'unreadable'),
                                          ('s0003', 'uefi', 'absent'),
                                          ('s0004', 'linux', 'absent')])

    def test_same_stage_located_absent_and_cross_stage_located_absent(self):
        ws = self.ws
        log_source = ws.source('s0001', 'efi-console', 'a.log', Z_LOG)
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        neg_uefi = ws.source('s0003', 'ranges', 'c.json',
                             ranges_text([], [negative('framebuffer')]))
        neg_linux = ws.source('s0004', 'ranges', 'd.json',
                              ranges_text([], [negative('framebuffer')]), stage='linux')
        code, report = report_of(self, ws.manifest([log_source, ranges_source,
                                                    neg_uefi, neg_linux]))
        self.assertEqual(code, 2)
        self.assertEqual([c['reason'] for c in report['conflicts']], ['contradiction'])
        self.assertEqual([d['reason'] for d in report['differences']], ['phase_presence'])
        difference = report['differences'][0]
        self.assertIs(difference['same_stage'], False)
        self.assertEqual(difference['intersections'], [])
        roles = {difference['left']['role']: difference['left'],
                 difference['right']['role']: difference['right']}
        self.assertEqual(roles['framebuffer']['source'], 's0001')
        self.assertEqual(roles['negative']['source'], 's0004')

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
        self.assertEqual(spec_json(stripped_first), spec_json(stripped_fifth))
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
            self.assertEqual(spec_json(report_a), spec_json(report_b))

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


class FixedTableValidation(unittest.TestCase):
    TABLES = ('c2q.json', 'rev07c-reservations.json', 'rev07c-dynamic.json')

    def setUp(self):
        self.ws = Workspace(self)
        self.repo = copy_repo(self.ws.root / 'repo')
        self.script = self.repo / 'evidence.py'
        self.originals = {name: (ROOT / name).read_bytes() for name in self.TABLES}
        self.tables = {name: json.loads(self.originals[name].decode('utf-8'))
                       for name in self.TABLES}
        self.empty = self.ws.manifest([], name='empty.json')

    def reset_tables(self):
        for name, data in self.originals.items():
            (self.repo / name).write_bytes(data)

    def write_table(self, name, data):
        path = self.repo / name
        if isinstance(data, str):
            path.write_text(data)
        else:
            path.write_bytes(data)

    def mutated_text(self, name, mutate):
        table = json.loads(self.originals[name].decode('utf-8'))
        mutate(table)
        return json.dumps(table)

    def mutate_json(self, name, mutate):
        self.write_table(name, self.mutated_text(name, mutate))

    def run_repo(self, manifest_path, timeout=30):
        return run_script(self.script, str(manifest_path), timeout=timeout)

    def assert_repository(self, manifest_path, timeout=30):
        result = self.run_repo(manifest_path, timeout=timeout)
        assert_error_raw(self, result, 'global', 'repository')
        return result

    def assert_table_cases(self, cases, manifest_path=None, timeout=30):
        """Reset tables, apply each (label, {name: data}) case, expect repository."""
        manifest_path = self.empty if manifest_path is None else manifest_path
        for label, changes in cases:
            with self.subTest(case=label):
                self.reset_tables()
                for name, data in changes.items():
                    self.write_table(name, data)
                self.assert_repository(manifest_path, timeout=timeout)

    def test_request_marker_key_and_missing_alignment_rejected(self):
        ws = self.ws
        marker = 'MARKER_FIXED_REQUEST'
        entries = [entry('bank', 'bank', 0x1000, 0x200000000),
                   entry('dynamic', 'adsp_region', 0x80000000, 12582912)]
        source = ws.source('s0001', 'ranges', 'r.json', ranges_text(entries))
        manifest = ws.manifest([source])
        self.mutate_json('rev07c-dynamic.json',
                         lambda table: table['requests'][0].update({marker: marker}))
        self.assert_repository(manifest)
        result = self.run_repo(manifest)
        self.assertNotIn(marker.encode(), result.stdout + result.stderr)
        self.reset_tables()
        self.mutate_json('rev07c-dynamic.json',
                         lambda table: table['requests'][0].pop('alignment'))
        empty = ws.manifest([], name='empty.json')
        self.assert_repository(empty)
        result = self.run_repo(empty)
        self.assertNotIn(marker.encode(), result.stdout + result.stderr)

    def test_request_field_and_type_mutations(self):
        mutations = [
            ('extra', lambda t: t['requests'][0].update(marker=1)),
            ('missing_bytes', lambda t: t['requests'][0].pop('bytes')),
            ('missing_alignment', lambda t: t['requests'][0].pop('alignment')),
            ('missing_windows', lambda t: t['requests'][0].pop('windows_half_open')),
            ('missing_reusable', lambda t: t['requests'][0].pop('reusable')),
            ('missing_no_map', lambda t: t['requests'][0].pop('no_map')),
            ('missing_node', lambda t: t['requests'][0].pop('node')),
            ('bytes_zero', lambda t: t['requests'][0].update(bytes=0)),
            ('bytes_negative', lambda t: t['requests'][0].update(bytes=-1)),
            ('bytes_bool', lambda t: t['requests'][0].update(bytes=True)),
            ('bytes_float', lambda t: t['requests'][0].update(bytes=1.0)),
            ('bytes_string', lambda t: t['requests'][0].update(bytes='12582912')),
            ('alignment_zero', lambda t: t['requests'][0].update(alignment=0)),
            ('alignment_negative', lambda t: t['requests'][0].update(alignment=-2)),
            ('alignment_bool', lambda t: t['requests'][0].update(alignment=True)),
            ('alignment_string', lambda t: t['requests'][0].update(alignment='4194304')),
            ('windows_string', lambda t: t['requests'][0].update(windows_half_open='x')),
            ('windows_bad_pair_len',
             lambda t: t['requests'][0].update(windows_half_open=[['0x0']])),
            ('windows_bad_pair_type',
             lambda t: t['requests'][0].update(windows_half_open=[[0, 1]])),
            ('windows_empty_str',
             lambda t: t['requests'][0].update(windows_half_open=[['', '0x1']])),
            ('windows_bad_hex',
             lambda t: t['requests'][0].update(windows_half_open=[['0x0', 'zz']])),
            ('windows_order',
             lambda t: t['requests'][0].update(windows_half_open=[['0x2', '0x1']])),
            ('windows_equal',
             lambda t: t['requests'][0].update(windows_half_open=[['0x1', '0x1']])),
            ('windows_overflow',
             lambda t: t['requests'][0].update(
                 windows_half_open=[['0x0', '0x10000000000000001']])),
            ('windows_not_list',
             lambda t: t['requests'][0].update(windows_half_open={})),
            ('reusable_int', lambda t: t['requests'][0].update(reusable=1)),
            ('no_map_int', lambda t: t['requests'][0].update(no_map=0)),
            ('node_empty', lambda t: t['requests'][0].update(node='')),
            ('node_int', lambda t: t['requests'][0].update(node=7)),
            ('node_duplicate',
             lambda t: t['requests'][1].update(node=t['requests'][0]['node'])),
            ('requests_type', lambda t: t.update(requests={})),
            ('requests_empty', lambda t: t.update(requests=[])),
            ('unknown_type', lambda t: t.update(unknown='x')),
            ('addresses_confirmed', lambda t: t.update(addresses_confirmed=True)),
        ]
        cases = [(label, {'rev07c-dynamic.json':
                          self.mutated_text('rev07c-dynamic.json', mutate)})
                 for label, mutate in mutations]
        self.assert_table_cases(cases)

    def test_fixed_table_consistency_mutations(self):
        cases = [
            ('reservations_fixed_extra_key', 'rev07c-reservations.json',
             lambda t: t['fixed'][0].update(marker=1)),
            ('reservations_fixed_missing_node', 'rev07c-reservations.json',
             lambda t: t['fixed'][0].pop('node')),
            ('reservations_bad_hex', 'rev07c-reservations.json',
             lambda t: t['fixed'][0].update(start='zz')),
            ('reservations_zero_start', 'rev07c-reservations.json',
             lambda t: t['fixed'][0].update(start='0x0')),
            ('reservations_reversed', 'rev07c-reservations.json',
             lambda t: t['fixed'][0].update(end_exclusive='0x1')),
            ('reservations_overflow', 'rev07c-reservations.json',
             lambda t: t['fixed'][0].update(end_exclusive='0x10000000000000001')),
            ('reservations_duplicate_node', 'rev07c-reservations.json',
             lambda t: t['fixed'][1].update(node=t['fixed'][0]['node'])),
            ('reservations_unresolved_duplicate', 'rev07c-reservations.json',
             lambda t: t['unresolved'].append(t['unresolved'][0])),
            ('reservations_unresolved_int', 'rev07c-reservations.json',
             lambda t: t['unresolved'].__setitem__(0, 7)),
            ('reservations_unresolved_extra_name', 'rev07c-reservations.json',
             lambda t: t['unresolved'].append('extra_region')),
            ('reservations_unresolved_missing_name', 'rev07c-reservations.json',
             lambda t: t['unresolved'].pop()),
            ('c2q_missing_bootloader', 'c2q.json',
             lambda t: t.pop('bootloader')),
            ('c2q_empty_device', 'c2q.json',
             lambda t: t.update(device='')),
            ('reservations_extra_top_key', 'rev07c-reservations.json',
             lambda t: t.update(marker=1)),
            ('dynamic_extra_top_key', 'rev07c-dynamic.json',
             lambda t: t.update(marker=1)),
            ('dynamic_missing_requests', 'rev07c-dynamic.json',
             lambda t: t.pop('requests')),
            ('reservations_missing_fixed', 'rev07c-reservations.json',
             lambda t: t.pop('fixed')),
        ]
        table_cases = [(label, {name: self.mutated_text(name, mutate)})
                       for label, name, mutate in cases]
        self.assert_table_cases(table_cases)

    def contract_cases(self):
        """Every top-level and inner contract field of the three fixed tables."""
        tables = self.tables
        cases = []

        def add(label, changes):
            cases.append((label, changes))

        def mutated(name, mutate):
            document = copy.deepcopy(tables[name])
            mutate(document)
            return json.dumps(document)

        def single(name, label, mutate):
            add('%s:%s' % (name, label), {name: mutated(name, mutate)})

        def setter(path, value):
            def mutate(document):
                pick_path(document, path[:-1])[path[-1]] = value
            return mutate

        def remove(path):
            def mutate(document):
                del pick_path(document, path[:-1])[path[-1]]
            return mutate

        def field(name, path, label, values):
            for suffix, value in values:
                single(name, '%s:%s' % (label, suffix), setter(path, value))
            single(name, '%s:delete' % label, remove(path))
            add('%s:%s:duplicate_key' % (name, label),
                {name: duplicate_key_text(tables[name], path[-1], path[:-1])})

        for key in ('device', 'bootloader'):
            field('c2q.json', (key,), key, [('type', 7), ('empty', '')])

        field('rev07c-reservations.json', ('fixed',), 'fixed',
              [('type_dict', {}), ('type_string', ''), ('empty', [])])
        field('rev07c-reservations.json', ('unresolved',), 'unresolved',
              [('type_dict', {}), ('type_string', ''), ('empty', [])])
        field('rev07c-reservations.json', ('fixed', 0, 'node'), 'fixed[0].node',
              [('type', 7), ('empty', '')])
        field('rev07c-reservations.json', ('fixed', 0, 'start'), 'fixed[0].start',
              [('type', 0x80000000), ('empty', ''), ('bad_hex', 'zz'), ('zero', '0x0')])
        field('rev07c-reservations.json', ('fixed', 0, 'end_exclusive'),
              'fixed[0].end_exclusive',
              [('type', 0x80600000), ('empty', ''), ('bad_hex', 'zz'),
               ('overflow', '0x10000000000000001'), ('reversed', '0x1')])
        single('rev07c-reservations.json', 'fixed[0]:not_object',
               setter(('fixed', 0), 7))
        single('rev07c-reservations.json', 'fixed[0]:extra_key',
               lambda d: d['fixed'][0].update(marker=1))
        single('rev07c-reservations.json', 'fixed[1]:duplicate_node',
               lambda d: d['fixed'][1].update(node=d['fixed'][0]['node']))
        single('rev07c-reservations.json', 'fixed:pop_one',
               lambda d: d['fixed'].pop())
        single('rev07c-reservations.json', 'fixed:append_one',
               lambda d: d['fixed'].append(
                   dict(node='extra_region', start='0x1000', end_exclusive='0x2000')))
        single('rev07c-reservations.json', 'unresolved[0]:not_string',
               setter(('unresolved', 0), 7))
        single('rev07c-reservations.json', 'unresolved[0]:empty',
               setter(('unresolved', 0), ''))
        single('rev07c-reservations.json', 'unresolved:pop_one',
               lambda d: d['unresolved'].pop())
        single('rev07c-reservations.json', 'unresolved:duplicate_entry',
               lambda d: d['unresolved'].append(d['unresolved'][0]))
        single('rev07c-reservations.json', 'unresolved:extra_name',
               lambda d: d['unresolved'].append('extra_region'))

        field('rev07c-dynamic.json', ('requests',), 'requests',
              [('type_dict', {}), ('type_string', ''), ('empty', [])])
        field('rev07c-dynamic.json', ('unknown',), 'unknown',
              [('type_dict', {}), ('type_string', ''), ('nonempty', ['mystery']),
               ('null', None), ('type_int', 0)])
        field('rev07c-dynamic.json', ('addresses_confirmed',), 'addresses_confirmed',
              [('type_int', 0), ('type_string', 'false'), ('value_true', True),
               ('null', None)])
        for key, values in (
                ('node', [('type', 7), ('empty', ''), ('static_item', 'payload')]),
                ('bytes', [('type_string', '12582912'), ('type_bool', True),
                           ('type_float', 1.0), ('empty', 0), ('negative', -1)]),
                ('alignment', [('type_string', '4194304'), ('type_bool', True),
                               ('type_float', 1.0), ('empty', 0), ('negative', -2)]),
                ('reusable', [('type_int', 1), ('type_string', 'true'), ('null', None)]),
                ('no_map', [('type_int', 0), ('type_string', 'false'), ('null', None)]),
        ):
            field('rev07c-dynamic.json', ('requests', 0, key),
                  'requests[0].' + key, values)
        field('rev07c-dynamic.json', ('requests', 0, 'windows_half_open'),
              'requests[0].windows_half_open',
              [('type_dict', {}), ('type_string', ''), ('empty_elem', [[]]),
               ('short_pair', [['0x0']]), ('nested_pair', [['0x0', ['0x1']]]),
               ('pair_types', [[0, 1]]), ('bad_hex', [['0x0', 'zz']]),
               ('empty_hex', [['', '0x1']]), ('reversed', [['0x2', '0x1']]),
               ('equal', [['0x1', '0x1']]),
               ('overflow', [['0x0', '0x10000000000000001']])])
        single('rev07c-dynamic.json', 'requests[0].windows_half_open[0][0]:type',
               setter(('requests', 0, 'windows_half_open', 0, 0), 0))
        single('rev07c-dynamic.json', 'requests[0].windows_half_open[0][1]:empty',
               setter(('requests', 0, 'windows_half_open', 0, 1), ''))
        single('rev07c-dynamic.json', 'requests[0]:not_object',
               setter(('requests', 0), 7))
        single('rev07c-dynamic.json', 'requests[0]:extra_key',
               lambda d: d['requests'][0].update(marker=1))
        single('rev07c-dynamic.json', 'requests[1]:duplicate_node',
               lambda d: d['requests'][1].update(node=d['requests'][0]['node']))
        single('rev07c-dynamic.json', 'requests:pop_one',
               lambda d: d['requests'].pop())
        single('rev07c-dynamic.json', 'requests:append_extra_request',
               lambda d: d['requests'].append(dict(
                   node='extra_region', bytes=4096, alignment=4096,
                   windows_half_open=[['0x0', '0xffffffff']],
                   reusable=False, no_map=False)))

        def pair(dynamic_mutate, static_mutate):
            return {'rev07c-dynamic.json': mutated('rev07c-dynamic.json', dynamic_mutate),
                    'rev07c-reservations.json': mutated('rev07c-reservations.json',
                                                         static_mutate)}

        add('pair:pop_matching', pair(lambda d: d['requests'].pop(0),
                                      lambda d: d['unresolved'].pop(0)))
        add('pair:pop_mismatched', pair(lambda d: d['requests'].pop(0),
                                        lambda d: d['unresolved'].pop()))
        add('pair:append_extra_both', pair(
            lambda d: d['requests'].append(dict(
                node='extra_region', bytes=4096, alignment=4096,
                windows_half_open=[['0x0', '0xffffffff']],
                reusable=False, no_map=False)),
            lambda d: d['unresolved'].append('extra_region')))
        add('pair:rename_both_payload', pair(
            lambda d: d['requests'][0].update(node='payload'),
            lambda d: d['unresolved'].__setitem__(0, 'payload')))
        add('pair:rename_both_efi_map', pair(
            lambda d: d['requests'][0].update(node='efi_memory_map'),
            lambda d: d['unresolved'].__setitem__(0, 'efi_memory_map')))
        add('pair:rename_unresolved_framebuffer', pair(
            lambda d: None, lambda d: d['unresolved'].__setitem__(0, 'framebuffer')))

        for name in self.TABLES:
            add('%s:top_list' % name, {name: '[]'})
            add('%s:top_string' % name, {name: '"x"'})
            add('%s:top_null' % name, {name: 'null'})
            add('%s:invalid_json' % name, {name: '{bad json'})
            add('%s:empty_file' % name, {name: ''})
            add('%s:trailing' % name,
                {name: self.originals[name].decode('utf-8') + ' x'})
            add('%s:bad_utf8' % name, {name: b'\xff\xfe'})
            add('%s:duplicate_top_key' % name,
                {name: duplicate_key_text(tables[name], next(iter(tables[name])))})
        return cases

    def test_every_fixed_table_field_mutation_rejected(self):
        self.assert_table_cases(self.contract_cases())
        self.reset_tables()

    def test_fixed_table_type_and_count_regressions(self):
        ws = self.ws
        entries = z_entries() + [entry('reserved', 'r0002', 0x80000000, 0x1000)]
        z_path, _, _ = ws.z(entries=entries)
        result = self.run_repo(z_path)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr, b'')
        report = json.loads(result.stdout)
        self.assertEqual(result.stdout, (spec_json(report) + '\n').encode('ascii'))
        self.assertEqual([conflict['reason'] for conflict in report['conflicts']],
                         ['overlap'])
        self.assert_table_cases([
            ('fixed_dict', {'rev07c-reservations.json':
                            self.mutated_text('rev07c-reservations.json',
                                              lambda t: t.update(fixed={}))}),
            ('fixed_string', {'rev07c-reservations.json':
                              self.mutated_text('rev07c-reservations.json',
                                                lambda t: t.update(fixed=''))}),
            ('fixed_empty', {'rev07c-reservations.json':
                             self.mutated_text('rev07c-reservations.json',
                                               lambda t: t.update(fixed=[]))}),
            ('fixed_short', {'rev07c-reservations.json':
                             self.mutated_text('rev07c-reservations.json',
                                               lambda t: t['fixed'].pop())}),
        ], manifest_path=z_path)
        self.reset_tables()
        result = self.run_repo(self.empty)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr, b'')
        self.assertEqual(len(json.loads(result.stdout)['items']), 18)
        self.reset_tables()
        self.mutate_json('rev07c-dynamic.json', lambda t: t['requests'].pop())
        self.mutate_json('rev07c-reservations.json', lambda t: t['unresolved'].pop())
        self.assert_repository(self.empty)
        self.reset_tables()

    def test_fixed_table_read_failures_map_to_repository(self):
        for name in self.TABLES:
            with self.subTest(table=name, case='missing'):
                self.reset_tables()
                (self.repo / name).unlink()
                self.assert_repository(self.empty)
            with self.subTest(table=name, case='directory'):
                self.reset_tables()
                path = self.repo / name
                path.unlink()
                path.mkdir()
                try:
                    self.assert_repository(self.empty)
                finally:
                    path.rmdir()
            with self.subTest(table=name, case='pipe'):
                self.reset_tables()
                path = self.repo / name
                path.unlink()
                os.mkfifo(path)
                try:
                    self.assert_repository(self.empty, timeout=5)
                finally:
                    path.unlink()
            with self.subTest(table=name, case='encoding'):
                self.reset_tables()
                self.write_table(name, b'\xff\xfe')
                self.assert_repository(self.empty)
            with self.subTest(table=name, case='json'):
                self.reset_tables()
                self.write_table(name, '{"a": 1} trailing')
                self.assert_repository(self.empty)
        self.reset_tables()

    def test_fixed_table_identity_and_open_failures(self):
        target = (ROOT / 'rev07c-reservations.json').resolve()
        info = os.stat(target)
        real_fstat = os.fstat
        real_open = os.open

        class FakeStat:
            def __init__(self, base):
                self.st_mode = base.st_mode
                self.st_dev = base.st_dev
                self.st_ino = base.st_ino + 1

        def run_main():
            out, err = io.StringIO(), io.StringIO()
            with mock.patch('sys.stdout', out), mock.patch('sys.stderr', err):
                code = evidence.main([str(self.empty)])
            return code, out.getvalue(), err.getvalue()

        def failing_fstat(fd):
            current = real_fstat(fd)
            if (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino):
                raise OSError('simulated')
            return current

        def changed_fstat(fd):
            current = real_fstat(fd)
            if (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino):
                return FakeStat(current)
            return current

        def denied_open(path, flags, *args, **kwargs):
            if os.path.realpath(str(path)) == str(target):
                raise PermissionError('simulated')
            return real_open(path, flags, *args, **kwargs)

        for label, patcher in (
                ('fstat_error', mock.patch('os.fstat', side_effect=failing_fstat)),
                ('identity_change', mock.patch('os.fstat', side_effect=changed_fstat)),
                ('open_error', mock.patch('os.open', side_effect=denied_open))):
            with self.subTest(case=label):
                with patcher:
                    code, out, err = run_main()
                self.assertEqual(code, 1)
                self.assertEqual(out, '')
                self.assertEqual(err, spec_json(dict(source='global',
                                                     reason='repository')) + '\n')
                self.assertNotIn('simulated', err)

        real_read, real_close = os.read, os.close
        opened_fds = set()

        def tracking_open(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if os.path.realpath(str(path)) == str(target):
                opened_fds.add(fd)
            return fd

        def failing_read(fd, size):
            if fd in opened_fds:
                raise OSError('simulated')
            return real_read(fd, size)

        def failing_close(fd):
            real_close(fd)
            if fd in opened_fds:
                opened_fds.discard(fd)
                raise OSError('simulated')

        for label in ('read_error', 'close_error'):
            with self.subTest(case=label):
                read_patch = (mock.patch('os.read', side_effect=failing_read)
                              if label == 'read_error'
                              else mock.patch('os.read', side_effect=real_read))
                with mock.patch('os.open', side_effect=tracking_open), \
                        read_patch, \
                        mock.patch('os.close', side_effect=failing_close):
                    code, out, err = run_main()
                self.assertEqual(code, 1)
                self.assertEqual(out, '')
                self.assertEqual(err, spec_json(dict(source='global',
                                                     reason='repository')) + '\n')
                self.assertNotIn('simulated', err)

    def test_fixed_tables_are_not_reopened_after_load(self):
        ws = self.ws
        manifest_path, _, _ = ws.z()
        control = run_script(self.script, str(manifest_path))
        self.assertEqual(control.returncode, 0)
        self.assertEqual(control.stderr, b'')
        report = json.loads(control.stdout)
        self.assertEqual(control.stdout, (spec_json(report) + '\n').encode('ascii'))
        for key in ('gaps', 'conflicts', 'unchecked', 'differences'):
            self.assertEqual(report[key], [])
        self.assertIs(report['addresses_confirmed'], False)
        self.assertIs(report['boot_validated'], False)
        self.assertEqual(len(report['intervals']), 48)
        scripts = {
            'fifo_swap': (
                "import os, sys\n"
                "sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\n"
                "import evidence\n"
                "real = evidence._load_fixed\n"
                "names = ('rev07c-reservations.json', 'rev07c-dynamic.json', 'c2q.json')\n"
                "def swapped():\n"
                "    loaded = real()\n"
                "    for name in names:\n"
                "        path = os.path.join(evidence.BASE, name)\n"
                "        os.unlink(path)\n"
                "        os.mkfifo(path)\n"
                "    return loaded\n"
                "evidence._load_fixed = swapped\n"
                "sys.exit(evidence.main(sys.argv[1:]))\n"
            ),
            'content_swap': (
                "import os, sys\n"
                "sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\n"
                "import evidence\n"
                "real = evidence._load_fixed\n"
                "names = ('rev07c-reservations.json', 'rev07c-dynamic.json', 'c2q.json')\n"
                "def swapped():\n"
                "    loaded = real()\n"
                "    for name in names:\n"
                "        with open(os.path.join(evidence.BASE, name), 'w') as handle:\n"
                "            handle.write('{')\n"
                "    return loaded\n"
                "evidence._load_fixed = swapped\n"
                "sys.exit(evidence.main(sys.argv[1:]))\n"
            ),
            'read_text_denied': (
                "import os, pathlib, sys\n"
                "sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\n"
                "import evidence\n"
                "def denied(self, *args, **kwargs):\n"
                "    raise PermissionError('simulated table reopen')\n"
                "pathlib.Path.read_text = denied\n"
                "sys.exit(evidence.main(sys.argv[1:]))\n"
            ),
        }
        for label, body in scripts.items():
            with self.subTest(script=label):
                repo = copy_repo(ws.root / ('reopen_' + label))
                driver = repo / 'driver.py'
                driver.write_text(body)
                timeout = 5 if label == 'fifo_swap' else 30
                result = run_script(driver, str(manifest_path), timeout=timeout)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stderr, b'')
                self.assertEqual(result.stdout, control.stdout)

    def test_snapshot_reused_and_each_file_read_once(self):
        ws = self.ws
        path, _, _ = ws.z()
        repo = copy_repo(ws.root / 'single_repo')
        real_open, real_stat = os.open, os.stat
        real_path_open = Path.open
        opens, stats, path_opens = {}, {}, []

        def canonical(name):
            return os.path.realpath(str(name))

        def counting_open(name, flags, *args, **kwargs):
            key = canonical(name)
            opens[key] = opens.get(key, 0) + 1
            return real_open(name, flags, *args, **kwargs)

        def counting_stat(name, *args, **kwargs):
            key = canonical(name)
            stats[key] = stats.get(key, 0) + 1
            return real_stat(name, *args, **kwargs)

        def counting_path_open(self, *args, **kwargs):
            path_opens.append(str(self))
            return real_path_open(self, *args, **kwargs)

        with mock.patch.object(evidence, 'BASE', repo), \
                mock.patch('os.open', side_effect=counting_open), \
                mock.patch('os.stat', side_effect=counting_stat), \
                mock.patch.object(Path, 'open', counting_path_open):
            report = evidence.evaluate(str(path))
        files = [repo / name for name in self.TABLES] + [
            ws.root / 'manifest.json', ws.root / 'a.log', ws.root / 'b.json']
        for file_path in files:
            key = canonical(file_path)
            self.assertEqual(opens.get(key), 1, key)
            self.assertEqual(stats.get(key), 1, key)
        self.assertEqual(len(opens), len(files))
        self.assertEqual(len(stats), len(files))
        self.assertEqual(path_opens, [])
        self.assertEqual(len(report['intervals']), 48)

    def test_constraint_uses_validated_request_shape(self):
        ws = self.ws
        entries = [entry('bank', 'bank', 0x1000, 0x200000000),
                   entry('dynamic', 'adsp_region', 0x80000000, 12582912)]
        source = ws.source('s0001', 'ranges', 'r.json', ranges_text(entries))
        result = self.run_repo(ws.manifest([source]))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr, b'')
        report = json.loads(result.stdout)
        self.assertEqual(result.stdout, (spec_json(report) + '\n').encode('ascii'))
        constraints = [c for c in report['conflicts'] if c['reason'] == 'constraint']
        self.assertEqual(len(constraints), 1)
        self.assertEqual(constraints[0]['detail'], 'fixed_overlap')
        expected = dict(node='adsp_region', bytes=12582912, alignment=4194304,
                        windows_half_open=[['0x0', '0xffffffff']],
                        reusable=True, no_map=False)
        self.assertEqual(constraints[0]['right']['values'], [expected])
        self.assertEqual(set(constraints[0]['right']['values'][0]),
                         {'node', 'bytes', 'alignment', 'windows_half_open',
                          'reusable', 'no_map'})


class OutputOrdering(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace(self)

    def check_order(self, report):
        self.assertEqual([entry['item'] for entry in report['items']],
                         sorted(entry['item'] for entry in report['items']))
        self.assertEqual([source['id'] for source in report['sources']],
                         sorted(source['id'] for source in report['sources']))
        intervals = report['intervals']
        self.assertEqual(intervals, sorted(
            intervals, key=lambda v: (v['start'], v['end_exclusive'], spec_json(v))))
        for key in ('gaps', 'unchecked', 'conflicts', 'differences'):
            self.assertEqual(report[key], sorted(report[key], key=spec_json), key)
        self.assertEqual(len(report['gaps']),
                         len({spec_json(entry) for entry in report['gaps']}))
        for item in report['items']:
            observations = item['observations']
            self.assertEqual(observations, sorted(observations, key=spec_json))
            for obs in observations:
                self.assertEqual(obs['reasons'], sorted(obs['reasons']))
                values = obs['values']
                self.assertEqual(values, sorted(
                    values, key=lambda v: (v['start'], v['end_exclusive'], spec_json(v))))
        for conflict in report['conflicts'] + report['differences']:
            for side in (conflict['left'], conflict['right']):
                values = side['values']
                self.assertEqual(values, sorted(
                    values, key=lambda v: (v['start'], v['end_exclusive'], spec_json(v))))
            intersections = conflict['intersections']
            self.assertEqual(intersections, sorted(intersections, key=spec_json))
            if conflict['reason'] != 'constraint':
                self.assertLessEqual(spec_json(conflict['left']),
                                     spec_json(conflict['right']))

    def test_ordering_across_report_shapes(self):
        ws = self.ws
        code, report = report_of(self, ws.manifest([], name='empty.json'))
        self.assertEqual(code, 2)
        self.check_order(report)
        partial_log = ws.source('s0001', 'efi-console', 'a.log',
                                'MAP invalid header\nFDT not supplied\nGOP unavailable',
                                complete=False)
        code, report = report_of(self, ws.manifest([partial_log]))
        self.assertEqual(code, 2)
        self.check_order(report)
        ws2 = Workspace(self)
        log_source = ws2.source('s0001', 'efi-console', 'a.log',
                                Z_LOG.replace('MEM 0 2000 3000 8', 'MEM 0 2000 4000 8'))
        other_log = ws2.source('s0003', 'efi-console', 'c.log',
                               Z_LOG.replace('MEM 0 2000 3000 8', 'MEM 0 2000 3000 9'))
        ranges_source = ws2.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        linux_negative = ws2.source('s0004', 'ranges', 'd.json',
                                    ranges_text([], [negative('framebuffer')]),
                                    stage='linux')
        partial = ws2.source('s0005', 'ranges', 'p.json',
                             ranges_text([entry('payload', 'p0001', 0x2000, 0x1000)]),
                             complete=False)
        failure = dict(item='payload', stage='linux', run=RUN, reason='denied')
        code, report = report_of(self, ws2.manifest(
            [log_source, other_log, ranges_source, linux_negative, partial],
            [failure]))
        self.assertEqual(code, 2)
        self.check_order(report)
        self.assertTrue(report['conflicts'])
        self.assertTrue(report['differences'])
        self.assertTrue(report['gaps'])
        self.assertTrue(report['unchecked'])


class ComparisonMatrix(unittest.TestCase):
    TARGETS = [
        ('X', 'hyp_region@80000000', 'fixed', 0x80000000, 0x80100000),
        ('R', 'r0001', 'reserved', 0x4000, 0x5000),
        ('D', 'adsp_region', 'dynamic', 0x400000, 0x1000000),
        ('V', 'framebuffer', 'framebuffer', 0x60000000, 0x60100000),
        ('P', 'p0001', 'payload', 0x1000, 0x2000),
    ]
    CLASSES = [
        ('F', 7, 8),
        ('G0', 0, 8),
        ('G11', 11, 8),
        ('O5', 5, 8),
        ('O7high', 7, 1 << 63),
        ('O2', 2, 0),
    ]

    def setUp(self):
        self.ws = Workspace(self)

    def matrix_entries(self):
        return [entry('bank', 'bank', 0x1000, 0x1fffff000),
                entry('payload', 'p0001', 0x1000, 0x1000),
                entry('reserved', 'r0001', 0x4000, 0x1000),
                entry('dynamic', 'adsp_region', 0x400000, 12582912),
                entry('framebuffer', 'framebuffer', 0x60000000, 0x100000)]

    def console(self, kind, attr, start, end):
        pages = (end - start) // 4096 if kind == 7 and not attr & (1 << 63) else 0
        return ('MAP v1 count=1 stride=48\n'
                'MEM %d %x %x %x\n'
                'END pages=%d largest=%d\n'
                'BANK 1000 1fffff000\n'
                'FDT END\n'
                'GOP unavailable') % (kind, start, end, attr, pages, pages)

    def test_mem_comparison_matrix_every_cell(self):
        ws = self.ws
        for cls, kind, attr in self.CLASSES:
            for label, node, role, start, end in self.TARGETS:
                with self.subTest(cls=cls, target=label):
                    log_source = ws.source('s0001', 'efi-console', 'a.log',
                                           self.console(kind, attr, start, end))
                    ranges_source = ws.source('s0002', 'ranges', 'b.json',
                                              ranges_text(self.matrix_entries()))
                    code, report = report_of(self, ws.manifest(
                        [log_source, ranges_source]))
                    self.assertEqual(code, 2)
                    overlaps = [c for c in report['conflicts'] if c['reason'] == 'overlap']
                    if cls == 'F' and label in ('X', 'R', 'D', 'V'):
                        self.assertEqual(len(overlaps), 1)
                        self.assertEqual(report['conflicts'], overlaps)
                        conflict = overlaps[0]
                        self.assertEqual(conflict['reason'], 'overlap')
                        self.assertIs(conflict['same_stage'], label != 'X')
                        self.assertEqual({conflict['left']['role'],
                                          conflict['right']['role']},
                                         {'mem', role})
                        self.assertEqual({conflict['left']['node'],
                                          conflict['right']['node']},
                                         {'mem', node})
                        self.assertEqual(conflict['intersections'],
                                         [dict(left_index=0, right_index=0, start=start,
                                               bytes=end - start, end_exclusive=end)])
                    else:
                        self.assertEqual(report['conflicts'], [])

    def test_g_over_reserved_is_clear_with_raw_bytes(self):
        ws = self.ws
        log = Z_LOG.replace('MEM 0 2000 3000 8', 'MEM 0 2000 5000 8')
        path, _, _ = ws.z(log=log)
        raw = subprocess.run([sys.executable, str(SCRIPT), str(path)],
                             capture_output=True, timeout=30)
        self.assertEqual(raw.returncode, 0)
        self.assertEqual(raw.stderr, b'')
        report = json.loads(raw.stdout)
        self.assertEqual(raw.stdout, (spec_json(report) + '\n').encode('ascii'))
        self.assertEqual(report['conflicts'], [])
        self.assertEqual(report['gaps'], [])
        self.assertEqual(report['unchecked'], [])
        self.assertEqual(report['differences'], [])

    def test_g_over_fixed_is_clear_with_raw_bytes(self):
        ws = self.ws
        repo = copy_repo(ws.root / 'repo')
        reservations = json.loads((repo / 'rev07c-reservations.json').read_text())
        reservations['fixed'][0] = dict(node='gx_fixed@4000', start='0x4000',
                                        end_exclusive='0x5000')
        (repo / 'rev07c-reservations.json').write_text(json.dumps(reservations))
        entries = [item for item in z_entries() if item['node'] != 'r0001']
        entries.append(entry('reserved', 'r0001', 0x9000, 0x1000))
        log = Z_LOG.replace('MEM 0 2000 3000 8', 'MEM 0 2000 5000 8')
        log_source = ws.source('s0001', 'efi-console', 'a.log', log)
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(entries))
        path = ws.manifest([log_source, ranges_source])
        raw = subprocess.run([sys.executable, str(repo / 'evidence.py'), str(path)],
                             capture_output=True, timeout=30)
        self.assertEqual(raw.returncode, 0)
        self.assertEqual(raw.stderr, b'')
        report = json.loads(raw.stdout)
        self.assertEqual(raw.stdout, (spec_json(report) + '\n').encode('ascii'))
        self.assertEqual(report['conflicts'], [])
        self.assertEqual(report['gaps'], [])
        self.assertEqual(report['unchecked'], [])
        self.assertEqual(report['differences'], [])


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

    def test_hardlink_reads_bytes_once_and_checks_each_digest(self):
        ws = self.ws
        data = self.payload.encode()
        ws.write('a.json', data)
        os.link(ws.root / 'a.json', ws.root / 'hard.json')
        target = str((ws.root / 'a.json').resolve())
        alias = str((ws.root / 'hard.json').resolve())
        source_a = dict(id='s0001', stage='uefi', run=RUN, type='ranges', unit='bytes',
                        complete=True, file='a.json', sha256=sha(data))
        source_b = dict(source_a, id='s0002', file='hard.json')
        real_open = os.open
        opened = []

        def counting_open(name, flags, *args, **kwargs):
            try:
                real = os.path.realpath(name)
            except OSError:
                real = name
            if real in (target, alias):
                opened.append(real)
            return real_open(name, flags, *args, **kwargs)

        with mock.patch('os.open', side_effect=counting_open):
            report = evidence.evaluate(str(ws.manifest([source_a, source_b])))
        self.assertEqual(len(opened), 1)
        self.assertEqual(len(observations(report, 'payload')), 2)
        bad = dict(source_b, sha256='0' * 64)
        for order, bad_source in (([source_a, bad], bad), ([dict(bad, id='s0001'),
                                                            dict(source_a, id='s0002')],
                                                           dict(bad, id='s0001'))):
            opened.clear()
            with mock.patch('os.open', side_effect=counting_open):
                try:
                    evidence.evaluate(str(ws.manifest(order)))
                except evidence.Invalid as error:
                    self.assertEqual((error.source, error.reason),
                                     (bad_source['id'], 'digest'))
                else:
                    self.fail('expected Invalid')
            self.assertEqual(len(opened), 1)

    def test_fstat_and_close_errors_are_file(self):
        ws = self.ws
        source = ws.source('s0001', 'ranges', 'a.json', self.payload)
        path = ws.manifest([source])
        data_stat = os.stat(ws.root / 'a.json')
        manifest_stat = os.stat(path)
        real_fstat = os.fstat

        def failing_data_fstat(fd):
            info = real_fstat(fd)
            if (info.st_dev, info.st_ino) == (data_stat.st_dev, data_stat.st_ino):
                raise OSError('simulated fstat failure')
            return info

        def failing_entry_fstat(fd):
            info = real_fstat(fd)
            if (info.st_dev, info.st_ino) == (manifest_stat.st_dev, manifest_stat.st_ino):
                raise OSError('simulated fstat failure')
            return info

        def run_main(arguments):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch('sys.stdout', out), mock.patch('sys.stderr', err):
                code = evidence.main(arguments)
            return code, out.getvalue(), err.getvalue()

        with mock.patch('os.fstat', side_effect=failing_data_fstat):
            code, out, err = run_main([str(path)])
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertEqual(err, spec_json(dict(source='s0001', reason='file')) + '\n')
        self.assertNotIn('simulated', err)
        with mock.patch('os.fstat', side_effect=failing_entry_fstat):
            code, out, err = run_main([str(path)])
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertEqual(err, spec_json(dict(source='global', reason='file')) + '\n')
        self.assertNotIn('simulated', err)

        real_open, real_close = os.open, os.close
        target = str((ws.root / 'a.json').resolve())
        opened_fds = set()

        def tracking_open(name, flags, *args, **kwargs):
            fd = real_open(name, flags, *args, **kwargs)
            try:
                matches = os.path.realpath(name) == target
            except OSError:
                matches = False
            if matches:
                opened_fds.add(fd)
            return fd

        def failing_close(fd):
            real_close(fd)
            if fd in opened_fds:
                opened_fds.discard(fd)
                raise OSError('simulated close failure')

        with mock.patch('os.open', side_effect=tracking_open), \
                mock.patch('os.close', side_effect=failing_close):
            code, out, err = run_main([str(path)])
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        self.assertEqual(err, spec_json(dict(source='s0001', reason='file')) + '\n')
        self.assertNotIn('simulated', err)

        second = dict(source, id='s0002', file='missing.json')
        forward = ws.manifest([source, second], name='forward.json')
        reversed_order = ws.manifest([second, source], name='reversed.json')
        with mock.patch('os.fstat', side_effect=failing_data_fstat):
            self.assertEqual(ws.error_of(forward), ('s0001', 'file'))
        with mock.patch('os.fstat', side_effect=failing_data_fstat):
            self.assertEqual(ws.error_of(reversed_order), ('s0002', 'file'))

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

    def test_path_boundaries_and_directory_alias(self):
        ws = self.ws
        ws.write('sub/a.json', self.payload)
        os.symlink('.', ws.root / 'same')
        os.symlink('sub', ws.root / 'same_sub')
        (ws.root / 'folder').mkdir()
        outside = ws.root.parent / (ws.root.name + '_outside_dir2')
        outside.mkdir()
        self.addCleanup(lambda: outside.rmdir() if outside.exists() else None)
        outside_file = outside / 'escape.json'
        outside_file.write_text(self.payload)
        self.addCleanup(
            lambda: outside_file.unlink() if outside_file.exists() else None)
        os.symlink(str(outside_file), ws.root / 'escape_file')
        os.symlink(str(outside), ws.root / 'escape_dir')
        os.symlink('loop_b', ws.root / 'loop_a')
        os.symlink('loop_a', ws.root / 'loop_b')
        os.symlink('nowhere', ws.root / 'broken')
        os.mkfifo(ws.root / 'pipe')
        os.link(ws.root / 'sub' / 'a.json', ws.root / 'hard.json')
        data = self.payload.encode()
        for name, reason in [('same', 'file'), ('same_sub', 'file'), ('sub', 'file'),
                             ('folder', 'file'), ('escape_file', 'path'),
                             ('escape_dir', 'path'), ('loop_a', 'file'),
                             ('broken', 'file'), ('pipe', 'file')]:
            with self.subTest(name=name):
                record = dict(id='s0001', stage='uefi', run=RUN, type='ranges',
                              unit='bytes', complete=True, file=name, sha256=sha(data))
                path = ws.manifest([record])
                self.assertEqual(ws.error_of(path), ('s0001', reason))
                cli_error(self, ws.cli(path), 's0001', reason)
        for name in ('sub/a.json', 'hard.json'):
            record = dict(id='s0001', stage='uefi', run=RUN, type='ranges', unit='bytes',
                          complete=True, file=name, sha256=sha(data))
            report = evidence.evaluate(str(ws.manifest([record])))
            self.assertEqual(observations(report, 'payload')[0]['state'], 'located')

    def test_non_regular_inputs_do_not_block(self):
        ws = self.ws
        os.mkfifo(ws.root / 'pipe')
        record = dict(id='s0001', stage='uefi', run=RUN, type='ranges', unit='bytes',
                      complete=True, file='pipe', sha256='0' * 64)
        path = ws.manifest([record])
        assert_error_raw(self, run_script(SCRIPT, str(path), timeout=10),
                         's0001', 'file')
        fifo_manifest = ws.root / 'manifest.pipe'
        os.mkfifo(fifo_manifest)
        assert_error_raw(self, run_script(SCRIPT, str(fifo_manifest), timeout=10),
                         'global', 'file')

    def test_identity_mismatch_is_file(self):
        ws = self.ws
        source = ws.source('s0001', 'ranges', 'a.json', self.payload)
        path = ws.manifest([source])
        real_fstat = os.fstat

        class FakeStat:
            def __init__(self, base):
                self.st_mode = base.st_mode
                self.st_dev = base.st_dev
                self.st_ino = base.st_ino + 1

        def make_changed(match):
            def changed(fd):
                current = real_fstat(fd)
                if (current.st_dev, current.st_ino) == match:
                    return FakeStat(current)
                return current
            return changed

        data_info = os.stat(ws.root / 'a.json')
        with mock.patch('os.fstat',
                        side_effect=make_changed((data_info.st_dev, data_info.st_ino))):
            self.assertEqual(ws.error_of(path), ('s0001', 'file'))
        manifest_info = os.stat(path)
        with mock.patch('os.fstat',
                        side_effect=make_changed((manifest_info.st_dev,
                                                  manifest_info.st_ino))):
            self.assertEqual(ws.error_of(path), ('global', 'file'))

    def test_first_stat_identity_mismatch_is_file(self):
        ws = self.ws
        source = ws.source('s0001', 'ranges', 'a.json', self.payload)
        path = ws.manifest([source])
        target = str((ws.root / 'a.json').resolve())
        real_stat = os.stat
        stats = []

        class FakeStat:
            def __init__(self, base):
                self.st_mode = base.st_mode
                self.st_dev = base.st_dev
                self.st_ino = base.st_ino + 1

        def fake_stat(name, *args, **kwargs):
            info = real_stat(name, *args, **kwargs)
            if str(name) == target:
                stats.append(info)
                if len(stats) == 1:
                    return FakeStat(info)
            return info

        with mock.patch('os.stat', side_effect=fake_stat):
            self.assertEqual(ws.error_of(path), ('s0001', 'file'))
        self.assertEqual(len(stats), 1)
        driver = ws.root / 'stat_driver.py'
        driver.write_text(
            "import os, sys\n"
            "sys.path.insert(0, %r)\n"
            "import evidence\n"
            "real_stat = os.stat\n"
            "target = %r\n"
            "class FakeStat:\n"
            "    def __init__(self, base):\n"
            "        self.st_mode = base.st_mode\n"
            "        self.st_dev = base.st_dev\n"
            "        self.st_ino = base.st_ino + 1\n"
            "seen = []\n"
            "def fake_stat(name, *args, **kwargs):\n"
            "    info = real_stat(name, *args, **kwargs)\n"
            "    if str(name) == target:\n"
            "        seen.append(1)\n"
            "        if len(seen) == 1:\n"
            "            return FakeStat(info)\n"
            "    return info\n"
            "os.stat = fake_stat\n"
            "sys.exit(evidence.main(sys.argv[1:]))\n" % (str(ROOT), target))
        result = subprocess.run([sys.executable, str(driver), str(path)],
                                capture_output=True, timeout=30)
        assert_error_raw(self, result, 's0001', 'file')
        self.assertNotIn(b'Traceback', result.stderr)
        self.assertNotIn(target.encode(), result.stderr)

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
                         spec_json(dict(source='s0001', reason='internal')) + '\n')
        self.assertNotIn('MARKER_EXC', err.getvalue())
        ranges_source = ws.source('s0002', 'ranges', 'b.json', ranges_text(z_entries()))
        path = ws.manifest([source, ranges_source])
        with mock.patch.object(evidence.check_placements, 'check_tables',
                               side_effect=RuntimeError('MARKER_SUMMARY')):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch('sys.stdout', out), mock.patch('sys.stderr', err):
                code = evidence.main([str(path)])
        self.assertEqual(code, 1)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(),
                         spec_json(dict(source='global', reason='internal')) + '\n')
        self.assertNotIn('MARKER_SUMMARY', err.getvalue())
        with mock.patch.object(evidence, '_load_fixed',
                               side_effect=RuntimeError('MARKER_BOOT')):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch('sys.stdout', out), mock.patch('sys.stderr', err):
                code = evidence.main([])
        self.assertEqual(code, 1)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(),
                         spec_json(dict(source='global', reason='internal')) + '\n')

    def test_usage_and_repository_errors(self):
        ws = self.ws
        path, _, _ = ws.z()
        result = ws.cli(path)
        self.assertIn(result.returncode, (0, 2))
        result = subprocess.run([sys.executable, str(SCRIPT), str(path), 'extra'],
                                capture_output=True, text=True, timeout=30)
        cli_error(self, result, 'global', 'usage')
        raw = subprocess.run([sys.executable, str(SCRIPT), str(path), 'extra'],
                             capture_output=True, timeout=30)
        self.assertEqual((raw.returncode, raw.stdout, raw.stderr),
                         (1, b'', b'{"reason":"usage","source":"global"}\n'))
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
        raw = subprocess.run([sys.executable, str(repo / 'evidence.py')],
                             capture_output=True, timeout=30)
        self.assertEqual((raw.returncode, raw.stdout, raw.stderr),
                         (1, b'', b'{"reason":"repository","source":"global"}\n'))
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


class OutputGuard(unittest.TestCase):
    INTERNAL = error_bytes('global', 'internal')

    def setUp(self):
        self.ws = Workspace(self)

    def memory_driver(self):
        driver = self.ws.root / 'memory_driver.py'
        driver.write_text(
            "import sys\n"
            "sys.path.insert(0, %r)\n"
            "import evidence\n"
            "real = evidence.canon\n"
            "mode = sys.argv[1]\n"
            "def failing(value):\n"
            "    if mode == 'report' and isinstance(value, dict) and 'items' in value:\n"
            "        raise MemoryError('simulated report failure')\n"
            "    if mode == 'error':\n"
            "        raise MemoryError('simulated error failure')\n"
            "    if mode == 'build' and isinstance(value, dict) and set(value) == {'source', 'reason'}:\n"
            "        raise MemoryError('simulated error failure')\n"
            "    return real(value)\n"
            "evidence.canon = failing\n"
            "if mode == 'build':\n"
            "    def broken(*args, **kwargs):\n"
            "        raise MemoryError('simulated aggregate failure')\n"
            "    evidence._build = broken\n"
            "sys.exit(evidence.main(sys.argv[2:]))\n" % str(ROOT))
        return driver

    def heavy_fixture(self, count=240):
        ws = self.ws
        entries = [entry('reserved', 'r%04d' % index, 0x5000, 0x1000)
                   for index in range(count)]
        source = ws.source('s0001', 'ranges', 'many.json', ranges_text(entries))
        return ws.manifest([source]), count * (count - 1) // 2

    def test_preencoded_error_lines_match_spec_encoding(self):
        reasons = ('console', 'digest', 'duplicate', 'encoding', 'file', 'identity',
                   'internal', 'json', 'negative', 'path', 'range', 'repository',
                   'run', 'schema', 'usage')
        for source in ('global', 's0001'):
            for reason in reasons:
                with self.subTest(source=source, reason=reason):
                    self.assertEqual(evidence._error_line(source, reason),
                                     error_bytes(source, reason))

    def test_serialization_and_encoding_memory_failures(self):
        path, _, _ = self.ws.z()
        real_canon = evidence.canon

        def refuse_report(value):
            if isinstance(value, dict) and 'items' in value:
                raise MemoryError('simulated serialization failure')
            return real_canon(value)

        class BadText:
            def __add__(self, other):
                return self

            def encode(self, *args, **kwargs):
                raise MemoryError('simulated encoding failure')

        def refuse_encoding(value):
            if isinstance(value, dict) and 'items' in value:
                return BadText()
            return real_canon(value)

        for label, replacement in (('serialization', refuse_report),
                                   ('encoding', refuse_encoding)):
            with self.subTest(stage=label):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.object(evidence, 'canon', side_effect=replacement), \
                        mock.patch('sys.stdout', out), mock.patch('sys.stderr', err):
                    code = evidence.main([str(path)])
                self.assertEqual(code, 1)
                self.assertEqual(out.getvalue(), '')
                self.assertEqual(err.getvalue(), self.INTERNAL.decode('ascii'))

    def test_memory_fallback_raw_cli_bytes(self):
        ws = self.ws
        path, _, _ = ws.z()
        record = ws.source('s0002', 'ranges', 'ok.json', ranges_text(z_entries()))
        del record['unit']
        error_path = ws.manifest([record], name='bad_source.json')
        driver = self.memory_driver()
        cases = [('report', path, 'global', 'internal'),
                 ('error', error_path, 's0002', 'schema'),
                 ('build', path, 'global', 'internal')]
        for mode, manifest_path, source, reason in cases:
            with self.subTest(mode=mode):
                result = subprocess.run(
                    [sys.executable, str(driver), mode, str(manifest_path)],
                    capture_output=True, timeout=30)
                assert_error_raw(self, result, source, reason)
                self.assertNotIn(b'Traceback', result.stderr)
                self.assertNotIn(str(ROOT).encode(), result.stderr)
                self.assertNotIn(str(ws.root).encode(), result.stderr)

    def test_low_memory_cli_reports_fixed_error(self):
        ws = self.ws
        path, pairs = self.heavy_fixture()
        control = run_script(SCRIPT, str(path), timeout=60)
        self.assertEqual(control.returncode, 2)
        self.assertEqual(control.stderr, b'')
        report = json.loads(control.stdout)
        self.assertEqual(control.stdout, (spec_json(report) + '\n').encode('ascii'))
        self.assertEqual(len(report['conflicts']), pairs)
        self.assertTrue(all(c['reason'] == 'overlap' for c in report['conflicts']))
        probe_manifest = ws.manifest([], name='probe.json')
        probe = run_with_address_limit(SCRIPT, str(probe_manifest), limit_mib=48)
        if probe is not None and probe.returncode == 2 and probe.stderr == b'':
            limited = run_with_address_limit(SCRIPT, str(path), limit_mib=48)
            self.assertIsNotNone(limited)
            assert_error_raw(self, limited, 'global', 'internal')
            self.assertNotIn(b'Traceback', limited.stderr)
            self.assertNotIn(str(ws.root).encode(), limited.stderr)
            self.assertNotIn(str(ROOT).encode(), limited.stderr)
        else:
            driver = self.memory_driver()
            for mode in ('report', 'build'):
                with self.subTest(mode=mode):
                    result = subprocess.run(
                        [sys.executable, str(driver), mode, str(path)],
                        capture_output=True, timeout=60)
                    assert_error_raw(self, result, 'global', 'internal')
                    self.assertNotIn(b'Traceback', result.stderr)
                    self.assertNotIn(str(ws.root).encode(), result.stderr)
                    self.assertNotIn(str(ROOT).encode(), result.stderr)

    def test_deep_nesting_rejected_without_traceback(self):
        ws = self.ws
        path = ws.raw_manifest('[' * 20000 + ']' * 20000)
        result = run_script(SCRIPT, str(path))
        assert_error_raw(self, result, 'global', 'json')
        self.assertNotIn(b'Traceback', result.stderr)
        self.assertNotIn(str(ws.root).encode(), result.stderr)

    def test_stdout_write_failure_keeps_fixed_error_line(self):
        ws = self.ws
        path, _, _ = ws.z()

        class BrokenStream:
            def __init__(self, binary):
                self._binary = binary
                if binary:
                    self.buffer = self

            def write(self, data):
                raise OSError('simulated write failure')

            def flush(self):
                raise OSError('simulated flush failure')

            def fileno(self):
                raise io.UnsupportedOperation('no fileno')

        for binary in (False, True):
            with self.subTest(binary=binary):
                out = BrokenStream(binary)
                err = io.StringIO()
                with mock.patch('sys.stdout', out), mock.patch('sys.stderr', err):
                    code = evidence.main([str(path)])
                self.assertEqual(code, 1)
                self.assertEqual(err.getvalue(), self.INTERNAL.decode('ascii'))
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / 'readonly.out'
            target.write_bytes(b'')
            with open(target, 'rb') as readonly:
                result = subprocess.run([sys.executable, str(SCRIPT), str(path)],
                                        stdout=readonly, stderr=subprocess.PIPE,
                                        timeout=30)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr, self.INTERNAL)
            self.assertNotIn(b'Traceback', result.stderr)
            self.assertEqual(target.read_bytes(), b'')


if __name__ == '__main__':
    unittest.main()
