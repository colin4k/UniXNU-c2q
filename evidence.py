"""Summarize offline device evidence without touching devices or firmware."""
import copy
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

import check_map
import check_placements

BASE = Path(__file__).resolve().parent
MANIFEST = BASE / 'device-evidence.json'
M64 = 2 ** 64
HEX64 = re.compile(r'[0-9a-f]{64}\Z')
ID = re.compile(r's[0-9]{4}\Z')
RUN = re.compile(r'[0-9a-f]{32}\Z')
RESERVED = re.compile(r'r[0-9]{4}\Z')
PAYLOAD = re.compile(r'p[0-9]{4}\Z')
HEX = re.compile(r'0x[0-9a-fA-F]+\Z')
REQUEST_FIELDS = frozenset(('node', 'bytes', 'alignment', 'windows_half_open',
                            'reusable', 'no_map'))
ITEMS5 = ('efi_memory_map', 'ram_banks', 'runtime_reserved', 'framebuffer', 'payload')
ITEMS5_SET = frozenset(ITEMS5)
FIXED_SEGMENTS = 29
REQUEST_COUNT = 13
FORBIDDEN = ('efi_memory_map', 'ram_banks', 'runtime_reserved')
STAGES = ('bootloader', 'uefi', 'linux')
STAGE_STATIC = 'firmware-image'
FAIL_REASONS = ('denied', 'unavailable', 'read_error')
NEG_PAIRS = {
    'framebuffer': ('all_display_outputs', 'every_output_no_buffer'),
    'payload': ('all_load_records', 'every_record_excludes_payload'),
    'dynamic': ('all_runtime_requests', 'every_record_excludes_target'),
}
SCOPES = frozenset(v[0] for v in NEG_PAIRS.values())
EXCLUDES = frozenset(v[1] for v in NEG_PAIRS.values())
OCCUPIED = ('fixed', 'reserved', 'dynamic', 'framebuffer', 'payload')
PER_OBJECT = ('reserved', 'dynamic', 'framebuffer', 'payload')


class Invalid(Exception):
    def __init__(self, source, reason):
        super().__init__(source, reason)
        self.source = source
        self.reason = reason


def canon(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(',', ':'), allow_nan=False)


REASONS = ('console', 'digest', 'duplicate', 'encoding', 'file', 'identity',
           'internal', 'json', 'negative', 'path', 'range', 'repository', 'run',
           'schema', 'usage')
GLOBAL_ERROR_LINES = {
    reason: (canon(dict(source='global', reason=reason)) + '\n').encode('ascii')
    for reason in REASONS
}
REASON_TOKENS = {
    reason: b'"reason":"' + reason.encode('ascii') + b'",' for reason in REASONS
}
INTERNAL_LINE = GLOBAL_ERROR_LINES['internal']


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate key')
        result[key] = value
    return result


def _constant(value):
    raise ValueError('Non-finite number')


def parse_json(text):
    return json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)


def _interval_key(value):
    return value['start'], value['end_exclusive'], canon(value)


def sort_values(values):
    return sorted(values, key=_interval_key)


def _strip_source(interval):
    return {k: v for k, v in interval.items() if k not in ('source', 'stage', 'run')}


def _is_int(value):
    return type(value) is int


def _parse_hex(text, limit):
    if type(text) is not str or not HEX.fullmatch(text):
        raise ValueError('bad hex text')
    value = int(text, 16)
    if value > limit:
        raise ValueError('bad hex value')
    return value


def _decode_bytes(raw, source, reason):
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        pass
    raise Invalid(source, reason)


def _parse_json_text(text, source, reason):
    try:
        return parse_json(text)
    except Exception:
        pass
    raise Invalid(source, reason)


def _read_fixed(name):
    text = _read_text(BASE / name, 'global', 'repository', 'repository')
    return _parse_json_text(text, 'global', 'repository')


def _load_fixed():
    try:
        c2q = _read_fixed('c2q.json')
        static = _read_fixed('rev07c-reservations.json')
        dynamic = _read_fixed('rev07c-dynamic.json')
        if type(c2q) is not dict or type(static) is not dict or type(dynamic) is not dict:
            raise ValueError('bad table')
        if set(static) != {'fixed', 'unresolved'}:
            raise ValueError('bad reservations table')
        if set(dynamic) != {'requests', 'unknown', 'addresses_confirmed'}:
            raise ValueError('bad dynamic table')
        device, firmware = c2q['device'], c2q['bootloader']
        if type(device) is not str or type(firmware) is not str or not device or not firmware:
            raise ValueError('bad identity')
        entries = static['fixed']
        if type(entries) is not list or len(entries) != FIXED_SEGMENTS:
            raise ValueError('bad fixed table')
        fixed = []
        fixed_nodes = set()
        for entry in entries:
            if type(entry) is not dict or set(entry) != {'node', 'start', 'end_exclusive'}:
                raise ValueError('bad fixed entry')
            node = entry['node']
            if type(node) is not str or not node or node in fixed_nodes:
                raise ValueError('bad fixed entry')
            fixed_nodes.add(node)
            start = _parse_hex(entry['start'], M64)
            end = _parse_hex(entry['end_exclusive'], M64)
            if not 0 < start < end <= M64:
                raise ValueError('bad fixed range')
            fixed.append(dict(node=node, start=start, end=end))
        unresolved = static['unresolved']
        if (type(unresolved) is not list or len(unresolved) != REQUEST_COUNT
                or any(type(name) is not str or not name for name in unresolved)):
            raise ValueError('bad unresolved')
        if len(set(unresolved)) != len(unresolved) or set(unresolved) & ITEMS5_SET:
            raise ValueError('bad unresolved')
        if type(dynamic.get('unknown')) is not list or dynamic['unknown'] != []:
            raise ValueError('bad dynamic table')
        if dynamic.get('addresses_confirmed') is not False:
            raise ValueError('bad dynamic table')
        requests = {}
        request_list = dynamic['requests']
        if type(request_list) is not list or len(request_list) != REQUEST_COUNT:
            raise ValueError('bad requests')
        for entry in request_list:
            if type(entry) is not dict or set(entry) != REQUEST_FIELDS:
                raise ValueError('bad request')
            name = entry['node']
            if type(name) is not str or not name or name in requests:
                raise ValueError('bad request')
            size = entry['bytes']
            if not _is_int(size) or size <= 0:
                raise ValueError('bad request')
            alignment = entry['alignment']
            if alignment is not None and (not _is_int(alignment) or alignment <= 0):
                raise ValueError('bad request')
            windows = entry['windows_half_open']
            if type(windows) is not list:
                raise ValueError('bad request')
            pairs = []
            for window in windows:
                if type(window) is not list or len(window) != 2:
                    raise ValueError('bad request')
                low = _parse_hex(window[0], M64)
                high = _parse_hex(window[1], M64)
                if not 0 <= low < high <= M64:
                    raise ValueError('bad request')
                pairs.append([window[0], window[1]])
            if type(entry['reusable']) is not bool or type(entry['no_map']) is not bool:
                raise ValueError('bad request')
            requests[name] = dict(node=name, bytes=size, alignment=alignment,
                                  windows_half_open=pairs,
                                  reusable=entry['reusable'], no_map=entry['no_map'])
        if set(requests) & ITEMS5_SET:
            raise ValueError('bad request')
        if len(unresolved) != len(requests) or set(unresolved) != set(requests):
            raise ValueError('inconsistent requests')
        return dict(device=device, firmware=firmware, fixed=fixed,
                    unresolved=list(unresolved), requests=requests,
                    static_ranges=dict(
                        fixed=[dict(node=f['node'], start=hex(f['start']),
                                    end_exclusive=hex(f['end'])) for f in fixed],
                        unresolved=list(unresolved)))
    except Exception:
        pass
    raise Invalid('global', 'repository')


def _read_regular(path, info=None):
    """Read a regular file non-blockingly, comparing fstat with the one stat."""
    fd = -1
    result = None
    try:
        if info is None:
            info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            return None
        flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0)
        fd = os.open(path, flags)
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_dev != info.st_dev
                or opened.st_ino != info.st_ino):
            return None
        chunks = []
        while True:
            block = os.read(fd, 1 << 20)
            if not block:
                break
            chunks.append(block)
        result = ((opened.st_dev, opened.st_ino), b''.join(chunks))
    except (OSError, ValueError):
        return None
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except (OSError, ValueError):
                result = None
    return result


def _read_text(path, source, unreadable, encoding):
    read = _read_regular(path)
    if read is None:
        raise Invalid(source, unreadable)
    return _decode_bytes(read[1], source, encoding)


def _read_manifest(path):
    text = _read_text(path, 'global', 'file', 'encoding')
    return _parse_json_text(text, 'global', 'json')


def _validate_manifest(manifest, fixed):
    if type(manifest) is not dict or set(manifest) != {'schema', 'device', 'firmware', 'sources', 'failures'}:
        raise Invalid('global', 'schema')
    if not _is_int(manifest['schema']) or manifest['schema'] != 1:
        raise Invalid('global', 'schema')
    if type(manifest['device']) is not str or type(manifest['firmware']) is not str:
        raise Invalid('global', 'schema')
    if type(manifest['sources']) is not list or type(manifest['failures']) is not list:
        raise Invalid('global', 'schema')
    if manifest['device'] != fixed['device'] or manifest['firmware'] != fixed['firmware']:
        raise Invalid('global', 'identity')
    items = set(ITEMS5) | set(fixed['requests'])
    seen = set()
    reference = None
    for record in manifest['sources']:
        if type(record) is not dict:
            raise Invalid('global', 'schema')
        source_id = record.get('id')
        if type(source_id) is not str or not ID.fullmatch(source_id):
            raise Invalid('global', 'schema')
        if set(record) != {'id', 'stage', 'run', 'type', 'unit', 'complete', 'file', 'sha256'}:
            raise Invalid(source_id, 'schema')
        stage, kind = record['stage'], record['type']
        if type(stage) is not str or stage not in STAGES:
            raise Invalid(source_id, 'schema')
        if type(kind) is not str or kind not in ('efi-console', 'ranges'):
            raise Invalid(source_id, 'schema')
        if kind == 'efi-console' and stage != 'uefi':
            raise Invalid(source_id, 'schema')
        if type(record['run']) is not str or not RUN.fullmatch(record['run']):
            raise Invalid(source_id, 'schema')
        if record['unit'] != 'bytes' or type(record['unit']) is not str:
            raise Invalid(source_id, 'schema')
        if type(record['complete']) is not bool:
            raise Invalid(source_id, 'schema')
        if type(record['file']) is not str:
            raise Invalid(source_id, 'schema')
        if type(record['sha256']) is not str or not HEX64.fullmatch(record['sha256']):
            raise Invalid(source_id, 'schema')
        if source_id in seen:
            raise Invalid(source_id, 'duplicate')
        seen.add(source_id)
        if reference is None:
            reference = record['run']
        elif record['run'] != reference:
            raise Invalid(source_id, 'run')
    for record in manifest['failures']:
        if type(record) is not dict or set(record) != {'item', 'stage', 'run', 'reason'}:
            raise Invalid('global', 'schema')
        item, stage, reason, run = record['item'], record['stage'], record['reason'], record['run']
        if type(item) is not str or item not in items:
            raise Invalid('global', 'schema')
        if type(stage) is not str or stage not in STAGES:
            raise Invalid('global', 'schema')
        if item == 'efi_memory_map' and stage != 'uefi':
            raise Invalid('global', 'schema')
        if type(reason) is not str or reason not in FAIL_REASONS:
            raise Invalid('global', 'schema')
        if run is not None and (type(run) is not str or not RUN.fullmatch(run)):
            raise Invalid('global', 'schema')
        if run is not None:
            if reference is None:
                reference = run
            elif run != reference:
                raise Invalid('global', 'run')


class DataFiles:
    def __init__(self, base):
        self.base = base
        self.paths = {}
        self.identities = {}

    def read(self, source):
        source_id = source['id']
        parts = _path_parts(source['file'])
        if parts is None:
            raise Invalid(source_id, 'path')
        base = self.base
        candidate = os.path.join(base, *parts)
        try:
            real = str(Path(candidate).resolve(strict=True))
        except (OSError, RuntimeError, ValueError):
            raise Invalid(source_id, 'file')
        try:
            if os.path.commonpath([base, real]) != base:
                raise Invalid(source_id, 'path')
        except ValueError:
            raise Invalid(source_id, 'path')
        raw = self._bytes(real)
        if raw is None:
            raise Invalid(source_id, 'file')
        if hashlib.sha256(raw).hexdigest() != source['sha256']:
            raise Invalid(source_id, 'digest')
        return raw

    def _bytes(self, real):
        if real in self.paths:
            return self.paths[real]
        try:
            info = os.stat(real)
        except (OSError, ValueError):
            return None
        if not stat.S_ISREG(info.st_mode):
            return None
        identity = (info.st_dev, info.st_ino)
        if identity in self.identities:
            raw = self.identities[identity]
        else:
            read = _read_regular(real, info)
            if read is None:
                return None
            opened, raw = read
            self.identities[opened] = raw
        self.paths[real] = raw
        return raw


def _path_parts(rel):
    if type(rel) is not str or not rel:
        return None
    if rel.startswith('/') or '\\' in rel or '\x00' in rel:
        return None
    if re.match(r'^[A-Za-z]:', rel):
        return None
    parts = rel.split('/')
    if any(part in ('', '.', '..') for part in parts):
        return None
    return parts


def _parse_mem(matches):
    items = []
    for match in matches:
        kind = int(match[1])
        start, end, attr = (int(x, 16) for x in match.groups()[1:])
        if start == 0 or start >= end or end >= M64 or start % 4096 or end % 4096 or attr >= M64:
            raise ValueError('invalid MEM descriptor')
        items.append((start, end, kind, attr))
    ordered = sorted(items)
    if any(a[1] > b[0] for a, b in zip(ordered, ordered[1:])):
        raise ValueError('overlapping MEM descriptors')
    return items


def parse_console(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        raise ValueError('empty console log')
    pos = 0
    if lines[0] == 'c2q / memory + GOP 0.3':
        pos = 1
        if pos >= len(lines):
            raise ValueError('missing sections')
    if pos >= len(lines):
        raise ValueError('missing sections')
    first = lines[pos]
    mem = None
    m_fail = None
    if re.fullmatch(r'MAP error=0x[0-9a-fA-F]+ bytes=[0-9]+', first):
        m_fail = 'map_error'
        pos += 1
    elif first == 'MAP invalid header':
        m_fail = 'map_invalid_header'
        pos += 1
    elif first == 'MAP invalid descriptor':
        raise ValueError('descriptor without header')
    else:
        head = re.fullmatch(r'MAP v1 count=([0-9]+) stride=([0-9]+)', first)
        if not head:
            raise ValueError('bad MAP header')
        count, stride = int(head[1]), int(head[2])
        if count < 1 or stride < 40 or stride % 8 or count * stride > 65536:
            raise ValueError('bad MAP header values')
        pos += 1
        matches = []
        while pos < len(lines):
            match = re.fullmatch(r'MEM ([0-9]+) ([0-9a-fA-F]+) ([0-9a-fA-F]+) ([0-9a-fA-F]+)',
                                 lines[pos])
            if not match:
                break
            matches.append(match)
            pos += 1
            if len(matches) > count:
                raise ValueError('too many descriptors')
        if pos < len(lines) and lines[pos] == 'MAP invalid descriptor':
            if len(matches) >= count:
                raise ValueError('descriptor failure after all descriptors')
            _parse_mem(matches)
            m_fail = 'map_invalid_descriptor'
            pos += 1
        else:
            if len(matches) != count or pos >= len(lines):
                raise ValueError('truncated MAP block')
            end = re.fullmatch(r'END pages=([0-9]+) largest=([0-9]+)', lines[pos])
            if not end:
                raise ValueError('missing END summary')
            mem = _parse_mem(matches)
            pos += 1
    if pos >= len(lines):
        raise ValueError('missing FDT section')
    banks = None
    f_fail = None
    if lines[pos] in ('FDT not supplied', 'FDT memory unavailable'):
        f_fail = ('fdt_not_supplied' if lines[pos] == 'FDT not supplied'
                  else 'fdt_memory_unavailable')
        pos += 1
    else:
        found = []
        while pos < len(lines):
            match = re.fullmatch(r'BANK ([0-9a-fA-F]+) ([0-9a-fA-F]+)', lines[pos])
            if not match:
                break
            base, size = int(match[1], 16), int(match[2], 16)
            if base == 0 or size <= 0 or base + size > M64:
                raise ValueError('invalid BANK line')
            found.append((base, base + size))
            pos += 1
        if not found or pos >= len(lines) or lines[pos] != 'FDT END':
            raise ValueError('missing banks or FDT END')
        pos += 1
        found.sort()
        if any(a[1] > b[0] for a, b in zip(found, found[1:])):
            raise ValueError('overlapping banks')
        banks = found
    if pos >= len(lines):
        raise ValueError('missing GOP section')
    gop = None
    g_unavailable = False
    g_numeric = False
    if lines[pos] == 'GOP unavailable':
        if pos + 1 != len(lines):
            raise ValueError('extra GOP lines')
        g_unavailable = True
    else:
        if pos + 2 != len(lines):
            raise ValueError('missing or extra GOP lines')
        mode = re.fullmatch(
            r'mode ([0-9]+)/([0-9]+) ([0-9]+)x([0-9]+) pitch_px=([0-9]+) format=([01])', lines[pos])
        base = re.fullmatch(r'base=0x([0-9a-fA-F]+) bytes=([0-9]+)', lines[pos + 1])
        if not mode or not base:
            raise ValueError('bad GOP lines')
        index, count, width, height, pitch, fmt = (int(x) for x in mode.groups())
        low, size = int(base[1], 16), int(base[2])
        if (low == 0 or index >= count or not min(width, height, low) or pitch < width
                or size < pitch * height * 4 or low + size > M64):
            raise ValueError('bad GOP geometry')
        g_numeric = True
        gop = (low, size, index, count, width, height, pitch, fmt)
    return dict(mem=mem, banks=banks if m_fail is None else None, gop=gop,
                m_fail=m_fail, f_fail=f_fail, g_unavailable=g_unavailable,
                g_numeric=g_numeric)


def _covered(low, high, banks):
    return sum(max(0, min(high, b) - max(low, a)) for a, b in banks) == high - low


def _console_result(text, source, fixed, complete):
    source_id, stage, run = source['id'], source['stage'], source['run']
    try:
        parsed = parse_console(text)
        if parsed['m_fail'] is None:
            check_map.check(text, fixed['static_ranges'], handoff=parsed['f_fail'] is None)
    except ValueError:
        raise Invalid(source_id, 'console')
    intervals = []
    reasons = {}
    values = {}
    if parsed['m_fail'] is not None:
        main = parsed['m_fail']
        reasons['efi_memory_map'] = [main]
        reasons['ram_banks'] = [main] + ([parsed['f_fail']] if parsed['f_fail'] else [])
        reasons['framebuffer'] = [main] + (['gop_unavailable'] if parsed['g_unavailable'] else [])
    else:
        mem_values = []
        for start, end, kind, attr in parsed['mem']:
            value = dict(role='mem', node='mem', start=start, bytes=end - start,
                         end_exclusive=end, kind=kind, attr=attr)
            mem_values.append(value)
            intervals.append(dict(value, source=source_id, stage=stage, run=run))
        values['efi_memory_map'] = mem_values
        if parsed['f_fail'] is None:
            bank_values = []
            for start, end in parsed['banks']:
                value = dict(role='bank', node='bank', start=start, bytes=end - start,
                             end_exclusive=end)
                bank_values.append(value)
                intervals.append(dict(value, source=source_id, stage=stage, run=run))
            values['ram_banks'] = bank_values
            if parsed['g_unavailable']:
                reasons['framebuffer'] = ['gop_unavailable']
            else:
                low, size, index, count, width, height, pitch, fmt = parsed['gop']
                value = dict(role='framebuffer', node='framebuffer', start=low, bytes=size,
                             end_exclusive=low + size, mode_index=index, mode_count=count,
                             width=width, height=height, pitch_px=pitch, format=fmt,
                             inside_ram=_covered(low, low + size, parsed['banks']))
                values['framebuffer'] = [value]
                intervals.append(dict(value, source=source_id, stage=stage, run=run))
        else:
            reasons['ram_banks'] = [parsed['f_fail']]
            reasons['framebuffer'] = (['gop_unchecked'] if parsed['g_numeric']
                                      else ['gop_unavailable'])
    involved = ('efi_memory_map', 'ram_banks', 'framebuffer')
    observations = []
    unchecked = []
    if complete:
        for item in involved:
            if item in reasons:
                observations.append(dict(_item=item, source=source_id, stage=stage, run=run,
                                         state='unreadable', reasons=reasons[item], values=[]))
            else:
                observations.append(dict(_item=item, source=source_id, stage=stage, run=run,
                                         state='located', reasons=[],
                                         values=sort_values(values.get(item, []))))
    else:
        for item in involved:
            observations.append(dict(_item=item, source=source_id, stage=stage, run=run,
                                     state='unreadable',
                                     reasons=reasons.get(item, []) + ['partial'], values=[]))
            unchecked.append(dict(item=item, source=source_id, stage=stage, run=run,
                                  reason='partial'))
    map_values = sort_values(values.get('efi_memory_map', []))
    bank_values = sort_values(values.get('ram_banks', []))
    bank_ends = sorted((v['start'], v['end_exclusive']) for v in bank_values)
    return dict(intervals=intervals, observations=observations, unchecked=unchecked,
                map_values=map_values, bank_values=bank_values, bank_ends=bank_ends,
                complete=complete and parsed['f_fail'] is None and parsed['m_fail'] is None)


def _ranges_entries(data, source, fixed):
    source_id, stage, run = source['id'], source['stage'], source['run']
    items = set(ITEMS5) | set(fixed['requests'])
    if type(data) is not dict or 'ranges' not in data or set(data) - {'ranges', 'negatives'}:
        raise Invalid(source_id, 'schema')
    if type(data['ranges']) is not list:
        raise Invalid(source_id, 'schema')
    negatives_in = data.get('negatives', [])
    if type(negatives_in) is not list:
        raise Invalid(source_id, 'schema')
    intervals = []
    positive = {}
    seen_objects = set()
    bank_segments = []
    for entry in data['ranges']:
        if type(entry) is not dict or set(entry) != {'role', 'node', 'start', 'bytes', 'end_exclusive'}:
            raise Invalid(source_id, 'schema')
        role, node = entry['role'], entry['node']
        if type(role) is not str or type(node) is not str:
            raise Invalid(source_id, 'schema')
        if role == 'bank':
            if node != 'bank':
                raise Invalid(source_id, 'schema')
        elif role == 'framebuffer':
            if node != 'framebuffer':
                raise Invalid(source_id, 'schema')
        elif role == 'reserved':
            if not RESERVED.fullmatch(node):
                raise Invalid(source_id, 'schema')
        elif role == 'payload':
            if not PAYLOAD.fullmatch(node):
                raise Invalid(source_id, 'schema')
        elif role == 'dynamic':
            if node not in fixed['requests']:
                raise Invalid(source_id, 'schema')
        else:
            raise Invalid(source_id, 'schema')
        start, size, end = entry['start'], entry['bytes'], entry['end_exclusive']
        if not (_is_int(start) and _is_int(size) and _is_int(end)):
            raise Invalid(source_id, 'schema')
        key = (role, node)
        if role != 'bank':
            if key in seen_objects:
                raise Invalid(source_id, 'duplicate')
            seen_objects.add(key)
        if start <= 0 or start >= end or end != start + size or end > M64:
            raise Invalid(source_id, 'range')
        if role == 'bank':
            for other_start, other_end in bank_segments:
                if max(start, other_start) < min(end, other_end):
                    raise Invalid(source_id, 'range')
            bank_segments.append((start, end))
        value = dict(role=role, node=node, start=start, bytes=size, end_exclusive=end)
        intervals.append(dict(value, source=source_id, stage=stage, run=run))
        item = {'bank': 'ram_banks', 'reserved': 'runtime_reserved',
                'payload': 'payload', 'framebuffer': 'framebuffer'}.get(role, node)
        positive.setdefault(item, []).append(value)
    negatives = []
    seen_items = set()
    for entry in negatives_in:
        if type(entry) is not dict or set(entry) != {'item', 'basis'}:
            raise Invalid(source_id, 'schema')
        item, basis = entry['item'], entry['basis']
        if type(item) is not str or item not in items or type(basis) is not dict:
            raise Invalid(source_id, 'schema')
        if set(basis) != {'ref', 'scope', 'target', 'examined', 'excluded_by'}:
            raise Invalid(source_id, 'schema')
        ref, scope, target = basis['ref'], basis['scope'], basis['target']
        examined, excluded_by = basis['examined'], basis['excluded_by']
        if type(ref) is not str or not HEX64.fullmatch(ref):
            raise Invalid(source_id, 'schema')
        if type(scope) is not str or scope not in SCOPES:
            raise Invalid(source_id, 'schema')
        if type(excluded_by) is not str or excluded_by not in EXCLUDES:
            raise Invalid(source_id, 'schema')
        if type(target) is not str or target not in items:
            raise Invalid(source_id, 'schema')
        if not _is_int(examined):
            raise Invalid(source_id, 'schema')
        if item in seen_items:
            raise Invalid(source_id, 'duplicate')
        seen_items.add(item)
        pair = NEG_PAIRS['framebuffer' if item == 'framebuffer'
                         else 'payload' if item == 'payload' else 'dynamic']
        if (item in FORBIDDEN or (scope, excluded_by) != pair or target != item
                or ref == '0' * 64 or ref == source['sha256'] or examined <= 0):
            raise Invalid(source_id, 'negative')
        negatives.append((item, dict(ref=ref, scope=scope, target=target,
                                     examined=examined, excluded_by=excluded_by)))
    return dict(intervals=intervals, positive=positive, negatives=negatives,
                bank_segments=bank_segments)


def _ranges_result(text, source, fixed):
    source_id = source['id']
    data = _parse_json_text(text, source_id, 'json')
    parsed = _ranges_entries(data, source, fixed)
    intervals = parsed['intervals']
    positive = parsed['positive']
    negatives = parsed['negatives']
    stage, run = source['stage'], source['run']
    observations = []
    unchecked = []
    candidates = []
    if source['complete']:
        for item, entries in positive.items():
            entries = sort_values(entries)
            if item in fixed['requests']:
                observation = dict(_item=item, source=source_id, stage=stage, run=run,
                                   state='unlocated', reasons=[], values=[])
                observations.append(observation)
                candidates.append(dict(item=item, observation=observation,
                                       value=entries[0]))
            else:
                observations.append(dict(_item=item, source=source_id, stage=stage, run=run,
                                         state='located', reasons=[], values=entries))
        for item, basis in negatives:
            observations.append(dict(_item=item, source=source_id, stage=stage, run=run,
                                     state='absent', reasons=[], values=[], basis=basis))
    else:
        involved = set(positive) | {item for item, _ in negatives}
        for item in sorted(involved):
            observations.append(dict(_item=item, source=source_id, stage=stage, run=run,
                                     state='unreadable', reasons=['partial'], values=[]))
            unchecked.append(dict(item=item, source=source_id, stage=stage, run=run,
                                  reason='partial'))
    bank_values = sort_values(positive.get('ram_banks', []))
    bank_ends = sorted((v['start'], v['end_exclusive']) for v in bank_values)
    return dict(intervals=intervals, observations=observations, unchecked=unchecked,
                candidates=candidates, bank_values=bank_values, bank_ends=bank_ends,
                complete=source['complete'] and bool(bank_values))


def _single_side(interval):
    return dict(source=interval['source'], stage=interval['stage'], run=interval['run'],
                node=interval['node'], role=interval['role'],
                values=[_strip_source(interval)])


def _order_sides(left, right):
    if canon(left) <= canon(right):
        return left, right
    return right, left


def _intersections(left_values, right_values):
    result = []
    for left_index, left in enumerate(left_values):
        for right_index, right in enumerate(right_values):
            low = max(left['start'], right['start'])
            high = min(left['end_exclusive'], right['end_exclusive'])
            if low < high:
                result.append(dict(left_index=left_index, right_index=right_index,
                                   start=low, bytes=high - low, end_exclusive=high))
    return sorted(result, key=canon)


def _overlap(a, b):
    return max(a['start'], b['start']) < min(a['end_exclusive'], b['end_exclusive'])


def _mem_class(interval):
    if interval['role'] != 'mem':
        return None
    if interval['kind'] == 7 and not interval['attr'] & (1 << 63):
        return 'F'
    if interval['kind'] in (0, 11):
        return 'G'
    return 'O'


def _orient_single(a, b):
    left, right = _order_sides(_single_side(a), _single_side(b))
    return left, right


def _overlap_conflict(a, b):
    left, right = _orient_single(a, b)
    intersections = _intersections(left['values'], right['values'])
    return dict(reason='overlap', left=left, right=right,
                same_stage=a['stage'] == b['stage'], intersections=intersections)


def _compare_intervals(intervals):
    conflicts = []
    for i, first in enumerate(intervals):
        for second in intervals[i + 1:]:
            roles = (first['role'], second['role'])
            if 'bank' in roles or roles == ('mem', 'mem'):
                continue
            if 'mem' in roles:
                mem, other = (first, second) if first['role'] == 'mem' else (second, first)
                if not _overlap(mem, other):
                    continue
                if _mem_class(mem) == 'F' and other['role'] in (
                        'fixed', 'reserved', 'dynamic', 'framebuffer'):
                    conflicts.append(_overlap_conflict(first, second))
                continue
            same_stage = first['stage'] == second['stage']
            if first['role'] == 'framebuffer' and second['role'] == 'framebuffer':
                same_object = (first['start'], first['end_exclusive']) == (
                    second['start'], second['end_exclusive'])
            else:
                same_object = (first['role'], first['node']) == (second['role'], second['node'])
            same_value = (first['start'], first['end_exclusive']) == (
                second['start'], second['end_exclusive'])
            if first['role'] in PER_OBJECT and first['role'] == second['role'] \
                    and first['node'] == second['node'] and first['source'] != second['source']:
                endpoint_diff = not same_value
                geom_diff = False
                if first['role'] == 'framebuffer' and 'mode_index' in first and 'mode_index' in second:
                    fields = ('mode_index', 'mode_count', 'width', 'height', 'pitch_px', 'format')
                    geom_diff = any(first[k] != second[k] for k in fields)
                if endpoint_diff or geom_diff:
                    left, right = _orient_single(first, second)
                    conflicts.append(dict(
                        reason='value_difference', left=left, right=right,
                        same_stage=same_stage,
                        intersections=_intersections(left['values'], right['values'])))
            if not _overlap(first, second):
                continue
            if first['role'] == 'fixed' and second['role'] == 'fixed':
                continue
            if same_object and same_value:
                continue
            conflicts.append(_overlap_conflict(first, second))
    return conflicts


def _set_conflict(reason, node, role, first, second):
    left = dict(source=first['source'], stage=first['stage'], run=first['run'],
                node=node, role=role, values=first['values'])
    right = dict(source=second['source'], stage=second['stage'], run=second['run'],
                 node=node, role=role, values=second['values'])
    left, right = _order_sides(left, right)
    return dict(reason=reason, left=left, right=right,
                same_stage=left['stage'] == right['stage'],
                intersections=_intersections(left['values'], right['values']))


def _compare_sets(map_sets, bank_sets):
    conflicts = []
    for i, first in enumerate(map_sets):
        for second in map_sets[i + 1:]:
            if first['quads'] != second['quads']:
                conflicts.append(_set_conflict('map_difference', 'efi_memory_map', 'mem',
                                               first, second))
            for left in first['values']:
                for right in second['values']:
                    if not _overlap(left, right):
                        continue
                    if (left['kind'], left['attr']) == (right['kind'], right['attr']):
                        continue
                    side_a = dict(source=first['source'], stage=first['stage'],
                                  run=first['run'], node='mem', role='mem', values=[left])
                    side_b = dict(source=second['source'], stage=second['stage'],
                                  run=second['run'], node='mem', role='mem', values=[right])
                    left_side, right_side = _order_sides(side_a, side_b)
                    conflicts.append(dict(
                        reason='interpretation', left=left_side, right=right_side,
                        same_stage=first['stage'] == second['stage'],
                        intersections=_intersections(left_side['values'], right_side['values'])))
    for i, first in enumerate(bank_sets):
        for second in bank_sets[i + 1:]:
            if first['ends'] != second['ends']:
                conflicts.append(_set_conflict('bank_difference', 'ram_banks', 'bank',
                                               first, second))
    return conflicts


def _check_dynamic(candidates, trusted_banks, fixed, conflicts, unchecked):
    requests = fixed['requests']
    occupied = [(item['start'], item['end'], item['node']) for item in fixed['fixed']]
    unresolved = fixed['unresolved']
    for candidate in candidates:
        item = candidate['item']
        observation = candidate['observation']
        source_id, stage, run = observation['source'], observation['stage'], observation['run']
        sets = [entry for entry in trusted_banks
                if entry['stage'] == stage and entry['run'] == run and entry['ends']]
        if not sets:
            unchecked.append(dict(item=item, source=source_id, stage=stage, run=run,
                                  reason='no_bank'))
            continue
        if any(entry['ends'] != sets[0]['ends'] for entry in sets[1:]):
            unchecked.append(dict(item=item, source=source_id, stage=stage, run=run,
                                  reason='bank_disagreement'))
            continue
        banks = [list(pair) for pair in sets[0]['ends']]
        value = candidate['value']
        try:
            check_placements.check_tables(
                banks, {item: [value['start'], value['end_exclusive']]},
                requests, occupied, unresolved)
        except ValueError as error:
            message = str(error)
            if message.startswith('Size or alignment mismatch'):
                detail = 'size_alignment'
            elif message.startswith('Outside allocation window'):
                detail = 'window'
            elif message.startswith('Outside bank'):
                detail = 'outside_bank'
            elif message.startswith('Overlap:'):
                detail = 'fixed_overlap'
            else:
                raise
            left = dict(source=source_id, stage=stage, run=run, node=item,
                        role='dynamic', values=[value])
            right = dict(source='static', stage=STAGE_STATIC, run=None, node=item,
                         role='request', values=[copy.deepcopy(fixed['requests'][item])])
            conflicts.append(dict(reason='constraint', detail=detail, left=left, right=right,
                                  same_stage=stage == STAGE_STATIC, intersections=[]))
            continue
        observation['state'] = 'located'
        observation['values'] = [value]


def _compare_observations(events, dynamics, conflicts, differences):
    for item, observations in events.items():
        selected = [obs for obs in observations if obs['state'] in ('located', 'absent')]
        if len(selected) < 2:
            continue
        for i, first in enumerate(selected):
            for second in selected[i + 1:]:
                if first['state'] == second['state']:
                    continue
                sides = []
                for obs in (first, second):
                    if obs['state'] == 'located':
                        role = ('dynamic' if item in dynamics else
                                {'framebuffer': 'framebuffer', 'payload': 'payload',
                                 'ram_banks': 'bank', 'runtime_reserved': 'reserved',
                                 'efi_memory_map': 'mem'}.get(item, 'dynamic'))
                        sides.append(dict(source=obs['source'], stage=obs['stage'],
                                          run=obs['run'], node=item, role=role,
                                          values=sort_values(obs['values'])))
                    else:
                        sides.append(dict(source=obs['source'], stage=obs['stage'],
                                          run=obs['run'], node=item, role='negative',
                                          values=[], basis=obs['basis']))
                left, right = _order_sides(sides[0], sides[1])
                same_stage = first['stage'] == second['stage']
                if same_stage:
                    conflicts.append(dict(reason='contradiction', left=left, right=right,
                                          same_stage=True, intersections=[]))
                else:
                    differences.append(dict(reason='phase_presence', left=left, right=right,
                                            same_stage=False, intersections=[]))


def _build(manifest, fixed, base, state):
    dynamics = set(fixed['requests'])
    intervals = []
    for entry in fixed['fixed']:
        intervals.append(dict(role='fixed', node=entry['node'], start=entry['start'],
                              bytes=entry['end'] - entry['start'],
                              end_exclusive=entry['end'], source='static',
                              stage=STAGE_STATIC, run=None))
    events = {}
    unchecked = []
    conflicts = []
    differences = []
    map_sets = []
    bank_sets = []
    trusted_banks = []
    candidates = []
    files = DataFiles(base)
    for source in manifest['sources']:
        source_id = source['id']
        state['current'] = source_id
        raw = files.read(source)
        text = _decode_bytes(raw, source_id, 'encoding')
        if source['type'] == 'efi-console':
            result = _console_result(text, source, fixed, source['complete'])
        else:
            result = _ranges_result(text, source, fixed)
        intervals.extend(result['intervals'])
        unchecked.extend(result['unchecked'])
        if result.get('map_values'):
            map_sets.append(dict(
                source=source_id, stage=source['stage'], run=source['run'],
                values=result['map_values'],
                quads=sorted((v['start'], v['end_exclusive'], v['kind'], v['attr'])
                             for v in result['map_values'])))
        if result['bank_values']:
            bank_sets.append(dict(source=source_id, stage=source['stage'],
                                  run=source['run'], values=result['bank_values'],
                                  ends=result['bank_ends']))
        if result['complete'] and result['bank_ends']:
            trusted_banks.append(dict(stage=source['stage'], run=source['run'],
                                      ends=result['bank_ends']))
        candidates.extend(result.get('candidates', []))
        for obs in result['observations']:
            item = obs.pop('_item')
            events.setdefault(item, []).append(obs)
    for record in manifest['failures']:
        events.setdefault(record['item'], []).append(dict(
            source='failure', stage=record['stage'], run=record['run'],
            state='unreadable', reasons=[record['reason']], values=[]))
    state['current'] = 'global'
    _check_dynamic(candidates, trusted_banks, fixed, conflicts, unchecked)
    for item in list(ITEMS5) + sorted(dynamics):
        if item not in events:
            if item in dynamics:
                events[item] = [dict(source='static', stage=STAGE_STATIC, run=None,
                                     state='unlocated', reasons=[], values=[])]
            else:
                events[item] = [dict(source=None, stage=None, run=None,
                                     state='not_collected', reasons=[], values=[])]
    conflicts.extend(_compare_intervals(intervals))
    conflicts.extend(_compare_sets(map_sets, bank_sets))
    _compare_observations(events, dynamics, conflicts, differences)
    gaps = []
    for item, observations in events.items():
        groups = {}
        for obs in observations:
            obs['reasons'] = sorted(obs['reasons'])
            if 'values' in obs:
                obs['values'] = sort_values(obs['values'])
            groups.setdefault((obs['run'], obs['stage']), []).append(obs)
        for (run, stage), group in groups.items():
            states = {obs['state'] for obs in group}
            if states & {'located', 'absent'}:
                continue
            if 'unreadable' in states:
                gap = 'unreadable'
            elif 'unlocated' in states:
                gap = 'unlocated'
            else:
                gap = 'not_collected'
            gaps.append(dict(item=item, stage=stage, run=run, state=gap))
    items = [dict(item=item, observations=sorted(events[item], key=canon))
             for item in sorted(events)]
    sources = [dict(id=source['id'], stage=source['stage'], run=source['run'],
                    type=source['type'], unit=source['unit'],
                    complete=source['complete'], sha256=source['sha256'])
               for source in sorted(manifest['sources'], key=lambda entry: entry['id'])]
    intervals.sort(key=lambda entry: (entry['start'], entry['end_exclusive'], canon(entry)))
    return dict(schema=1, device=manifest['device'], firmware=manifest['firmware'],
                addresses_confirmed=False, boot_validated=False, sources=sources,
                items=items, gaps=sorted(gaps, key=canon), intervals=intervals,
                unchecked=sorted(unchecked, key=canon),
                conflicts=sorted(conflicts, key=canon),
                differences=sorted(differences, key=canon))


def evaluate(manifest_path):
    fixed = _load_fixed()
    manifest = _read_manifest(manifest_path)
    _validate_manifest(manifest, fixed)
    base = str(Path(os.path.realpath(manifest_path)).parent)
    state = {'current': 'global'}
    try:
        return _build(manifest, fixed, base, state)
    except Invalid:
        raise
    except Exception:
        pass
    raise Invalid(state['current'], 'internal')


def _error_line(source, reason):
    """Encode the R9 error line from pre-encoded parts without serialization."""
    if source == 'global':
        line = GLOBAL_ERROR_LINES.get(reason)
        if line is not None:
            return line
    token = REASON_TOKENS.get(reason)
    if token is not None and ID.fullmatch(source):
        return b'{' + token + b'"source":"' + source.encode('ascii') + b'"}\n'
    return INTERNAL_LINE


def _write_stream(stream, data):
    binary = getattr(stream, 'buffer', None)
    if binary is not None:
        binary.write(data)
        binary.flush()
    else:
        stream.write(data.decode('ascii'))
        stream.flush()


def _emit_error(source, reason):
    try:
        line = _error_line(source, reason)
    except Exception:
        line = INTERNAL_LINE
    try:
        _write_stream(sys.stderr, line)
    except Exception:
        pass


def _discard_stdout():
    """Point a failed stdout at the null device so the exit flush stays quiet."""
    try:
        fd = sys.stdout.fileno()
        null = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null, fd)
        finally:
            os.close(null)
    except Exception:
        pass


def main(argv=None):
    report = line = arguments = None
    writing = False
    try:
        arguments = sys.argv[1:] if argv is None else argv
        if len(arguments) > 1:
            raise Invalid('global', 'usage')
        report = evaluate(arguments[0] if arguments else str(MANIFEST))
        status = 2 if (report['gaps'] or report['conflicts'] or report['unchecked']) else 0
        line = (canon(report) + '\n').encode('ascii')
        report = None
        writing = True
        _write_stream(sys.stdout, line)
        return status
    except Invalid as error:
        source, reason = error.source, error.reason
        error.__traceback__ = None
        error.__cause__ = None
        error.__context__ = None
        report = line = arguments = None
        _emit_error(source, reason)
        return 1
    except Exception:
        error = sys.exc_info()[1]
        if error is not None:
            error.__traceback__ = None
            error.__cause__ = None
            error.__context__ = None
        report = line = arguments = None
        if writing:
            _discard_stdout()
        _emit_error('global', 'internal')
        return 1


if __name__ == '__main__':
    sys.exit(main())
