import ast
import tarfile
import atexit
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parent
MANIFEST_SOURCE = REPO / 'build_manifest.py'
IS_ROOT = hasattr(os, 'geteuid') and os.geteuid() == 0

EARLY_NAMES = (
    'arminit.S arminit_layout.c build.sh chain_ipc.c chain_wait.c cold.S contention.c context.S context.c deadline.c '
    'deadline_env.h dual_ipc.c dual_wait.c entry.S fault_env.h fault_probe.c fdt.c fdt.h '
    'handoff.c handoff.h hash_api.h hash_env.h hash_probe.c hotplug.c hotplug.h identify.S '
    'identify.c image.ld interlock.c interlock.h interlock_env.h internal_env.h internal_probe.c '
    'ipc_env.h ipc_probe.c kthread_api.h kthread_env.h kthread_probe.c macho.c macho.h map_env.h '
    'map_probe.c message_env.h message_probe.c migration.h migration_queue.c mmu.c pack_fixture.py '
    'pages.c pages.h parallel.S parallel.h payload.S platform.S platform_data.S platform_layout.c '
    'pmap_env.h pmap_probe.c pmap_probe.h port_ipc.h port_timer.c port_wait.c port_wait.h queue.S '
    'queue_env.h queue_probe.c rearm.c rearm.h rearm_timer.h resident.h resident_env.h '
    'resident_probe.c smp.S smp.c smp_wait.c smp_wait.h stream.h tables.c tables.h task_env.h '
    'task_probe.c termination_env.h termination_probe.c test_pages.c test_tables.c timer.S '
    'timeslice.h virt.c vm_probe.c vmboot_env.h vmboot_probe.c waitq_env.h waitq_probe.c '
    'worker_pool.c xnu_layout.c zone_env.h zone_probe.c').split()

HOST_ONLY = ('xnu_hotplug', 'xnu_interlock', 'xnu_parallel', 'xnu_rearm', 'xnu_stream',
             'xnu_timeslice')
P_MODULES = ('adt_check', 'board_scan', 'inspect_c2q', 'xnu_bootstrap', 'xnu_cold', 'xnu_context',
             'xnu_entry', 'xnu_identify', 'xnu_ipc', 'xnu_objects', 'xnu_platform', 'xnu_pmap',
             'xnu_queue', 'xnu_smp', 'xnu_task', 'xnu_timer')
Q_MODULES = P_MODULES + ('build_board', 'core_topology', 'diagnostic_sources', 'upstream_check',
                         'verify_rev07c')

# Independent expectations transcribed from the approved plan and specification.
SPEC_S_FILES = ('diagnostic-sources.json', 'xnu-source.json', 'board.toml',
                'rev07c-candidate.json', 'rev07c-core.json', 'configs/c2q_diag_defconfig')
SPEC_S_OPTIONAL_FILES = ('feeds.toml', 'local.toml', 'unixnu.lock', '.gitmodules')
SPEC_S_DIRS = ('dts', 'patches')
SPEC_S_OPTIONAL_DIRS = ('drivers', 'kits', 'package', 'os-profiles')
SPEC_EARLY_SUFFIXES = ('.c', '.h', '.S', '.ld', '.py', '.sh')
SPEC_O1_NAMES = ('layout', 'bcopy', 'bzero', 'memcmp_zero', 'strnlen', 'strncmp',
                 'WKdmCompress_4k', 'WKdmDecompress_4k', 'WKdmData', 'lz4_encode_arm64',
                 'lz4_decode_arm64')
SPEC_O2_OBJECTS = ('start', 'machine', 'cswitch', 'registers', 'arm_init', 'arm_vm_init',
                   'cpu', 'routines', 'rtclock', 'strings', 'pe', 'dt_init',
                   'machine_routines_apple', 'debug', 'pe_gen', 'bootargs', 'pe_bootargs',
                   'pe_identify_machine', 'dt_reader', 'loose_ends', 'cpu_common')
SPEC_O2_ELF = ('resident', 'pmap', 'vmboot', 'proclayout', 'taskboot', 'kthread', 'migration',
               'smpwait', 'interlock', 'rearm', 'hotplug', 'switchcalls', 'callouts', 'heap',
               'dt_view', 'id_view')
SPEC_ADT = 'out/integration/mock.adt'
SPEC_O1 = tuple('out/xnu-objects/' + name + '.o' for name in SPEC_O1_NAMES)
SPEC_O2 = SPEC_O1 + ('out/xnu-objects/assym.s',) + \
    tuple('out/xnu-objects/' + name + '.o' for name in SPEC_O2_OBJECTS) + \
    tuple('out/xnu-objects/' + name + '.elf.o' for name in SPEC_O2_ELF)
SPEC_COLD_BASE = ('cold', 'coldfault')
SPEC_COLD_PLATFORM = ('platform', 'platformempty')
SPEC_SAMPLES = ('missinghz', 'clock32', 'clock64', 'zerobus', 'widebus', 'badwidth')
SPEC_TIMER_CASES = ('irq', 'irqhold')
SPEC_QUEUE_CASES = ('irqqueue', 'irqcancel', 'irqrun')
SPEC_COLD_CONTEXT = (
    'ctxpair', 'ctxirq', 'ctxwaking', 'ctxfifo', 'ctxprio', 'ctxslice', 'ctxwake', 'ctxequal',
    'ctxevent', 'ctxone', 'ctxidle', 'ctxcancel', 'ctxlate', 'ctxtieevent', 'ctxtietimeout',
    'ctxpool', 'ctxpages', 'ctxheap', 'ctxvmstack', 'ctxresident', 'ctxreslow', 'ctxresstack',
    'ctxpmap', 'ctxpvalias', 'ctxpmapstack', 'ctxvmboot', 'ctxzone', 'ctxmap', 'ctxfault',
    'ctxhash', 'ctxrefault', 'ctxktask', 'ctxktaskvm', 'ctxkthread', 'ctxkthreadvm', 'ctxkreap',
    'ctxnative', 'ctxretry', 'ctxipc', 'ctxrights', 'ctxmsg', 'ctxfull', 'ctxshort', 'ctxdirect',
    'ctxrequeue', 'ctxsend', 'ctxsendshort', 'ctxrcvearly', 'ctxrcvlate', 'ctxrcvtiewin',
    'ctxrcvtielose', 'ctxsndearly', 'ctxsndlate', 'ctxsndtiewin', 'ctxsndtielose', 'ctxrcvearlyirq',
    'ctxrcvlateirq', 'ctxrcvtiewinirq', 'ctxrcvtieloseirq', 'ctxsndearlyirq', 'ctxsndlateirq',
    'ctxsndtiewinirq', 'ctxsndtieloseirq', 'ctxdualb', 'ctxdualc', 'ctxdualexpireb',
    'ctxdualexpirec', 'ctxdualnonheadb', 'ctxdualnonheadc', 'ctxchain', 'ctxchainrekey',
    'ctxchainleaf', 'ctxchainmid', 'ctxinvert', 'ctxinherit', 'ctxdrop', 'ctxrestore', 'ctxurgent',
    'ctxinvertirq', 'ctxinheritirq', 'ctxdropirq', 'ctxrestoreirq', 'ctxurgentirq')
SPEC_EARLY_BINS = tuple('out/virt/' + name + '.bin' for name in
                        ('virt', 'trap', 'split', 'high', 'ro', 'gap', 'xn', 'badargs'))
SPEC_EARLY_UPSTREAM = 'out/virt/upstream.bin'
SPEC_EARLY_XNU = 'out/virt/xnu.bin'
SPEC_EFI = 'out/c2q.efi'
SPEC_SMP_SIZES = (2, 4, 8)
SPEC_SMP_KINDS = ('smp', 'migrate', 'parallel', 'timeslice', 'stream', 'smpwait', 'interlock',
                  'rearm', 'hotplug')
SPEC_SMP_TARGETS = tuple('out/virt/%s%d.elf' % (kind, count)
                         for count in SPEC_SMP_SIZES for kind in SPEC_SMP_KINDS)
SPEC_ARMINIT_NAMES = ('arminit', 'arminitargs', 'arminitmap', 'arminitreloc', 'arminittree')
SPEC_ARMINIT_TARGETS = tuple('out/virt/' + name + '.elf' for name in SPEC_ARMINIT_NAMES)
SPEC_RATES = (62500000, 19200000)
SPEC_FAULTS = ('ro', 'gap', 'xn')
SPEC_DEFAULT_EFI = '/usr/share/qemu-efi-aarch64/QEMU_EFI.fd'
SPEC_FULL_RAW = {
    'sources': {'entry': True, 'source': 'vendored', 'xnu': False},
    'cold': {'context': True},
    'smp': {},
    'arminit': {},
    'early': {'mode': 'xnu'},
    'efi': {},
}
SPEC_REAL_OPTIONS = {
    'sources': {'entry': True, 'source': 'archive', 'xnu': False},
    'cold': {'context': True, 'identify': True, 'platform': True, 'queue': True, 'timer': True},
    'smp': {},
    'arminit': {},
    'early': {'mode': 'xnu'},
    'efi': {},
}
SPEC_OPTION_KEYS = {
    'sources': ('entry', 'source', 'xnu'),
    'cold': ('context', 'identify', 'platform', 'queue', 'timer'),
    'smp': (),
    'arminit': (),
    'early': ('mode',),
    'efi': (),
}


def spec_normalize(stage, options, promote=False):
    if promote:
        defaults = {'sources': {'entry': False, 'source': 'vendored', 'xnu': False},
                    'cold': {name: False for name in SPEC_OPTION_KEYS['cold']},
                    'smp': {}, 'arminit': {}, 'early': {'mode': 'none'}, 'efi': {}}
        options = dict(defaults[stage], **options)
    if stage == 'sources':
        return {'entry': bool(options['entry']), 'source': options['source'],
                'xnu': bool(options['xnu'])}
    if stage == 'cold':
        raw = {name: bool(options[name]) for name in SPEC_OPTION_KEYS['cold']}
        queue = raw['queue'] or raw['context']
        timer = raw['timer'] or queue
        identify = raw['identify'] or timer
        platform = raw['platform'] or identify
        return {'context': raw['context'], 'identify': identify, 'platform': platform,
                'queue': queue, 'timer': timer}
    if stage == 'early':
        return {'mode': options['mode']}
    return {}


def spec_outputs(stage, options):
    if stage == 'sources':
        outputs = [SPEC_ADT]
        if options['entry']:
            outputs += list(SPEC_O2)
        elif options['xnu']:
            outputs += list(SPEC_O1)
        return sorted(outputs)
    if stage == 'cold':
        names = list(SPEC_COLD_BASE)
        if options['platform']:
            names += SPEC_COLD_PLATFORM
        if options['identify']:
            names += SPEC_SAMPLES
        if options['timer']:
            names += SPEC_TIMER_CASES
        if options['queue']:
            names += SPEC_QUEUE_CASES
        if options['context']:
            names += SPEC_COLD_CONTEXT
        return sorted('out/virt/' + name + '.elf' for name in names)
    if stage == 'smp':
        return sorted(SPEC_SMP_TARGETS)
    if stage == 'arminit':
        return sorted(SPEC_ARMINIT_TARGETS)
    if stage == 'early':
        outputs = list(SPEC_EARLY_BINS)
        if options['mode'] in ('upstream', 'xnu'):
            outputs.append(SPEC_EARLY_UPSTREAM)
        if options['mode'] == 'xnu':
            outputs.append(SPEC_EARLY_XNU)
        return sorted(outputs)
    return [SPEC_EFI]


def spec_early_scan(root):
    base = Path(root) / 'early'
    if not base.is_dir():
        return []
    return sorted(path.relative_to(root).as_posix() for path in base.rglob('*')
                  if path.is_file() and path.suffix in SPEC_EARLY_SUFFIXES
                  and '__pycache__' not in path.relative_to(base).parts)


def spec_source_files(root):
    root = Path(root)
    names = set(SPEC_S_FILES)
    names.update(name for name in SPEC_S_OPTIONAL_FILES if (root / name).is_file())
    for folder in SPEC_S_DIRS + SPEC_S_OPTIONAL_DIRS:
        base = root / folder
        if base.is_dir():
            names.update(path.relative_to(root).as_posix()
                         for path in base.rglob('*') if path.is_file())
    return sorted(names)


def spec_inputs(root, stage, options):
    root = Path(root)
    if stage == 'sources':
        names = set(spec_source_files(root))
        names.update(name + '.py' for name in Q_MODULES)
        names.update(spec_early_scan(root))
        return sorted(names)
    early = set(spec_early_scan(root))
    if stage == 'cold':
        return sorted({name + '.py' for name in P_MODULES} | early | {SPEC_ADT} | set(SPEC_O2))
    if stage == 'smp':
        return sorted({name + '.py' for name in P_MODULES} | early | set(SPEC_O2))
    if stage == 'arminit':
        return sorted({name + '.py' for name in P_MODULES} | {'xnu_arminit.py'} | early |
                      {SPEC_ADT} | set(SPEC_O2))
    if stage == 'early':
        names = set(early)
        if options['mode'] in ('upstream', 'xnu'):
            names.add(SPEC_ADT)
        if options['mode'] == 'xnu':
            names.add('out/xnu-objects/bcopy.o')
            names.add('xnu_objects.py')
        return sorted(names)
    return sorted(('build.sh', 'probe.zig', 'early/fdt.c', 'early/fdt.h'))


def spec_cold_targets():
    names = (SPEC_COLD_BASE + SPEC_COLD_PLATFORM + SPEC_SAMPLES + SPEC_TIMER_CASES +
             SPEC_QUEUE_CASES + SPEC_COLD_CONTEXT)
    return sorted('out/virt/' + name + '.elf' for name in names)


def spec_target_stage(rel):
    if rel == SPEC_ADT or rel in SPEC_O2:
        return 'sources'
    if rel in spec_cold_targets():
        return 'cold'
    if rel in SPEC_SMP_TARGETS:
        return 'smp'
    if rel in SPEC_ARMINIT_TARGETS:
        return 'arminit'
    if rel in SPEC_EARLY_BINS or rel in (SPEC_EARLY_UPSTREAM, SPEC_EARLY_XNU):
        return 'early'
    if rel == SPEC_EFI:
        return 'efi'
    raise AssertionError('unknown target: ' + rel)


def spec_kind(stage, rel):
    if stage == 'sources':
        return 'adt' if rel == SPEC_ADT else 'object'
    if stage in ('cold', 'arminit'):
        return 'image-adt'
    if stage == 'early':
        return 'image-adt' if rel in (SPEC_EARLY_UPSTREAM, SPEC_EARLY_XNU) else 'image'
    return 'image'


def spec_complete_targets():
    targets = []
    for stage in ('sources', 'cold', 'smp', 'arminit', 'early', 'efi'):
        options = spec_normalize(stage, SPEC_FULL_RAW[stage], promote=True)
        targets.extend(spec_outputs(stage, options))
    return targets


SPEC_STAGES = ('sources', 'cold', 'smp', 'arminit', 'early', 'efi')
SPEC_STAGE_ORDER = {stage: index for index, stage in enumerate(SPEC_STAGES)}
SPEC_RUN_HEADER = 'Stale build products. QEMU was not started.'
SPEC_BUILD_HEADER = 'Stale build products. Build stopped.'
SPEC_REBUILD_HEADER = 'Rebuild in this order:'
SPEC_SMP_COMMAND = 'python3 -c "import xnu_smp; xnu_smp.build()"'
SPEC_ARMINIT_COMMAND = 'python3 -c "import xnu_arminit; xnu_arminit.build()"'


def spec_token(value):
    if isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,32}', value):
        return value
    return '<invalid>'


def spec_valid_path(name):
    """Spec B record key: canonical repository-relative POSIX path.

    Display restrictions are separate: text such as control characters is
    still a valid path and is only hidden when a diagnostic is assembled.
    """
    if not isinstance(name, str) or not name or '\\' in name or '\x00' in name:
        return False
    try:
        name.encode('utf-8')
    except UnicodeEncodeError:
        return False
    if name.startswith('/') or re.match(r'^[A-Za-z]:', name):
        return False
    parts = name.split('/')
    if any(part in ('', '.', '..') for part in parts):
        return False
    return '/'.join(parts) == name


def spec_file_state(path):
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        return 'missing', None
    except OSError:
        return 'unreadable', None
    return 'ok', hashlib.sha256(data).hexdigest()


def spec_stage_of_path(rel):
    if rel == SPEC_ADT or rel in SPEC_O2:
        return 'sources'
    if rel in spec_cold_targets():
        return 'cold'
    if rel in SPEC_SMP_TARGETS:
        return 'smp'
    if rel in SPEC_ARMINIT_TARGETS:
        return 'arminit'
    if rel in SPEC_EARLY_BINS or rel in (SPEC_EARLY_UPSTREAM, SPEC_EARLY_XNU):
        return 'early'
    if rel == SPEC_EFI:
        return 'efi'
    return None


def spec_record_options(stage, raw, stage_name, rel, problems):
    if not isinstance(raw, dict):
        problems.add((stage_name, rel, 'invalid value options'))
        return None
    expected = set(SPEC_OPTION_KEYS[stage])
    keys = set(raw)
    if expected - keys:
        problems.add((stage_name, rel, 'missing key options'))
        return None
    if keys - expected:
        problems.add((stage_name, rel, 'unexpected key options'))
        return None
    if stage == 'sources':
        if type(raw['entry']) is not bool or type(raw['xnu']) is not bool:
            problems.add((stage_name, rel, 'invalid value options'))
            return None
        source = raw['source']
        if not isinstance(source, str) or source not in ('archive', 'vendored'):
            problems.add((stage_name, rel, 'invalid value options'))
            return None
        return {'entry': raw['entry'], 'source': source, 'xnu': raw['xnu']}
    if stage == 'cold':
        raw_bools = {name: raw[name] for name in SPEC_OPTION_KEYS['cold']}
        if any(type(value) is not bool for value in raw_bools.values()):
            problems.add((stage_name, rel, 'invalid value options'))
            return None
        normalized = spec_normalize('cold', raw_bools, promote=True)
        if normalized != raw_bools:
            problems.add((stage_name, rel, 'invalid value options'))
            return None
        return normalized
    if stage == 'early':
        mode = raw['mode']
        if not isinstance(mode, str) or mode not in ('none', 'upstream', 'xnu'):
            problems.add((stage_name, rel, 'invalid value options'))
            return None
        return {'mode': mode}
    return {}


def spec_valid_mapping(mapping, field, stage_name, rel, problems):
    if not isinstance(mapping, dict):
        problems.add((stage_name, rel, 'invalid value ' + field))
        return False
    for key, value in mapping.items():
        if not spec_valid_path(key) or not isinstance(value, str) or \
                re.fullmatch(r'[0-9a-f]{64}', value) is None:
            problems.add((stage_name, rel, 'invalid value ' + field))
            return False
    return True


def spec_load_record(root, stage, problems):
    rel = 'out/manifest/%s.json' % stage
    path = Path(root) / rel
    try:
        raw = path.read_text()
    except FileNotFoundError:
        problems.add((stage, rel, 'missing'))
        return None
    except OSError:
        problems.add((stage, rel, 'unreadable'))
        return None
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        problems.add((stage, rel, 'invalid manifest'))
        return None
    if not isinstance(data, dict):
        problems.add((stage, rel, 'invalid manifest'))
        return None
    expected = {'schema_version', 'stage', 'options', 'inputs', 'outputs'}
    bad = False
    for key in sorted(expected - set(data)):
        problems.add((stage, rel, 'missing key ' + key))
        bad = True
    for key in sorted(set(data) - expected):
        problems.add((stage, rel, 'unexpected key ' + spec_token(key)))
        bad = True
    if bad:
        return None
    version = data['schema_version']
    if type(version) is not int:
        problems.add((stage, rel, 'invalid value schema_version'))
        return None
    if version != 1:
        problems.add((stage, rel, 'unsupported schema (expected 1, found %d)' % version))
        return None
    name = data['stage']
    if not isinstance(name, str):
        problems.add((stage, rel, 'invalid value stage'))
        return None
    if name != stage:
        problems.add((stage, rel, 'stage mismatch (expected %s, found %s)' %
                      (stage, spec_token(name))))
        return None
    options = spec_record_options(stage, data['options'], stage, rel, problems)
    if options is None:
        return None
    inputs, outputs = data['inputs'], data['outputs']
    if not spec_valid_mapping(inputs, 'inputs', stage, rel, problems):
        return None
    if not spec_valid_mapping(outputs, 'outputs', stage, rel, problems):
        return None
    want_in = set(spec_inputs(root, stage, options))
    want_out = set(spec_outputs(stage, options))
    got_in, got_out = set(inputs), set(outputs)
    bad = False
    if want_in - got_in:
        problems.add((stage, rel, 'missing key inputs'))
        bad = True
    if got_in - want_in:
        problems.add((stage, rel, 'unexpected key inputs'))
        bad = True
    if want_out - got_out:
        problems.add((stage, rel, 'missing key outputs'))
        bad = True
    if got_out - want_out:
        problems.add((stage, rel, 'unexpected key outputs'))
        bad = True
    if bad:
        return None
    return {'options': dict(options), 'inputs': dict(inputs), 'outputs': dict(outputs)}


def spec_sources_satisfies(options, flag):
    if flag == '--entry':
        return options['entry']
    return options['entry'] or options['xnu']


def spec_sources_found(options):
    if options['entry']:
        return '--entry'
    if options['xnu']:
        return '--xnu'
    return 'none'


def spec_required_sources_flag(target):
    stage = spec_target_stage(target)
    if stage in ('cold', 'smp', 'arminit'):
        return '--entry'
    if stage == 'early':
        return '--xnu' if target == SPEC_EARLY_XNU else None
    if stage == 'sources':
        if target in SPEC_O1:
            return '--xnu'
        if target in SPEC_O2:
            return '--entry'
    return None


def spec_cold_level(options):
    if options['context']:
        return 5, '--context'
    if options['queue']:
        return 4, '--queue'
    if options['timer']:
        return 3, '--timer'
    if options['identify']:
        return 2, '--identify'
    if options['platform']:
        return 1, '--platform'
    return 0, 'none'


def spec_required_cold_level(target):
    name = target[len('out/virt/'):-len('.elf')]
    if name in SPEC_COLD_CONTEXT:
        return 5, '--context'
    if name in SPEC_QUEUE_CASES:
        return 4, '--queue'
    if name in SPEC_TIMER_CASES:
        return 3, '--timer'
    if name in SPEC_SAMPLES:
        return 2, '--identify'
    if name in SPEC_COLD_PLATFORM:
        return 1, '--platform'
    return 0, 'none'


def spec_check_capability(stage, options, targets, problems):
    if stage == 'cold':
        have, found = spec_cold_level(options)
        for target in targets:
            need, flag = spec_required_cold_level(target)
            if need > have:
                problems.add((stage, target, 'requires %s (found %s)' % (flag, found)))
    elif stage == 'early':
        have, found = {'none': (0, 'none'), 'upstream': (1, '--upstream'),
                       'xnu': (2, '--xnu')}[options['mode']]
        for target in targets:
            if target == SPEC_EARLY_XNU and have < 2:
                problems.add((stage, target, 'requires --xnu (found %s)' % found))
            elif target == SPEC_EARLY_UPSTREAM and have < 1:
                problems.add((stage, target, 'requires --upstream (found %s)' % found))


def spec_check_sources(root, selection, needed_outputs, problems):
    state = {'usable': False, 'output_bad': set(), 'inputs_stale': False, 'capability': False}
    record = spec_load_record(root, 'sources', problems)
    if record is None:
        return state
    state['usable'] = True
    options = record['options']
    for target in selection:
        flag = spec_required_sources_flag(target)
        if flag is None:
            continue
        if not spec_sources_satisfies(options, flag):
            problems.add((spec_target_stage(target), target, 'requires %s (found %s)' %
                          (flag, spec_sources_found(options))))
            state['capability'] = True
    for rel in sorted(record['inputs']):
        status, digest = spec_file_state(Path(root) / rel)
        if status == 'missing':
            problems.add(('sources', rel, 'missing'))
            state['inputs_stale'] = True
        elif status == 'unreadable':
            problems.add(('sources', rel, 'unreadable'))
            state['inputs_stale'] = True
        elif digest != record['inputs'][rel]:
            problems.add(('sources', rel, 'changed (recorded %s, found %s)' %
                          (record['inputs'][rel][:12], digest[:12])))
            state['inputs_stale'] = True
    for rel in sorted(needed_outputs):
        if rel not in record['outputs']:
            continue
        status, digest = spec_file_state(Path(root) / rel)
        if status == 'missing':
            problems.add(('sources', rel, 'missing'))
            state['output_bad'].add(rel)
        elif status == 'unreadable':
            problems.add(('sources', rel, 'unreadable'))
            state['output_bad'].add(rel)
        elif digest != record['outputs'][rel]:
            problems.add(('sources', rel, 'changed (recorded %s, found %s)' %
                          (record['outputs'][rel][:12], digest[:12])))
            state['output_bad'].add(rel)
    return state


def spec_deps(root, target):
    stage = spec_target_stage(target)
    if stage == 'early':
        mode = 'xnu' if target == SPEC_EARLY_XNU else \
            'upstream' if target == SPEC_EARLY_UPSTREAM else 'none'
        return set(spec_inputs(root, 'early', {'mode': mode}))
    if stage == 'sources':
        return set(spec_inputs(root, 'sources', SPEC_FULL_RAW['sources']))
    return set(spec_inputs(root, stage, {}))


def spec_with_source_dependents(flags, selection):
    if 'sources' in flags:
        for target in selection:
            stage = spec_target_stage(target)
            if stage in ('cold', 'smp', 'arminit'):
                flags.add(stage)
            elif stage == 'early' and target in (SPEC_EARLY_UPSTREAM, SPEC_EARLY_XNU):
                flags.add('early')
    return flags


def spec_commands(flags, selection):
    commands = []
    cold_context = False
    if 'sources' in flags:
        entry_only = set(SPEC_O2) - set(SPEC_O1)
        if any(target in spec_cold_targets() or target in SPEC_SMP_TARGETS or
               target in SPEC_ARMINIT_TARGETS or target in entry_only for target in selection):
            commands.append('python3 diagnostic_sources.py --entry')
        elif any(target == SPEC_EARLY_XNU or target in SPEC_O1 for target in selection):
            commands.append('python3 diagnostic_sources.py --xnu')
        else:
            commands.append('python3 diagnostic_sources.py')
    if 'cold' in flags:
        names = {target[len('out/virt/'):-len('.elf')] for target in selection
                 if target in spec_cold_targets()}
        if names & set(SPEC_COLD_CONTEXT):
            command = 'python3 xnu_cold.py --context'
        elif names & set(SPEC_QUEUE_CASES):
            command = 'python3 xnu_cold.py --queue'
        elif names & set(SPEC_TIMER_CASES):
            command = 'python3 xnu_cold.py --timer'
        elif names & set(SPEC_SAMPLES):
            command = 'python3 xnu_cold.py --identify'
        elif names & set(SPEC_COLD_PLATFORM):
            command = 'python3 xnu_cold.py --platform'
        else:
            command = 'python3 xnu_cold.py'
        cold_context = command.endswith('--context')
        commands.append(command)
    if 'smp' in flags and not cold_context:
        commands.append(SPEC_SMP_COMMAND)
    if 'arminit' in flags:
        commands.append(SPEC_ARMINIT_COMMAND)
    if 'early' in flags:
        if SPEC_EARLY_XNU in selection:
            commands.append('sh early/build.sh --xnu')
        elif SPEC_EARLY_UPSTREAM in selection:
            commands.append('sh early/build.sh --upstream')
        else:
            commands.append('sh early/build.sh')
    if 'efi' in flags:
        commands.append('sh build.sh')
    return commands


def spec_expected_refusal(root, selection):
    """Expected complete diagnostic for one selection, derived from the spec."""
    root = Path(root)
    selection = list(selection)
    problems = set()
    by_stage = {stage: [] for stage in SPEC_STAGES}
    for target in selection:
        by_stage[spec_target_stage(target)].append(target)
    deps = {target: spec_deps(root, target) for target in selection}
    source_needed = set()
    for target in selection:
        for path in deps[target]:
            if spec_stage_of_path(path) == 'sources':
                source_needed.add(path)
    source_needed.update(by_stage['sources'])
    sources_required = bool(by_stage['sources'] or source_needed)
    state = {'usable': False, 'output_bad': set(), 'inputs_stale': False, 'capability': False}
    if sources_required:
        state = spec_check_sources(root, selection, source_needed, problems)
    for stage in SPEC_STAGES:
        if stage == 'sources':
            continue
        targets = by_stage[stage]
        if not targets:
            continue
        record = spec_load_record(root, stage, problems)
        stage_deps = set()
        for target in targets:
            stage_deps |= deps[target]
        source_deps = sorted(path for path in stage_deps
                             if spec_stage_of_path(path) == 'sources')
        if record is None:
            if sources_required and (not state['usable'] or state['inputs_stale'] or
                                     any(path in state['output_bad'] for path in source_deps)):
                for path in source_deps:
                    problems.add((stage, path, 'depends on stale sources'))
            continue
        spec_check_capability(stage, record['options'], targets, problems)
        for target in targets:
            if target not in record['outputs']:
                continue
            status, digest = spec_file_state(root / target)
            if status == 'missing':
                problems.add((stage, target, 'missing'))
            elif status == 'unreadable':
                problems.add((stage, target, 'unreadable'))
            elif digest != record['outputs'][target]:
                problems.add((stage, target, 'changed (recorded %s, found %s)' % (
                    record['outputs'][target][:12], digest[:12])))
        for path in sorted(stage_deps & set(record['inputs'])):
            status, digest = spec_file_state(root / path)
            if status == 'missing':
                problems.add((stage, path, 'missing'))
            elif status == 'unreadable':
                problems.add((stage, path, 'unreadable'))
            elif digest != record['inputs'][path]:
                problems.add((stage, path, 'changed (recorded %s, found %s)' % (
                    record['inputs'][path][:12], digest[:12])))
        if sources_required:
            for path in source_deps:
                if state['usable'] and not state['inputs_stale'] and \
                        path not in state['output_bad']:
                    continue
                if not any(item[0] == stage and item[1] == path for item in problems):
                    problems.add((stage, path, 'depends on stale sources'))
    if not problems:
        return None
    flags = {stage for stage, _path, _reason in problems}
    if sources_required and state['capability']:
        flags.add('sources')
    spec_with_source_dependents(flags, selection)
    ordered = sorted(problems, key=lambda item: (SPEC_STAGE_ORDER[item[0]], item[1], item[2]))
    lines = [SPEC_RUN_HEADER]
    lines.extend('  %s: %s %s' % item for item in ordered)
    lines.append(SPEC_REBUILD_HEADER)
    lines.extend('  ' + command for command in spec_commands(flags, selection))
    return '\n'.join(lines)


_TEMPLATE = None


def template():
    """Shared minimal repository copy with every manifest input present."""
    global _TEMPLATE
    if _TEMPLATE is None:
        root = Path(tempfile.mkdtemp(prefix='bm-template-'))
        atexit.register(shutil.rmtree, root, True)
        shutil.copyfile(MANIFEST_SOURCE, root / 'build_manifest.py')
        names = ('diagnostic-sources.json', 'xnu-source.json', 'board.toml',
                 'rev07c-candidate.json', 'rev07c-core.json', 'configs/c2q_diag_defconfig',
                 'probe.zig', 'build.sh')
        for rel in names:
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO / rel, target)
        for rel in ('dts', 'patches', 'early'):
            shutil.copytree(REPO / rel, root / rel)
        for name in Q_MODULES + HOST_ONLY + ('xnu_arminit',):
            shutil.copyfile(REPO / (name + '.py'), root / (name + '.py'))
        _TEMPLATE = root
    return _TEMPLATE


def load_manifest(root):
    path = Path(root) / 'build_manifest.py'
    key = hashlib.sha256(str(Path(root).resolve()).encode()).hexdigest()[:10]
    spec = importlib.util.spec_from_file_location('manifest_under_test_' + key, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    return digest(Path(path).read_bytes())


def problem_lines(exc):
    lines = str(exc).splitlines()
    body = lines[1:lines.index('Rebuild in this order:')]
    assert all(line.startswith('  ') for line in body), lines
    return [line[2:] for line in body]


def command_lines(exc):
    lines = str(exc).splitlines()
    return [line[2:] for line in lines[lines.index('Rebuild in this order:') + 1:]]


class ManifestTestCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='bm-case-')).resolve()
        self.addCleanup(shutil.rmtree, self.root, True)
        shutil.copytree(template(), self.root, dirs_exist_ok=True)
        self.bm = load_manifest(self.root)

    def path(self, rel):
        return self.root / rel

    def touch(self, rel, data=b'x'):
        target = self.root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target

    def record_path(self, stage):
        return self.root / 'out/manifest' / (stage + '.json')

    def read_record(self, stage):
        return json.loads(self.record_path(stage).read_text())

    def write_record(self, stage, record):
        target = self.record_path(stage)
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(record, str):
            target.write_text(record)
        else:
            target.write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')

    def fill_outputs(self, stage, options):
        outputs = spec_outputs(stage, options)
        for index, rel in enumerate(outputs):
            data = ('manifest-fixture %s %s %d\n' % (stage, rel, index)).encode()
            self.touch(rel, data)
        return outputs

    def finish(self, stage, outputs):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.bm.finish(stage, outputs)
        return buffer.getvalue()

    def begin(self, stage, options):
        return self.bm.begin(stage, options)

    def build_all(self, sources=None, cold=None, early=None):
        raw = {
            'sources': sources or {'entry': True, 'source': 'vendored', 'xnu': False},
            'cold': cold or {'context': True},
            'smp': {},
            'arminit': {},
            'early': early or {'mode': 'xnu'},
            'efi': {},
        }
        built = {}
        for stage in SPEC_STAGES:
            options = spec_normalize(stage, raw[stage], promote=True)
            self.begin(stage, raw[stage])
            outputs = self.fill_outputs(stage, options)
            built[stage] = (options, outputs, self.finish(stage, outputs))
        return built

    def all_targets(self, built):
        targets = []
        for stage in SPEC_STAGES:
            targets.extend(built[stage][1])
        return targets

    def catch(self, targets):
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.require(targets)
        return caught.exception

    def assert_rejected(self, targets, lines, commands):
        exc = self.catch(targets)
        message = str(exc)
        self.assertTrue(message.startswith(SPEC_RUN_HEADER + '\n'), message)
        found = problem_lines(exc)
        for line in lines:
            self.assertIn(line, found)
        self.assertEqual(command_lines(exc), list(commands))
        self.assertEqual(len(found), len(set(found)))
        return exc

    def run_cli(self, root, *argv, env=None, timeout=None):
        merged = dict(os.environ)
        if env:
            merged.update(env)
        return subprocess.run([sys.executable, str(root / 'build_manifest.py'), *argv],
                              cwd=root, env=merged, capture_output=True, text=True,
                              timeout=timeout)

    def fresh_records(self):
        """Independent copy of the shared read-only five-stage fixture."""
        root = Path(tempfile.mkdtemp(prefix='bm-fresh-')).resolve()
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copytree(records_template(), root, dirs_exist_ok=True)
        return root, load_manifest(root)


class ManifestInterface(ManifestTestCase):
    def test_require_is_read_only_and_path_free(self):
        built = self.build_all()
        targets = self.all_targets(built)
        self.assertEqual(len(targets), 191)
        before = {rel: (self.path(rel).stat().st_mtime_ns, file_digest(self.path(rel)))
                  for rel in targets}
        listing = sorted(str(item.relative_to(self.root)) for item in self.root.rglob('*'))
        for rel in targets[:12]:
            stamp = self.path(rel).stat().st_mtime_ns
            os.utime(self.path(rel), ns=(stamp + 1000000000, stamp + 1000000000))
        buffer_out, buffer_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buffer_out), contextlib.redirect_stderr(buffer_err):
            mapping = self.bm.require(targets)
        self.assertEqual(buffer_out.getvalue(), '')
        self.assertEqual(buffer_err.getvalue(), '')
        self.assertEqual(list(mapping), targets)
        for rel in targets:
            self.assertTrue(mapping[rel].is_absolute())
            self.assertEqual(mapping[rel], self.root / rel)
            self.assertTrue(mapping[rel].is_file())
        after_listing = sorted(str(item.relative_to(self.root)) for item in self.root.rglob('*'))
        self.assertEqual(listing, after_listing)
        for rel in targets:
            # Content and existence unchanged; mtime is not consulted.
            self.assertEqual(file_digest(self.path(rel)), before[rel][1])
        for stage in SPEC_STAGES:
            text = self.record_path(stage).read_text()
            self.assertNotIn(str(self.root), text)
            record = json.loads(text)
            self.assertEqual(set(record), {'schema_version', 'stage', 'options', 'inputs', 'outputs'})
            self.assertEqual(record['schema_version'], self.bm.SCHEMA_VERSION)
            self.assertEqual(record['stage'], stage)
            for field in ('inputs', 'outputs'):
                for key, value in record[field].items():
                    self.assertFalse(os.path.isabs(key))
                    self.assertNotIn('\\', key)
                    self.assertNotIn('..', key.split('/'))
                    self.assertRegex(value, r'^[0-9a-f]{64}$')

    def test_require_survives_copy_without_git(self):
        built = self.build_all()
        targets = self.all_targets(built)
        self.assertFalse((self.root / '.git').exists())
        copy = Path(tempfile.mkdtemp(prefix='bm-copy-')).resolve()
        self.addCleanup(shutil.rmtree, copy, True)
        shutil.copytree(self.root, copy, dirs_exist_ok=True)
        for rel in targets:
            os.utime(copy / rel, ns=(123456789, 123456789))
        module = load_manifest(copy)
        mapping = module.require(targets)
        self.assertEqual(mapping['out/integration/mock.adt'], copy / 'out/integration/mock.adt')
        self.assertEqual(len(mapping), 191)

    def test_errors_have_no_absolute_path_or_duplicate_lines(self):
        built = self.build_all()
        self.touch('out/integration/mock.adt', b'changed')
        exc = self.catch(self.all_targets(built))
        message = str(exc)
        self.assertNotIn(str(self.root), message)
        self.assertNotIn(str(REPO), message)
        self.assertTrue(all(not os.path.isabs(line) for line in message.splitlines()))
        self.assertEqual(len(problem_lines(exc)), len(set(problem_lines(exc))))
        self.assertRegex(message, r'changed \(recorded [0-9a-f]{12}, found [0-9a-f]{12}\)')

    def test_require_outputs_are_used_as_paths(self):
        built = self.build_all()
        mapping = self.bm.require(['out/virt/cold.elf', 'out/c2q.efi'])
        self.assertEqual(set(mapping), {'out/virt/cold.elf', 'out/c2q.efi'})
        self.assertEqual(mapping['out/virt/cold.elf'], self.root / 'out/virt/cold.elf')
        self.assertEqual(mapping['out/c2q.efi'], self.root / 'out/c2q.efi')
        with self.assertRaises(ValueError):
            self.bm.require(['out/virt/unknown.bin'])
        with self.assertRaises(ValueError):
            self.bm.require(['../outside.bin'])

    def test_input_tables_cover_closures_and_suffixes(self):
        root = REPO
        self.assertEqual(tuple(self.bm.P_MODULES), tuple(P_MODULES))
        self.assertEqual(tuple(self.bm.Q_MODULES), tuple(Q_MODULES))
        self.assertEqual(tuple(self.bm.HOST_ONLY_MODULES), tuple(HOST_ONLY))
        self.assertEqual(tuple(self.bm.EXCLUDED_MODULES), tuple(HOST_ONLY) + ('build_manifest',))
        self.assertEqual(tuple(self.bm.EARLY_SUFFIXES), SPEC_EARLY_SUFFIXES)
        self.assertEqual(set(Q_MODULES) - set(P_MODULES),
                         {'build_board', 'core_topology', 'diagnostic_sources',
                          'upstream_check', 'verify_rev07c'})
        repo_files = {path.stem for path in root.glob('*.py')
                      if not path.stem.startswith('test_')}
        self.assertTrue(set(Q_MODULES) <= repo_files)
        self.assertTrue(set(HOST_ONLY) <= repo_files)
        closures = {name: ast_closure(root, name) for name in
                    ('upstream_check', 'xnu_cold', 'xnu_smp')}
        excluded = set(HOST_ONLY) | {'build_manifest'}
        self.assertEqual(closures['upstream_check'] - excluded, set(Q_MODULES))
        self.assertEqual(closures['xnu_cold'] - excluded, set(P_MODULES))
        self.assertEqual(closures['xnu_smp'] - excluded, set(P_MODULES))
        for name, closure in closures.items():
            self.assertTrue(set(HOST_ONLY) <= closure, name)
        for root_module in ('upstream_check', 'xnu_cold'):
            self.assertFalse(ast_closure(root, root_module, stop={'xnu_smp'}) & set(HOST_ONLY))
        self.assertFalse(ast_closure(root, 'xnu_smp', stop={'xnu_smp'}) & set(HOST_ONLY))
        tree = ast.parse((root / 'xnu_smp.py').read_text())
        build = next(node for node in tree.body
                     if isinstance(node, ast.FunctionDef) and node.name == 'build')
        used = {node.id for node in ast.walk(build) if isinstance(node, ast.Name)}
        used.update(node.attr for node in ast.walk(build) if isinstance(node, ast.Attribute))
        self.assertFalse(used & set(HOST_ONLY))
        self.assertIn('begin', used)
        self.assertIn('finish', used)
        scanned = []
        for path in (root / 'early').rglob('*'):
            if path.is_dir() or '__pycache__' in path.parts or path.suffix == '.pyc':
                continue
            self.assertIn(path.suffix, SPEC_EARLY_SUFFIXES, path.name)
            scanned.append(path.relative_to(root).as_posix())
        self.assertEqual(sorted(scanned), sorted('early/' + name for name in EARLY_NAMES))
        self.assertEqual(sorted(self.bm.early_files(root)), sorted(scanned))
        self.assertEqual(len(EARLY_NAMES), 97)
        for target in (root, self.root):
            self.assertEqual(self.bm.source_files(target), spec_source_files(target))
        for stage, options in (
                ('sources', {'entry': True, 'source': 'vendored', 'xnu': False}),
                ('sources', {'entry': False, 'source': 'archive', 'xnu': True}),
                ('cold', spec_normalize('cold', {'context': True}, promote=True)),
                ('cold', spec_normalize('cold', {}, promote=True)),
                ('smp', {}),
                ('arminit', {}),
                ('early', {'mode': 'none'}),
                ('early', {'mode': 'xnu'}),
                ('efi', {})):
            with self.subTest(stage=stage, options=options):
                self.assertEqual(self.bm.expected_inputs(stage, options, self.root),
                                 spec_inputs(self.root, stage, options))
                self.assertEqual(self.bm.expected_inputs(stage, options, REPO),
                                 spec_inputs(REPO, stage, options))

    def test_single_operation_reuses_scans_and_digests(self):
        self.build_all()
        targets = complete_targets(self.bm)
        bm = self.bm
        counts = {'scans': {}, 'hash': {}}
        original_scandir = os.scandir
        original_hash = bm._hash_path

        def scandir(path='.'):
            try:
                candidate = Path(path)
            except TypeError:
                candidate = None
            if candidate is not None and candidate.parent == bm.ROOT and \
                    candidate.name in ('early', 'dts', 'patches'):
                counts['scans'][candidate.name] = counts['scans'].get(candidate.name, 0) + 1
            return original_scandir(path)

        def hash_path(path):
            key = path.relative_to(self.root).as_posix()
            counts['hash'][key] = counts['hash'].get(key, 0) + 1
            return original_hash(path)

        self.bm.os.scandir = scandir
        self.addCleanup(setattr, self.bm.os, 'scandir', original_scandir)
        bm._hash_path = hash_path
        try:
            bm.require(targets)
            self.assertEqual(counts['scans'], {'early': 1, 'dts': 1, 'patches': 1})
            self.assertTrue(counts['hash'])
            self.assertTrue(all(value == 1 for value in counts['hash'].values()))
            self.assertIn('out/integration/mock.adt', counts['hash'])
            # A later operation reads files again rather than reusing stale digests.
            bm.require(['out/virt/cold.elf'])
            self.assertEqual(counts['scans'], {'early': 2, 'dts': 2, 'patches': 2})
            self.assertEqual(counts['hash']['out/integration/mock.adt'], 2)
            # begin and finish are separate operations; each scans and hashes once.
            counts['scans'].clear()
            counts['hash'].clear()
            bm.begin('cold', {'context': True})
            self.assertEqual(counts['scans'], {'early': 1, 'dts': 1, 'patches': 1})
            self.assertTrue(all(value == 1 for value in counts['hash'].values()))
            counts['scans'].clear()
            counts['hash'].clear()
            outputs = spec_outputs('cold', spec_normalize('cold', {'context': True},
                                                          promote=True))
            with contextlib.redirect_stdout(io.StringIO()):
                bm.finish('cold', outputs)
            self.assertEqual(counts['scans'], {'early': 1, 'dts': 1, 'patches': 1})
            self.assertTrue(all(value == 1 for value in counts['hash'].values()))
            self.assertIn('out/integration/mock.adt', counts['hash'])
        finally:
            bm._hash_path = original_hash
            self.bm.os.scandir = original_scandir

    def test_option_normalization_matches_spec(self):
        bm = self.bm
        for stage in SPEC_STAGES:
            defaults = {'sources': {'entry': False, 'source': 'vendored', 'xnu': False},
                        'cold': {name: False for name in SPEC_OPTION_KEYS['cold']},
                        'smp': {}, 'arminit': {}, 'early': {'mode': 'none'}, 'efi': {}}
            self.assertEqual(bm.normalize_options(stage, defaults[stage], promote=True),
                             spec_normalize(stage, defaults[stage], promote=True))
        for mask in range(32):
            raw = {name: bool(mask >> index & 1)
                   for index, name in enumerate(SPEC_OPTION_KEYS['cold'])}
            self.assertEqual(bm.normalize_options('cold', raw, promote=True),
                             spec_normalize('cold', raw, promote=True))
            canonical = spec_normalize('cold', raw, promote=True)
            self.assertEqual(bm.normalize_options('cold', canonical), canonical)
            if canonical != raw:
                with self.assertRaises(ValueError):
                    bm.normalize_options('cold', raw)
        for raw in ({'entry': False, 'source': 'vendored', 'xnu': False},
                    {'entry': True, 'source': 'archive', 'xnu': False},
                    {'entry': False, 'source': 'archive', 'xnu': True}):
            self.assertEqual(bm.normalize_options('sources', raw), raw)
        for mode in ('none', 'upstream', 'xnu'):
            self.assertEqual(bm.normalize_options('early', {'mode': mode}), {'mode': mode})
        self.assertEqual(bm.normalize_options('smp', {}), {})
        self.assertEqual(bm.normalize_options('arminit', {}), {})
        self.assertEqual(bm.normalize_options('efi', {}), {})
        bad_cases = [
            ('unknown', {}, True),
            ('sources', {'entry': False, 'source': 'vendored'}, False),
            ('sources', {'entry': False, 'source': 'vendored', 'xnu': False, 'extra': 1}, True),
            ('sources', {'entry': 1, 'source': 'vendored', 'xnu': False}, True),
            ('sources', {'entry': False, 'source': 'manual', 'xnu': False}, True),
            ('cold', {'context': 1}, True),
            ('cold', {'context': True, 'extra': False}, True),
            ('early', {'mode': 'other'}, True),
            ('early', {}, False),
            ('smp', {'mode': 'none'}, True),
            ('arminit', {'mode': 'none'}, True),
            ('efi', {'entry': True}, True),
        ]
        for stage, options, promote in bad_cases:
            with self.subTest(stage=stage, options=options, promote=promote):
                with self.assertRaises(ValueError):
                    bm.normalize_options(stage, options, promote=promote)

    def test_dynamic_early_and_optional_inputs(self):
        root = self.root
        self.touch('early/extra.cc', b'ignored suffix')
        built = self.build_all()
        record = self.read_record('sources')
        self.assertNotIn('early/extra.cc', record['inputs'])
        options = spec_normalize('sources', {'entry': True, 'source': 'vendored', 'xnu': False},
                                 promote=True)
        self.assertEqual(sorted(record['inputs']), spec_inputs(root, 'sources', options))
        self.assertTrue(self.bm.require(['out/integration/mock.adt']))
        # Adding an optional input invalidates records written before it existed.
        self.touch('feeds.toml', b'optional feed')
        exc = self.catch(['out/integration/mock.adt'])
        self.assertIn('sources: out/manifest/sources.json missing key inputs', problem_lines(exc))
        # A record built with the optional file includes it and rejects its removal.
        self.build_all()
        self.assertIn('feeds.toml', self.read_record('sources')['inputs'])
        self.assertEqual(sorted(self.read_record('sources')['inputs']),
                         spec_inputs(root, 'sources', options))
        self.assertTrue(self.bm.require(['out/integration/mock.adt']))
        (root / 'feeds.toml').unlink()
        exc = self.catch(['out/integration/mock.adt'])
        self.assertIn('sources: out/manifest/sources.json unexpected key inputs',
                      problem_lines(exc))
        self.touch('drivers/extra.c', b'driver')
        self.touch('kits/extra.txt', b'kit')
        self.build_all()
        record = self.read_record('sources')
        self.assertIn('drivers/extra.c', record['inputs'])
        self.assertIn('kits/extra.txt', record['inputs'])
        self.assertEqual(sorted(record['inputs']), spec_inputs(root, 'sources', options))
        # Adding or removing an early/ source changes the expected key set.
        self.touch('early/new_source.c', b'new source')
        exc = self.catch(['out/integration/mock.adt'])
        self.assertIn('sources: out/manifest/sources.json missing key inputs', problem_lines(exc))
        self.build_all()
        self.assertIn('early/new_source.c', self.read_record('sources')['inputs'])
        self.assertEqual(sorted(self.read_record('sources')['inputs']),
                         spec_inputs(root, 'sources', options))
        (root / 'early/new_source.c').unlink()
        exc = self.catch(['out/integration/mock.adt'])
        self.assertIn('sources: out/manifest/sources.json unexpected key inputs',
                      problem_lines(exc))

    def test_early_scan_uses_paths_relative_to_the_repository(self):
        base = Path(tempfile.mkdtemp(prefix='bm-cache-')).resolve()
        self.addCleanup(shutil.rmtree, base, True)
        root = base / '__pycache__' / 'src'
        root.mkdir(parents=True)
        shutil.copytree(template(), root, dirs_exist_ok=True)
        self.touch_in(root, 'early/__pycache__/cached.c', b'cache')
        self.touch_in(root, 'early/nested/__pycache__/cached.c', b'cache')
        module = load_manifest(root)
        self.assertEqual(len(module.early_files(root)), 97)
        self.assertNotIn('early/__pycache__/cached.c', module.early_files(root))
        self.assertNotIn('early/nested/__pycache__/cached.c', module.early_files(root))
        options = {'entry': True, 'source': 'vendored', 'xnu': False}
        self.assertEqual(module.expected_inputs('sources', options, root),
                         spec_inputs(root, 'sources', options))
        self.assertEqual(module.source_files(root), spec_source_files(root))
        bm, built = make_records(root)
        self.assertNotIn('early/__pycache__/cached.c',
                         json.loads((root / 'out/manifest/sources.json').read_text())['inputs'])
        targets = []
        for stage in SPEC_STAGES:
            targets.extend(built[stage][1])
        self.assertEqual(len(targets), 191)
        self.assertEqual(len(bm.require(targets)), 191)
        early_input = root / 'early/virt.c'
        early_input.write_bytes(early_input.read_bytes() + b'\n// changed\n')
        exc = catch_stale(bm, targets)
        lines = problem_lines(exc)
        stages = {line.split(':', 1)[0] for line in lines}
        self.assertEqual(stages, {'sources', 'cold', 'smp', 'arminit', 'early'})
        for stage in ('sources', 'cold', 'smp', 'arminit', 'early'):
            self.assertTrue(any(line.startswith(stage + ': early/virt.c changed (recorded ')
                                for line in lines), (stage, lines))
        self.assertTrue(str(exc).startswith(SPEC_RUN_HEADER))
        self.assertNotIn(str(root), str(exc))

    @staticmethod
    def touch_in(root, rel, data):
        target = Path(root) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target


def ast_closure(root, name, stop=()):
    """Repository-local modules imported by name, including function-level imports."""
    repo = {path.stem: path for path in root.glob('*.py')}
    seen = set()
    stack = [name]
    while stack:
        current = stack.pop()
        if current in seen or current in stop or current not in repo:
            continue
        seen.add(current)
        tree = ast.parse(repo[current].read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                stack.extend(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                stack.append(node.module.split('.')[0])
    return seen


class ManifestStructure(ManifestTestCase):
    def test_expected_output_key_sets(self):
        bm = self.bm
        self.assertEqual(tuple(bm.O1), tuple(SPEC_O1))
        self.assertEqual(tuple(bm.O2), tuple(SPEC_O2))
        self.assertEqual(tuple(bm.O2_ELF), tuple(SPEC_O2_ELF))
        self.assertEqual(tuple('out/xnu-objects/' + name + '.elf.o' for name in bm.O2_ELF),
                         tuple('out/xnu-objects/' + name + '.elf.o' for name in SPEC_O2_ELF))
        self.assertEqual(len(bm.O1), 11)
        self.assertEqual(len(bm.O2), 49)
        self.assertEqual(len(bm.O2_ELF), 16)
        self.assertEqual(set(bm.O1), set(bm.O2) - {'out/xnu-objects/assym.s'} - {
            'out/xnu-objects/' + name + '.o' for name in SPEC_O2_OBJECTS} - {
            'out/xnu-objects/' + name + '.elf.o' for name in SPEC_O2_ELF})
        for raw, total in (({'entry': False, 'source': 'vendored', 'xnu': False}, 1),
                           ({'entry': False, 'source': 'vendored', 'xnu': True}, 12),
                           ({'entry': True, 'source': 'archive', 'xnu': False}, 50)):
            options = spec_normalize('sources', raw, promote=True)
            self.assertEqual(bm.expected_outputs('sources', options),
                             spec_outputs('sources', options))
            self.assertEqual(len(bm.expected_outputs('sources', options)), total)
        layers = [(0, 2, SPEC_COLD_BASE), (1, 4, SPEC_COLD_PLATFORM),
                  (2, 10, SPEC_SAMPLES), (3, 12, SPEC_TIMER_CASES), (4, 15, SPEC_QUEUE_CASES),
                  (5, 98, SPEC_COLD_CONTEXT)]
        cumulative = []
        names = ('platform', 'identify', 'timer', 'queue', 'context')
        for index, (level, total, extra) in enumerate(layers):
            cumulative += list(extra)
            raw = {name: (index >= order + 1) for order, name in enumerate(names)}
            raw = {'platform': False, 'identify': False, 'timer': False, 'queue': False,
                   'context': False}
            for order in range(level):
                raw[names[order]] = True
            options = spec_normalize('cold', raw, promote=True)
            self.assertEqual(bm.expected_outputs('cold', options),
                             spec_outputs('cold', options))
            self.assertEqual(len(bm.expected_outputs('cold', options)), total)
            self.assertEqual(set(bm.expected_outputs('cold', options)),
                             {'out/virt/' + name + '.elf' for name in cumulative})
        for mask in range(32):
            raw = {name: bool(mask >> index & 1)
                   for index, name in enumerate(SPEC_OPTION_KEYS['cold'])}
            options = spec_normalize('cold', raw, promote=True)
            self.assertEqual(bm.expected_outputs('cold', options),
                             spec_outputs('cold', options))
        self.assertEqual(bm.expected_outputs('smp', {}), sorted(SPEC_SMP_TARGETS))
        self.assertEqual(len(bm.expected_outputs('smp', {})), 27)
        self.assertEqual(bm.expected_outputs('arminit', {}), sorted(SPEC_ARMINIT_TARGETS))
        self.assertEqual(len(bm.expected_outputs('arminit', {})), 5)
        for mode, total in (('none', 8), ('upstream', 9), ('xnu', 10)):
            options = {'mode': mode}
            self.assertEqual(bm.expected_outputs('early', options),
                             spec_outputs('early', options))
            self.assertEqual(len(bm.expected_outputs('early', options)), total)
        self.assertEqual(bm.expected_outputs('efi', {}), [SPEC_EFI])

    def test_kinds_and_manifest_line_counts(self):
        built = self.build_all()
        texts = {stage: built[stage][2].splitlines() for stage in SPEC_STAGES}
        everything = [line for stage in SPEC_STAGES for line in texts[stage]]
        self.assertEqual(len(everything), 191)
        kinds = {}
        for line in everything:
            match = re.fullmatch(r'manifest (\w+) (\S+) (\S+) ([0-9a-f]{64})', line)
            self.assertIsNotNone(match, line)
            self.assertNotIn(' OK', line)
            stage, kind, rel, sha = match.groups()
            self.assertEqual(rel, rel.strip())
            self.assertEqual(sha, file_digest(self.path(rel)))
            self.assertEqual(stage, spec_target_stage(rel))
            self.assertEqual(kind, spec_kind(stage, rel))
            kinds[kind] = kinds.get(kind, 0) + 1
        self.assertEqual(kinds, {'adt': 1, 'object': 49, 'image-adt': 105, 'image': 36})
        self.assertEqual(len(texts['sources']), 50)
        self.assertEqual(len(texts['cold']), 98)
        self.assertEqual(len(texts['smp']), 27)
        self.assertEqual(len(texts['arminit']), 5)
        self.assertEqual(len(texts['early']), 10)
        self.assertEqual(len(texts['efi']), 1)
        self.assertEqual(sorted(texts['sources']), texts['sources'])
        expected_stage_lines = {
            'sources': spec_outputs('sources', spec_normalize(
                'sources', {'entry': True, 'source': 'vendored', 'xnu': False}, promote=True)),
            'cold': spec_outputs('cold', spec_normalize('cold', {'context': True}, promote=True)),
            'smp': spec_outputs('smp', {}),
            'arminit': spec_outputs('arminit', {}),
            'early': spec_outputs('early', {'mode': 'xnu'}),
            'efi': spec_outputs('efi', {}),
        }
        for stage in SPEC_STAGES:
            recorded = [line.split()[3] for line in texts[stage]]
            self.assertEqual(recorded, expected_stage_lines[stage])

    def test_key_set_mismatches_are_rejected(self):
        built = self.build_all()
        original = {stage: self.record_path(stage).read_text() for stage in SPEC_STAGES}

        def restore():
            for stage, text in original.items():
                self.record_path(stage).write_text(text)

        record = json.loads(original['sources'])
        del record['outputs']['out/xnu-objects/assym.s']
        self.write_record('sources', record)
        exc = self.catch(['out/integration/mock.adt'])
        self.assertIn('sources: out/manifest/sources.json missing key outputs', problem_lines(exc))
        restore()
        for name in SPEC_O2_ELF:
            with self.subTest(object=name):
                record = json.loads(original['sources'])
                del record['outputs']['out/xnu-objects/' + name + '.elf.o']
                self.write_record('sources', record)
                exc = self.catch(['out/integration/mock.adt'])
                self.assertIn('sources: out/manifest/sources.json missing key outputs',
                              problem_lines(exc))
                restore()
        record = json.loads(original['sources'])
        del record['inputs']['early/cold.S']
        self.write_record('sources', record)
        exc = self.catch(['out/integration/mock.adt'])
        self.assertIn('sources: out/manifest/sources.json missing key inputs', problem_lines(exc))
        restore()
        record = json.loads(original['cold'])
        del record['outputs']['out/virt/ctxurgentirq.elf']
        self.write_record('cold', record)
        exc = self.catch(['out/virt/cold.elf'])
        self.assertIn('cold: out/manifest/cold.json missing key outputs', problem_lines(exc))
        restore()
        record = json.loads(original['cold'])
        record['outputs']['out/virt/extra.elf'] = '0' * 64
        self.write_record('cold', record)
        exc = self.catch(['out/virt/cold.elf'])
        self.assertIn('cold: out/manifest/cold.json unexpected key outputs', problem_lines(exc))
        restore()
        # Record keys are valid repository-relative paths (spec B); keys that
        # are not part of the actually enumerated inputs are extra keys.
        for extra in ('configs/extra.config', 'early/extra.c'):
            with self.subTest(extra=extra):
                record = json.loads(original['efi'])
                record['inputs'][extra] = '0' * 64
                self.write_record('efi', record)
                exc = self.catch(['out/c2q.efi'])
                self.assertIn('efi: out/manifest/efi.json unexpected key inputs',
                              problem_lines(exc))
                self.assertNotIn(extra, str(exc))
                restore()
        self.assertTrue(self.bm.require(self.all_targets(built)))

    def test_unselected_disk_files_are_not_content_checked(self):
        built = self.build_all()
        (self.root / 'out/virt/ctxurgentirq.elf').unlink()
        self.assertTrue(self.bm.require(['out/virt/cold.elf']))
        exc = self.catch(['out/virt/ctxurgentirq.elf'])
        self.assertIn('cold: out/virt/ctxurgentirq.elf missing', problem_lines(exc))
        self.assertEqual(command_lines(exc), ['python3 xnu_cold.py --context'])
        exc = self.catch(['out/virt/ctxpair.elf', 'out/virt/ctxurgentirq.elf'])
        self.assertEqual(problem_lines(exc), ['cold: out/virt/ctxurgentirq.elf missing'])
        self.assertEqual(command_lines(exc), ['python3 xnu_cold.py --context'])

    def test_missing_selected_outputs(self):
        built = self.build_all()
        (self.root / 'out/virt/cold.elf').unlink()
        exc = self.catch(['out/virt/cold.elf'])
        self.assertEqual(problem_lines(exc), ['cold: out/virt/cold.elf missing'])
        self.assertEqual(command_lines(exc), ['python3 xnu_cold.py'])

    def test_corrupt_and_malformed_records(self):
        built = self.build_all()
        original = self.record_path('sources').read_text()
        record = json.loads(original)
        checks = []
        checks.append((lambda: self.record_path('sources').unlink(),
                       'sources: out/manifest/sources.json missing'))
        checks.append((lambda: self.record_path('sources').write_text(original[:120]),
                       'sources: out/manifest/sources.json invalid manifest'))
        checks.append((lambda: self.record_path('sources').write_text('[]'),
                       'sources: out/manifest/sources.json invalid manifest'))
        checks.append((lambda: self.record_path('sources').write_text(
            '{"schema_version": 1, "schema_version": 1}'),
                       'sources: out/manifest/sources.json invalid manifest'))

        def duplicate_key():
            text = original.replace('"outputs": {', '"outputs": {"out/integration/mock.adt": "'
                                    + 'a' * 64 + '",', 1)
            self.record_path('sources').write_text(text)
        checks.append((duplicate_key, 'sources: out/manifest/sources.json invalid manifest'))

        def drop_top():
            broken = dict(record)
            del broken['schema_version']
            self.write_record('sources', broken)
        checks.append((drop_top, 'sources: out/manifest/sources.json missing key schema_version'))

        def extra_top():
            broken = dict(record)
            broken['comment'] = 'x'
            self.write_record('sources', broken)
        checks.append((extra_top, 'sources: out/manifest/sources.json unexpected key comment'))

        def unsafe_top():
            broken = dict(record)
            broken['../escape'] = 'x'
            self.write_record('sources', broken)
        checks.append((unsafe_top, 'sources: out/manifest/sources.json unexpected key <invalid>'))

        for value, reason in ((7, 'unsupported schema (expected 1, found 7)'),
                              ('1', 'invalid value schema_version'),
                              (True, 'invalid value schema_version')):
            def set_version(value=value):
                broken = dict(record)
                broken['schema_version'] = value
                self.write_record('sources', broken)
            checks.append((set_version, 'sources: out/manifest/sources.json ' + reason))

        def wrong_stage():
            broken = dict(record)
            broken['stage'] = 'cold'
            self.write_record('sources', broken)
        checks.append((wrong_stage, 'sources: out/manifest/sources.json '
                       'stage mismatch (expected sources, found cold)'))

        def stage_type():
            broken = dict(record)
            broken['stage'] = 5
            self.write_record('sources', broken)
        checks.append((stage_type, 'sources: out/manifest/sources.json invalid value stage'))

        def options_missing():
            broken = dict(record)
            broken['options'] = {'entry': True, 'xnu': False}
            self.write_record('sources', broken)
        checks.append((options_missing, 'sources: out/manifest/sources.json missing key options'))

        def options_extra():
            broken = dict(record)
            broken['options'] = dict(record['options'], extra=True)
            self.write_record('sources', broken)
        checks.append((options_extra, 'sources: out/manifest/sources.json unexpected key options'))

        def options_type():
            broken = dict(record)
            broken['options'] = dict(record['options'], entry=1)
            self.write_record('sources', broken)
        checks.append((options_type, 'sources: out/manifest/sources.json invalid value options'))

        def options_value():
            broken = dict(record)
            broken['options'] = dict(record['options'], source='elsewhere')
            self.write_record('sources', broken)
        checks.append((options_value, 'sources: out/manifest/sources.json invalid value options'))

        def inputs_type():
            broken = dict(record)
            broken['inputs'] = []
            self.write_record('sources', broken)
        checks.append((inputs_type, 'sources: out/manifest/sources.json invalid value inputs'))

        def inputs_digest():
            broken = json.loads(original)
            key = next(iter(broken['inputs']))
            broken['inputs'][key] = 'A' * 64
            self.write_record('sources', broken)
        checks.append((inputs_digest, 'sources: out/manifest/sources.json invalid value inputs'))

        for sample in ('/etc/passwd', '../escape', 'a//b', './leading', 'back\\slash',
                       'C:/drive', ''):
            def bad_path(sample=sample):
                broken = json.loads(original)
                broken['inputs'][sample] = '0' * 64
                self.write_record('sources', broken)
            checks.append((bad_path, 'sources: out/manifest/sources.json invalid value inputs'))

        for change, expected in checks:
            with self.subTest(expected=expected):
                change()
                exc = self.catch(['out/integration/mock.adt'])
                lines = problem_lines(exc)
                self.assertIn(expected, lines)
                self.assertTrue(str(exc).startswith(SPEC_RUN_HEADER))
                self.assertNotIn('/etc/passwd', str(exc))
                self.assertNotIn('../../escape', str(exc))
                self.record_path('sources').write_text(original)
        self.record_path('sources').write_text(original)

        cold_original = self.record_path('cold').read_text()
        cold = json.loads(cold_original)
        cold['options'] = dict(cold['options'], queue=True, timer=False)
        self.write_record('cold', cold)
        exc = self.catch(['out/virt/cold.elf'])
        self.assertIn('cold: out/manifest/cold.json invalid value options', problem_lines(exc))
        self.record_path('cold').write_text(cold_original)

        self.assertTrue(self.bm.require(self.all_targets(built)))


class ManifestNegatives(ManifestTestCase):
    def test_repeat_and_partial_requires_are_silent(self):
        built = self.build_all()
        targets = self.all_targets(built)
        for _ in range(2):
            self.assertEqual(len(self.bm.require(targets)), 191)
        self.assertEqual(set(self.bm.require(['out/virt/cold.elf'])), {'out/virt/cold.elf'})
        self.assertEqual(set(self.bm.require(['out/virt/smp2.elf'])), {'out/virt/smp2.elf'})
        self.assertEqual(set(self.bm.require(['out/virt/virt.bin'])), {'out/virt/virt.bin'})
        self.assertEqual(set(self.bm.require(['out/c2q.efi'])), {'out/c2q.efi'})
        self.assertEqual(set(self.bm.require(['out/integration/mock.adt'])),
                         {'out/integration/mock.adt'})

    def test_replaced_or_deleted_adt(self):
        built = self.build_all()
        targets = self.all_targets(built)
        old = file_digest(self.path('out/integration/mock.adt'))[:12]
        self.touch('out/integration/mock.adt', b'replaced adt')
        new = file_digest(self.path('out/integration/mock.adt'))[:12]
        exc = self.catch(targets)
        self.assertEqual(problem_lines(exc), [
            'sources: out/integration/mock.adt changed (recorded %s, found %s)' % (old, new),
            'cold: out/integration/mock.adt changed (recorded %s, found %s)' % (old, new),
            'arminit: out/integration/mock.adt changed (recorded %s, found %s)' % (old, new),
            'early: out/integration/mock.adt changed (recorded %s, found %s)' % (old, new),
        ])
        self.assertEqual(command_lines(exc), [
            'python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py --context',
            SPEC_ARMINIT_COMMAND, 'sh early/build.sh --xnu'])
        self.assertEqual(set(self.bm.require(['out/virt/smp2.elf'])), {'out/virt/smp2.elf'})
        self.assertEqual(len(self.bm.require(self.bm.EARLY_NORMAL_BINS)), 8)
        self.assertEqual(set(self.bm.require(['out/c2q.efi'])), {'out/c2q.efi'})
        payload = self.catch(['out/virt/upstream.bin'])
        self.assertEqual(problem_lines(payload), [
            'sources: out/integration/mock.adt changed (recorded %s, found %s)' % (old, new),
            'early: out/integration/mock.adt changed (recorded %s, found %s)' % (old, new),
        ])
        self.assertEqual(command_lines(payload), [
            'python3 diagnostic_sources.py', 'sh early/build.sh --upstream'])
        payload = self.catch(['out/virt/xnu.bin'])
        self.assertEqual(command_lines(payload), [
            'python3 diagnostic_sources.py --xnu', 'sh early/build.sh --xnu'])
        payload = self.catch(['out/virt/cold.elf'])
        self.assertEqual(problem_lines(payload), [
            'sources: out/integration/mock.adt changed (recorded %s, found %s)' % (old, new),
            'cold: out/integration/mock.adt changed (recorded %s, found %s)' % (old, new),
        ])
        self.assertEqual(command_lines(payload), [
            'python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py'])
        (self.root / 'out/integration/mock.adt').unlink()
        exc = self.catch(targets)
        self.assertEqual(problem_lines(exc), [
            'sources: out/integration/mock.adt missing',
            'cold: out/integration/mock.adt missing',
            'arminit: out/integration/mock.adt missing',
            'early: out/integration/mock.adt missing',
        ])

    def test_valid_new_sources_with_changed_adt(self):
        built = self.build_all()
        self.touch('out/integration/mock.adt', b'fresh adt')
        record = self.read_record('sources')
        record['outputs']['out/integration/mock.adt'] = file_digest(
            self.path('out/integration/mock.adt'))
        self.write_record('sources', record)
        cold_record = self.read_record('cold')
        old_digest = cold_record['inputs']['out/integration/mock.adt'][:12]
        new_digest = record['outputs']['out/integration/mock.adt'][:12]
        exc = self.catch(self.all_targets(built))
        self.assertEqual(problem_lines(exc), [
            'cold: out/integration/mock.adt changed (recorded %s, found %s)' % (old_digest,
                                                                              new_digest),
            'arminit: out/integration/mock.adt changed (recorded %s, found %s)' % (
                old_digest, new_digest),
            'early: out/integration/mock.adt changed (recorded %s, found %s)' % (old_digest,
                                                                               new_digest),
        ])
        self.assertEqual(command_lines(exc), [
            'python3 xnu_cold.py --context', SPEC_ARMINIT_COMMAND, 'sh early/build.sh --xnu'])

    def test_deleted_elfs_use_the_minimal_layer_command(self):
        self.build_all()
        cases = [('out/virt/cold.elf', 'python3 xnu_cold.py'),
                 ('out/virt/platform.elf', 'python3 xnu_cold.py --platform'),
                 ('out/virt/missinghz.elf', 'python3 xnu_cold.py --identify'),
                 ('out/virt/irq.elf', 'python3 xnu_cold.py --timer'),
                 ('out/virt/irqrun.elf', 'python3 xnu_cold.py --queue'),
                 ('out/virt/ctxrcvearly.elf', 'python3 xnu_cold.py --context')]
        for rel, command in cases:
            with self.subTest(rel=rel):
                original = self.path(rel).read_bytes()
                self.path(rel).unlink()
                exc = self.catch([rel])
                self.assertEqual(problem_lines(exc), ['cold: %s missing' % rel])
                self.assertEqual(command_lines(exc), [command])
                self.path(rel).write_bytes(original)
        mixed = ['out/virt/cold.elf', 'out/virt/irq.elf', 'out/virt/ctxpair.elf']
        saved = {rel: self.path(rel).read_bytes() for rel in mixed}
        for rel in mixed:
            self.path(rel).unlink()
        exc = self.catch(mixed)
        self.assertEqual(command_lines(exc), ['python3 xnu_cold.py --context'])
        for rel in mixed:
            self.path(rel).write_bytes(saved[rel])
        self.assertTrue(self.bm.require(['out/virt/cold.elf']))
        for rel, command in [
                ('out/virt/smp2.elf', 'python3 -c "import xnu_smp; xnu_smp.build()"'),
                ('out/virt/virt.bin', 'sh early/build.sh'),
                ('out/virt/upstream.bin', 'sh early/build.sh --upstream'),
                ('out/virt/xnu.bin', 'sh early/build.sh --xnu'),
                ('out/c2q.efi', 'sh build.sh')]:
            with self.subTest(rel=rel):
                original = self.path(rel).read_bytes()
                self.path(rel).unlink()
                exc = self.catch([rel])
                self.assertEqual(problem_lines(exc), ['%s: %s missing' %
                                                      (self.bm.TARGET_STAGE[rel], rel)])
                self.assertEqual(command_lines(exc), [command])
                self.path(rel).write_bytes(original)
        saved = {rel: self.path(rel).read_bytes()
                 for rel in ('out/virt/cold.elf', 'out/virt/smp2.elf', 'out/c2q.efi')}
        for rel in saved:
            self.path(rel).unlink()
        exc = self.catch(list(saved))
        self.assertEqual(command_lines(exc), [
            'python3 xnu_cold.py', 'python3 -c "import xnu_smp; xnu_smp.build()"',
            'sh build.sh'])
        for rel, data in saved.items():
            self.path(rel).write_bytes(data)

    def test_narrow_rebuilds_keep_old_files_but_lose_qualification(self):
        self.build_all()

        def republish(stage, options):
            self.begin(stage, options)
            normalized = spec_normalize(stage, options, promote=True)
            outputs = spec_outputs(stage, normalized)
            self.finish(stage, outputs)
            return outputs

        republish('sources', {'entry': False, 'source': 'vendored', 'xnu': True})
        self.assertTrue((self.root / 'out/xnu-objects/assym.s').exists())
        exc = self.catch(['out/virt/cold.elf'])
        self.assertEqual(problem_lines(exc),
                         ['cold: out/virt/cold.elf requires --entry (found --xnu)'])
        self.assertEqual(command_lines(exc),
                         ['python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py'])
        self.assertEqual(set(self.bm.require(['out/virt/xnu.bin'])), {'out/virt/xnu.bin'})
        self.assertEqual(len(self.bm.require(self.bm.EARLY_NORMAL_BINS)), 8)
        self.assertEqual(set(self.bm.require(['out/c2q.efi'])), {'out/c2q.efi'})
        exc = self.catch(['out/virt/smp2.elf'])
        self.assertEqual(problem_lines(exc),
                         ['smp: out/virt/smp2.elf requires --entry (found --xnu)'])
        # A base-only sources build leaves no object or ADT qualification behind.
        republish('sources', {'entry': False, 'source': 'vendored', 'xnu': False})
        exc = self.catch(['out/virt/xnu.bin'])
        self.assertEqual(problem_lines(exc),
                         ['early: out/virt/xnu.bin requires --xnu (found none)'])
        self.assertEqual(command_lines(exc),
                         ['python3 diagnostic_sources.py --xnu', 'sh early/build.sh --xnu'])
        self.assertEqual(set(self.bm.require(['out/virt/upstream.bin'])),
                         {'out/virt/upstream.bin'})
        exc = self.catch(['out/virt/ctxpair.elf'])
        self.assertEqual(problem_lines(exc),
                         ['cold: out/virt/ctxpair.elf requires --entry (found none)'])
        self.assertEqual(command_lines(exc),
                         ['python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py --context'])
        self.assertEqual(set(self.bm.require(['out/c2q.efi'])), {'out/c2q.efi'})
        republish('sources', {'entry': True, 'source': 'vendored', 'xnu': False})
        self.assertEqual(set(self.bm.require(['out/virt/ctxpair.elf'])),
                         {'out/virt/ctxpair.elf'})
        # Narrow cold rebuild: context -> base keeps old ELFs but rejects them.
        republish('cold', {})
        self.assertTrue((self.root / 'out/virt/ctxpair.elf').exists())
        exc = self.catch(['out/virt/ctxpair.elf'])
        self.assertEqual(problem_lines(exc),
                         ['cold: out/virt/ctxpair.elf requires --context (found none)'])
        self.assertEqual(command_lines(exc), ['python3 xnu_cold.py --context'])
        self.assertEqual(set(self.bm.require(['out/virt/cold.elf'])), {'out/virt/cold.elf'})
        # Narrow early rebuild: xnu -> upstream keeps xnu.bin but rejects requesting it.
        republish('early', {'mode': 'upstream'})
        self.assertTrue((self.root / 'out/virt/xnu.bin').exists())
        exc = self.catch(['out/virt/xnu.bin'])
        self.assertEqual(problem_lines(exc),
                         ['early: out/virt/xnu.bin requires --xnu (found --upstream)'])
        self.assertEqual(command_lines(exc), ['sh early/build.sh --xnu'])
        self.assertEqual(set(self.bm.require(['out/virt/upstream.bin'])),
                         {'out/virt/upstream.bin'})

    def test_spec_files_and_record_digests(self):
        built = self.build_all()
        spec = self.read_record('sources')['inputs']['diagnostic-sources.json']
        self.touch('diagnostic-sources.json', b'[{"changed": true}]\n')
        old = spec[:12]
        new = file_digest(self.path('diagnostic-sources.json'))[:12]
        exc = self.catch(['out/virt/cold.elf'])
        lines = problem_lines(exc)
        self.assertEqual(lines[0], 'sources: diagnostic-sources.json changed (recorded %s, '
                                   'found %s)' % (old, new))
        self.assertTrue(all(line.startswith('cold: ') for line in lines[1:]))
        self.assertEqual(command_lines(exc),
                         ['python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py'])
        restored = (REPO / 'diagnostic-sources.json').read_bytes()
        self.touch('diagnostic-sources.json', restored)
        self.assertTrue(self.bm.require(['out/virt/cold.elf']))
        record = self.read_record('cold')
        record['inputs']['out/integration/mock.adt'] = 'b' * 64
        self.write_record('cold', record)
        actual = file_digest(self.path('out/integration/mock.adt'))[:12]
        exc = self.catch(['out/virt/cold.elf'])
        self.assertEqual(problem_lines(exc), [
            'cold: out/integration/mock.adt changed (recorded %s, found %s)' % ('b' * 12, actual)])
        self.assertEqual(command_lines(exc), ['python3 xnu_cold.py'])
        self.assertTrue(self.bm.require(['out/virt/smp2.elf']))
        record = self.read_record('sources')
        record['inputs']['board.toml'] = 'c' * 64
        self.write_record('sources', record)
        exc = self.catch(['out/integration/mock.adt'])
        self.assertEqual(problem_lines(exc), [
            'sources: board.toml changed (recorded %s, found %s)' %
            ('c' * 12, file_digest(self.path('board.toml'))[:12])])

    def test_mixed_failures_sort_and_deduplicate(self):
        built = self.build_all()
        self.touch('out/integration/mock.adt', b'changed')
        self.path('out/virt/irqrun.elf').unlink()
        self.path('out/virt/smp2.elf').unlink()
        self.path('out/c2q.efi').unlink()
        exc = self.catch(self.all_targets(built))
        lines = problem_lines(exc)
        stages = [line.split(':', 1)[0] for line in lines]
        self.assertEqual(stages, sorted(stages, key=SPEC_STAGE_ORDER.get))
        self.assertEqual(lines, sorted(lines, key=lambda line: (
            SPEC_STAGE_ORDER[line.split(':', 1)[0]],
            line.split(': ', 1)[1].rsplit(' ', 2)[0])))
        self.assertIn('sources: out/integration/mock.adt changed', ' '.join(lines))
        self.assertIn('cold: out/virt/irqrun.elf missing', lines)
        self.assertIn('smp: out/virt/smp2.elf missing', lines)
        self.assertIn('efi: out/c2q.efi missing', lines)
        self.assertIn('arminit: out/integration/mock.adt changed', ' '.join(lines))
        self.assertIn('early: out/integration/mock.adt changed', ' '.join(lines))
        self.assertEqual(command_lines(exc), [
            'python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py --context',
            SPEC_ARMINIT_COMMAND, 'sh early/build.sh --xnu', 'sh build.sh'])
        # SMP and EFI do not depend on the ADT, so sources is not listed.
        exc = self.catch(['out/virt/smp2.elf', 'out/c2q.efi'])
        self.assertEqual(command_lines(exc), [
            'python3 -c "import xnu_smp; xnu_smp.build()"', 'sh build.sh'])

    def test_repair_round_trip(self):
        built = self.build_all()
        self.touch('out/integration/mock.adt', b'fresh adt')
        targets = ['out/virt/cold.elf']
        exc = self.catch(targets)
        self.assertEqual(command_lines(exc), [
            'python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py'])
        self.begin('sources', {'entry': True, 'source': 'vendored', 'xnu': False})
        options = spec_normalize('sources', {'entry': True, 'source': 'vendored',
                                             'xnu': False}, promote=True)
        outputs = spec_outputs('sources', options)
        old_adt = self.read_record('cold')['inputs']['out/integration/mock.adt'][:12]
        self.finish('sources', outputs)
        exc = self.catch(targets)
        self.assertEqual(problem_lines(exc), [
            'cold: out/integration/mock.adt changed (recorded %s, found %s)' %
            (old_adt, file_digest(self.path('out/integration/mock.adt'))[:12])])
        self.assertEqual(command_lines(exc), ['python3 xnu_cold.py'])
        self.begin('cold', {'context': True})
        options = spec_normalize('cold', {'context': True}, promote=True)
        outputs = spec_outputs('cold', options)
        self.finish('cold', outputs)
        self.assertEqual(set(self.bm.require(targets)), set(targets))


class ManifestLifecycle(ManifestTestCase):
    def test_begin_invalidates_old_record_until_finish(self):
        built = self.build_all()
        self.assertTrue(self.bm.require(['out/virt/cold.elf']))
        self.begin('cold', {'context': True})
        self.assertFalse(self.record_path('cold').exists())
        self.assertTrue((self.root / 'out/manifest/cold.pending.json').exists())
        exc = self.catch(['out/virt/cold.elf'])
        self.assertEqual(problem_lines(exc), ['cold: out/manifest/cold.json missing'])
        # An interrupted build leaves no valid record for downstream consumers either.
        options = spec_normalize('cold', {'context': True}, promote=True)
        outputs = self.fill_outputs('cold', options)
        self.finish('cold', outputs)
        self.assertTrue(self.bm.require(['out/virt/cold.elf']))

    def test_finish_rejects_bad_output_lists(self):
        self.begin('efi', {})
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('efi', ['out/c2q.efi'])
        self.assertTrue(str(caught.exception).startswith(SPEC_BUILD_HEADER))
        self.assertIn('efi: out/c2q.efi missing', problem_lines(caught.exception))
        self.assertEqual(command_lines(caught.exception), ['sh build.sh'])
        self.assertFalse(self.record_path('efi').exists())
        self.assertFalse((self.root / 'out/manifest/efi.pending.json').exists())
        self.begin('efi', {})
        self.touch('out/c2q.efi', b'efi payload')
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('efi', [])
        self.assertIn('efi: out/manifest/efi.json missing key outputs',
                      problem_lines(caught.exception))
        self.begin('efi', {})
        self.touch('out/c2q.efi', b'efi payload')
        self.touch('out/other.efi', b'extra')
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('efi', ['out/c2q.efi', 'out/other.efi'])
        self.assertIn('efi: out/manifest/efi.json unexpected key outputs',
                      problem_lines(caught.exception))
        self.begin('efi', {})
        self.touch('out/c2q.efi', b'efi payload')
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('efi', ['../escape'])
        self.assertIn('efi: out/manifest/efi.json invalid value outputs',
                      problem_lines(caught.exception))
        self.begin('efi', {})
        self.touch('out/c2q.efi', b'efi payload two')
        text = self.finish('efi', ['out/c2q.efi'])
        self.assertEqual(text, 'manifest efi image out/c2q.efi %s\n' %
                         file_digest(self.path('out/c2q.efi')))
        self.assertTrue(self.record_path('efi').exists())
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('efi', ['out/c2q.efi'])
        self.assertIn('efi: out/manifest/efi.json missing', problem_lines(caught.exception))
        self.assertEqual(command_lines(caught.exception), ['sh build.sh'])

    def test_finish_rejects_duplicate_outputs(self):
        self.build_all()
        self.begin('efi', {})
        self.touch('out/c2q.efi', b'efi payload')
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('efi', ['out/c2q.efi', 'out/c2q.efi'])
        self.assertTrue(str(caught.exception).startswith(SPEC_BUILD_HEADER))
        self.assertEqual(problem_lines(caught.exception),
                         ['efi: out/manifest/efi.json invalid value outputs'])
        self.assertEqual(command_lines(caught.exception), ['sh build.sh'])
        self.assertFalse(self.record_path('efi').exists())
        self.assertFalse((self.root / 'out/manifest/efi.pending.json').exists())
        result = self.run_cli(self.root, 'begin', 'efi')
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_cli(self.root, 'finish', 'efi', 'out/c2q.efi', 'out/c2q.efi')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count(SPEC_BUILD_HEADER), 1)
        self.assertIn('efi: out/manifest/efi.json invalid value outputs', result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertFalse(self.record_path('efi').exists())
        self.begin('cold', {'context': True})
        options = spec_normalize('cold', {'context': True}, promote=True)
        outputs = self.fill_outputs('cold', options)
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('cold', outputs + [outputs[0]])
        self.assertTrue(str(caught.exception).startswith(SPEC_BUILD_HEADER))
        self.assertEqual(problem_lines(caught.exception),
                         ['cold: out/manifest/cold.json invalid value outputs'])
        self.assertEqual(command_lines(caught.exception), ['python3 xnu_cold.py --context'])
        self.assertFalse(self.record_path('cold').exists())

    def test_finish_detects_input_changes_during_build(self):
        self.begin('efi', {})
        original = (self.root / 'early/fdt.c').read_bytes()
        (self.root / 'early/fdt.c').write_bytes(original + b'\n// changed\n')
        self.touch('out/c2q.efi', b'efi')
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('efi', ['out/c2q.efi'])
        line = problem_lines(caught.exception)[0]
        self.assertRegex(line, r'^efi: early/fdt\.c changed during build \(recorded [0-9a-f]{12}, '
                               r'found [0-9a-f]{12}\)$')
        self.assertEqual(command_lines(caught.exception), ['sh build.sh'])
        self.assertFalse(self.record_path('efi').exists())
        # Added and removed inputs are reported with the same wording.
        self.begin('sources', {'entry': False, 'source': 'vendored', 'xnu': False})
        self.touch('early/added.c', b'new file')
        self.touch('out/integration/mock.adt', b'adt')
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('sources', ['out/integration/mock.adt'])
        lines = problem_lines(caught.exception)
        self.assertTrue(any('early/added.c changed during build (recorded missing, found ' in line
                            for line in lines), lines)
        self.begin('sources', {'entry': False, 'source': 'vendored', 'xnu': False})
        (self.root / 'early/added.c').unlink()
        (self.root / 'early/cold.S').unlink()
        self.touch('out/integration/mock.adt', b'adt')
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('sources', ['out/integration/mock.adt'])
        lines = problem_lines(caught.exception)
        self.assertTrue(any(line.startswith('sources: early/cold.S changed during build '
                                            '(recorded ') and line.endswith(', found missing)')
                            for line in lines), lines)
        # Removing a fixed input is reported as missing.
        self.begin('efi', {})
        (self.root / 'probe.zig').unlink()
        self.touch('out/c2q.efi', b'efi')
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('efi', ['out/c2q.efi'])
        self.assertIn('efi: probe.zig missing', problem_lines(caught.exception))

    def test_finish_rechecks_upstream_sources_record(self):
        built = self.build_all()
        early_options = spec_normalize('early', {'mode': 'upstream'}, promote=True)
        early_outputs = spec_outputs('early', early_options)
        old_adt = file_digest(self.path('out/integration/mock.adt'))[:12]
        saved_adt = self.path('out/integration/mock.adt').read_bytes()
        self.begin('early', early_options)
        self.touch('out/integration/mock.adt', b'replaced mid build')
        new_adt = file_digest(self.path('out/integration/mock.adt'))[:12]
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('early', early_outputs)
        message = str(caught.exception)
        self.assertTrue(message.startswith(SPEC_BUILD_HEADER), message)
        self.assertEqual(problem_lines(caught.exception), [
            'sources: out/integration/mock.adt changed (recorded %s, found %s)' % (
                old_adt, new_adt),
            'early: out/integration/mock.adt changed during build (recorded %s, found %s)' % (
                old_adt, new_adt),
        ])
        self.assertEqual(command_lines(caught.exception), [
            'python3 diagnostic_sources.py', 'sh early/build.sh --upstream'])
        self.assertFalse(self.record_path('early').exists())
        self.assertFalse((self.root / 'out/manifest/early.pending.json').exists())
        # A cold build whose sources record vanished keeps failing at finish.
        self.path('out/integration/mock.adt').write_bytes(saved_adt)
        self.begin('cold', {'context': True})
        (self.root / 'out/manifest/sources.json').unlink()
        cold_options = spec_normalize('cold', {'context': True}, promote=True)
        cold_outputs = spec_outputs('cold', cold_options)
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('cold', cold_outputs)
        self.assertTrue(str(caught.exception).startswith(SPEC_BUILD_HEADER))
        lines = problem_lines(caught.exception)
        self.assertEqual(lines[0], 'sources: out/manifest/sources.json missing')
        stale = [line for line in lines if line.startswith('cold: ')
                 and line.endswith(' depends on stale sources')]
        self.assertEqual(len(stale), 50)
        self.assertIn('cold: out/integration/mock.adt depends on stale sources', stale)
        self.assertIn('cold: out/xnu-objects/start.o depends on stale sources', stale)
        self.assertEqual(command_lines(caught.exception), [
            'python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py --context'])
        self.assertFalse(self.record_path('cold').exists())
        self.assertFalse((self.root / 'out/manifest/cold.pending.json').exists())
    def test_finish_accepts_valid_new_sources_and_independent_efi(self):
        built = self.build_all()
        self.touch('out/integration/mock.adt', b'valid new adt')
        record = self.read_record('sources')
        record['outputs']['out/integration/mock.adt'] = file_digest(
            self.path('out/integration/mock.adt'))
        self.write_record('sources', record)
        self.begin('cold', {'context': True})
        cold_options = spec_normalize('cold', {'context': True}, promote=True)
        self.finish('cold', spec_outputs('cold', cold_options))
        self.assertTrue(self.bm.require(['out/virt/cold.elf']))
        # EFI does not depend on the sources record at all.
        self.begin('efi', {})
        (self.root / 'out/manifest/sources.json').unlink()
        self.touch('out/c2q.efi', b'efi payload')
        text = self.finish('efi', ['out/c2q.efi'])
        self.assertIn('manifest efi image out/c2q.efi ', text)
        self.assertTrue(self.record_path('efi').exists())

    def test_begin_rejects_missing_inputs(self):
        (self.root / 'probe.zig').unlink()
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.begin('efi', {})
        self.assertTrue(str(caught.exception).startswith(SPEC_BUILD_HEADER))
        self.assertIn('efi: probe.zig missing', problem_lines(caught.exception))
        self.assertEqual(command_lines(caught.exception), ['sh build.sh'])
        self.assertFalse((self.root / 'out/manifest/efi.pending.json').exists())

    def test_early_scan_failures_are_relative_and_efi_reads_fixed_inputs(self):
        self.build_all()
        bad = self.root / 'early' / 'bad.c'
        os.symlink('x' * 300, bad)
        self.assertEqual(set(self.bm.require([SPEC_EFI])), {SPEC_EFI})
        self.assertEqual(self.bm.expected_inputs('efi', {}, self.root),
                         ['build.sh', 'early/fdt.c', 'early/fdt.h', 'probe.zig'])
        result = self.run_cli(self.root, 'begin', 'efi')
        self.assertEqual(result.returncode, 0, result.stderr)
        text = self.finish('efi', [SPEC_EFI])
        self.assertIn('manifest efi image out/c2q.efi ', text)
        for target, stage in (('out/virt/cold.elf', 'cold'), ('out/virt/virt.bin', 'early'),
                              ('out/virt/smp2.elf', 'smp')):
            with self.subTest(require=target):
                exc = self.catch([target])
                message = str(exc)
                self.assertTrue(message.startswith(SPEC_RUN_HEADER), message)
                lines = problem_lines(exc)
                self.assertIn('%s: early/bad.c unreadable' % stage, lines)
                if stage != 'early':
                    self.assertIn('sources: early/bad.c unreadable', lines)
                self.assertNotIn(str(self.root), message)
                self.assertTrue(all(not line.startswith('/') for line in message.splitlines()))
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.begin('cold', {'context': True})
        message = str(caught.exception)
        self.assertTrue(message.startswith(SPEC_BUILD_HEADER), message)
        lines = problem_lines(caught.exception)
        self.assertIn('sources: early/bad.c unreadable', lines)
        self.assertIn('cold: early/bad.c unreadable', lines)
        self.assertNotIn(str(self.root), message)
        self.assertFalse((self.root / 'out/manifest/cold.pending.json').exists())
        self.assertFalse(self.record_path('cold').exists())
        result = self.run_cli(self.root, 'begin', 'sources', '--entry')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count(SPEC_BUILD_HEADER), 1)
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(self.root), result.stderr)
        self.assertIn('sources: early/bad.c unreadable', result.stderr)
        self.assertEqual(result.stdout, '')
        # finish rejects the scan failure too, without publishing.
        os.unlink(bad)
        self.begin('sources', {'entry': True, 'source': 'vendored', 'xnu': False})
        os.symlink('x' * 300, bad)
        options = spec_normalize('sources', {'entry': True, 'source': 'vendored', 'xnu': False},
                                 promote=True)
        outputs = spec_outputs('sources', options)
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.finish('sources', outputs)
        message = str(caught.exception)
        self.assertTrue(message.startswith(SPEC_BUILD_HEADER), message)
        self.assertIn('sources: early/bad.c unreadable', problem_lines(caught.exception))
        self.assertNotIn(str(self.root), message)
        self.assertFalse(self.record_path('sources').exists())
        self.assertFalse((self.root / 'out/manifest/sources.pending.json').exists())
        os.unlink(bad)
        result = self.run_cli(self.root, 'begin', 'sources', '--entry')
        self.assertEqual(result.returncode, 0, result.stderr)
        os.symlink('x' * 300, bad)
        result = self.run_cli(self.root, 'finish', 'sources', *outputs)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count(SPEC_BUILD_HEADER), 1)
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(self.root), result.stderr)
        self.assertIn('sources: early/bad.c unreadable', result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertFalse(self.record_path('sources').exists())
        self.assertFalse((self.root / 'out/manifest/sources.pending.json').exists())

    def test_source_scan_failures_are_relative_diagnostics(self):
        for rel in ('dts/bad.dts', 'feeds.toml'):
            with self.subTest(rel=rel):
                root = Path(tempfile.mkdtemp(prefix='bm-scan-')).resolve()
                self.addCleanup(shutil.rmtree, root, True)
                shutil.copytree(template(), root, dirs_exist_ok=True)
                bm, built = make_records(root)
                bad = root / rel
                os.symlink('y' * 300, bad)
                exc = catch_stale(bm, [SPEC_ADT])
                message = str(exc)
                self.assertTrue(message.startswith(SPEC_RUN_HEADER), message)
                self.assertEqual(problem_lines(exc), ['sources: %s unreadable' % rel])
                self.assertEqual(command_lines(exc), ['python3 diagnostic_sources.py'])
                self.assertNotIn(str(root), message)
                result = subprocess.run([sys.executable, str(root / 'build_manifest.py'),
                                         'begin', 'sources', '--entry'], cwd=root,
                                        env=dict(os.environ), capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr.count(SPEC_BUILD_HEADER), 1)
                self.assertNotIn('Traceback', result.stderr)
                self.assertNotIn(str(root), result.stderr)
                self.assertIn('sources: %s unreadable' % rel, result.stderr)
                self.assertEqual(result.stdout, '')

    def test_finish_without_readable_pending_derives_recovery_commands(self):
        cases = [
            ('sources', {'entry': True, 'source': 'vendored', 'xnu': False},
             'python3 diagnostic_sources.py --entry'),
            ('sources', {'entry': False, 'source': 'vendored', 'xnu': True},
             'python3 diagnostic_sources.py --xnu'),
            ('sources', {'entry': False, 'source': 'vendored', 'xnu': False},
             'python3 diagnostic_sources.py'),
            ('cold', {'context': True}, 'python3 xnu_cold.py --context'),
            ('cold', {'queue': True}, 'python3 xnu_cold.py --queue'),
            ('cold', {'timer': True}, 'python3 xnu_cold.py --timer'),
            ('cold', {'identify': True}, 'python3 xnu_cold.py --identify'),
            ('cold', {'platform': True}, 'python3 xnu_cold.py --platform'),
            ('cold', {}, 'python3 xnu_cold.py'),
            ('smp', {}, 'python3 -c "import xnu_smp; xnu_smp.build()"'),
            ('early', {'mode': 'xnu'}, 'sh early/build.sh --xnu'),
            ('early', {'mode': 'upstream'}, 'sh early/build.sh --upstream'),
            ('early', {'mode': 'none'}, 'sh early/build.sh'),
            ('efi', {}, 'sh build.sh'),
        ]
        for stage, raw, expected_command in cases:
            for damage in ('missing', 'options'):
                with self.subTest(stage=stage, raw=raw, damage=damage):
                    root = Path(tempfile.mkdtemp(prefix='bm-pending-')).resolve()
                    self.addCleanup(shutil.rmtree, root, True)
                    shutil.copytree(template(), root, dirs_exist_ok=True)
                    make_records(root)
                    bm = load_manifest(root)
                    bm.begin(stage, raw)
                    options = spec_normalize(stage, raw, promote=True)
                    outputs = spec_outputs(stage, options)
                    pending = root / 'out/manifest' / (stage + '.pending.json')
                    if damage == 'missing':
                        pending.unlink()
                    else:
                        data = json.loads(pending.read_text())
                        data['options'] = ['invalid']
                        pending.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
                    with self.assertRaises(bm.StaleBuild) as caught:
                        bm.finish(stage, outputs)
                    message = str(caught.exception)
                    self.assertTrue(message.startswith(SPEC_BUILD_HEADER), message)
                    lines = problem_lines(caught.exception)
                    self.assertIn('%s: out/manifest/%s.json %s' % (
                        stage, stage, 'missing' if damage == 'missing'
                        else 'invalid value options'), lines)
                    self.assertEqual(command_lines(caught.exception), [expected_command])
                    self.assertNotIn(str(root), message)
                    self.assertFalse((root / 'out/manifest' / (stage + '.json')).exists())
                    self.assertFalse(pending.exists())
                    with contextlib.redirect_stdout(io.StringIO()):
                        rebuild_commands(bm, command_lines(caught.exception), 'vendored')
                    self.assertEqual(set(bm.require(outputs)), set(outputs))

    def test_begin_rejections_recover_with_returned_commands(self):
        self.build_all()
        saved_adt = self.path(SPEC_ADT).read_bytes()
        self.touch(SPEC_ADT, b'replaced adt')
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.begin('cold', {'context': True})
        message = str(caught.exception)
        self.assertTrue(message.startswith(SPEC_BUILD_HEADER), message)
        self.assertNotIn(str(self.root), message)
        commands = command_lines(caught.exception)
        self.assertIn('sources: out/integration/mock.adt changed (recorded ', message)
        self.assertIn('cold: out/integration/mock.adt depends on stale sources', message)
        self.path(SPEC_ADT).write_bytes(saved_adt)
        with contextlib.redirect_stdout(io.StringIO()):
            rebuild_commands(self.bm, commands, 'vendored')
        cold_outputs = spec_outputs('cold', spec_normalize('cold', {'context': True},
                                                           promote=True))
        self.assertEqual(set(self.bm.require(cold_outputs)), set(cold_outputs))
        (self.root / 'probe.zig').unlink()
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.begin('efi', {})
        self.assertTrue(str(caught.exception).startswith(SPEC_BUILD_HEADER))
        self.assertEqual(command_lines(caught.exception), ['sh build.sh'])
        self.touch('probe.zig', (REPO / 'probe.zig').read_bytes())
        with contextlib.redirect_stdout(io.StringIO()):
            rebuild_commands(self.bm, command_lines(caught.exception), 'vendored')
        self.assertTrue(self.bm.require([SPEC_EFI]))

    def test_missing_or_corrupt_record_commands_recover(self):
        self.build_all()
        self.record_path('cold').unlink()
        exc = self.catch(['out/virt/cold.elf'])
        self.assertEqual(problem_lines(exc), ['cold: out/manifest/cold.json missing'])
        self.assertEqual(command_lines(exc), ['python3 xnu_cold.py'])
        with contextlib.redirect_stdout(io.StringIO()):
            rebuild_commands(self.bm, command_lines(exc), 'vendored')
        self.assertEqual(set(self.bm.require(['out/virt/cold.elf'])), {'out/virt/cold.elf'})
        self.record_path('sources').write_text('{broken')
        exc = self.catch(['out/virt/cold.elf'])
        lines = problem_lines(exc)
        self.assertEqual(lines[0], 'sources: out/manifest/sources.json invalid manifest')
        commands = command_lines(exc)
        self.assertEqual(commands, ['python3 diagnostic_sources.py --entry',
                                    'python3 xnu_cold.py'])
        with contextlib.redirect_stdout(io.StringIO()):
            rebuild_commands(self.bm, commands, 'vendored')
        self.assertEqual(set(self.bm.require(['out/virt/cold.elf'])), {'out/virt/cold.elf'})

    def test_record_filesystem_failures_are_build_refusals(self):
        # The record path is a directory: begin must refuse without a traceback.
        built = self.build_all()
        self.record_path('efi').unlink()
        self.record_path('efi').mkdir()
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.begin('efi', {})
        message = str(caught.exception)
        self.assertTrue(message.startswith(SPEC_BUILD_HEADER), message)
        self.assertEqual(problem_lines(caught.exception),
                         ['efi: out/manifest/efi.json unreadable'])
        self.assertEqual(command_lines(caught.exception), ['sh build.sh'])
        self.assertNotIn(str(self.root), message)
        self.assertFalse((self.root / 'out/manifest/efi.pending.json').exists())
        result = self.run_cli(self.root, 'begin', 'efi')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count(SPEC_BUILD_HEADER), 1)
        self.assertIn('efi: out/manifest/efi.json unreadable', result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(self.root), result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertTrue(self.record_path('efi').is_dir())
        # The manifest directory itself cannot be created.
        fresh = Path(tempfile.mkdtemp(prefix='bm-dir-')).resolve()
        self.addCleanup(shutil.rmtree, fresh, True)
        shutil.copytree(template(), fresh, dirs_exist_ok=True)
        (fresh / 'out').mkdir()
        (fresh / 'out/manifest').write_text('not a directory')
        result = self.run_cli(fresh, 'begin', 'efi')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count(SPEC_BUILD_HEADER), 1)
        self.assertIn('efi: out/manifest/efi.json unreadable', result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(fresh), result.stderr)
        self.assertEqual(result.stdout, '')
        # Temporary write, replace and pending cleanup failures are refusals.
        driver = '''
import contextlib, io, json, pathlib, sys
import build_manifest
root = pathlib.Path('.').resolve()
def outcome(name, action):
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            action()
        result[name] = {'exit': 0}
    except BaseException as exc:
        result[name] = {'error': type(exc).__name__, 'text': str(exc),
                        'stdout': out.getvalue(), 'stderr': err.getvalue()}
result = {}
build_manifest.begin('efi', {})
(root/'out/c2q.efi').write_bytes(b'efi')
real_replace = build_manifest.os.replace
def deny_replace(*args, **kwargs):
    raise OSError('replace denied')
build_manifest.os.replace = deny_replace
outcome('replace', lambda: build_manifest.finish('efi', ['out/c2q.efi']))
result['after_replace'] = {
    'record': (root/'out/manifest/efi.json').exists(),
    'pending': (root/'out/manifest/efi.pending.json').exists()}
build_manifest.os.replace = real_replace
build_manifest.begin('efi', {})
real_temp = build_manifest.tempfile.NamedTemporaryFile
def deny_temp(*args, **kwargs):
    raise OSError('temp denied')
build_manifest.tempfile.NamedTemporaryFile = deny_temp
outcome('temp', lambda: build_manifest.finish('efi', ['out/c2q.efi']))
result['after_temp'] = {
    'record': (root/'out/manifest/efi.json').exists(),
    'pending': (root/'out/manifest/efi.pending.json').exists()}
build_manifest.tempfile.NamedTemporaryFile = real_temp
build_manifest.begin('efi', {})
real_unlink = pathlib.Path.unlink
def deny_pending(self, *args, **kwargs):
    if self.name.endswith('.pending.json'):
        raise PermissionError('pending denied')
    return real_unlink(self, *args, **kwargs)
pathlib.Path.unlink = deny_pending
outcome('cleanup', lambda: build_manifest.finish('efi', ['out/c2q.efi']))
pathlib.Path.unlink = real_unlink
result['after_cleanup'] = {
    'record': (root/'out/manifest/efi.json').exists(),
    'pending': (root/'out/manifest/efi.pending.json').exists()}
pending = root/'out/manifest/efi.pending.json'
if pending.exists():
    pending.unlink()
build_manifest.tempfile.NamedTemporaryFile = deny_temp
outcome('begin_temp', lambda: build_manifest.begin('efi', {}))
build_manifest.tempfile.NamedTemporaryFile = real_temp
result['after_begin_temp'] = {
    'record': (root/'out/manifest/efi.json').exists(),
    'pending': (root/'out/manifest/efi.pending.json').exists()}
print('RESULT_JSON:' + json.dumps(result))
'''
        driver_root = Path(tempfile.mkdtemp(prefix='bm-fs-')).resolve()
        self.addCleanup(shutil.rmtree, driver_root, True)
        shutil.copytree(template(), driver_root, dirs_exist_ok=True)
        payload = run_driver(self, driver_root, driver)
        for name in ('replace', 'temp', 'cleanup', 'begin_temp'):
            with self.subTest(failure=name):
                item = payload[name]
                self.assertEqual(item.get('error'), 'StaleBuild', item)
                self.assertTrue(item['text'].startswith(SPEC_BUILD_HEADER), item['text'])
                self.assertIn('efi: out/manifest/efi.json unreadable', item['text'])
                self.assertNotIn(str(driver_root), item['text'])
                self.assertEqual(item['stdout'], '')
                self.assertEqual(item['stderr'], '')
        self.assertEqual(payload['after_replace'], {'record': False, 'pending': False})
        self.assertEqual(payload['after_temp'], {'record': False, 'pending': False})
        self.assertEqual(payload['after_cleanup'], {'record': False, 'pending': True})
        self.assertEqual(payload['after_begin_temp'], {'record': False, 'pending': False})

    def test_deeply_nested_records_are_invalid_manifests(self):
        built = self.build_all()
        deep = '[' * 11000 + ']' * 11000
        self.record_path('sources').write_text(deep)
        exc = self.catch(['out/integration/mock.adt'])
        self.assertTrue(str(exc).startswith(SPEC_RUN_HEADER))
        self.assertEqual(problem_lines(exc),
                         ['sources: out/manifest/sources.json invalid manifest'])
        self.assertNotIn(str(self.root), str(exc))
        self.begin('efi', {})
        self.touch('out/c2q.efi', b'efi payload')
        (self.root / 'out/manifest/efi.pending.json').write_text(deep)
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('efi', ['out/c2q.efi'])
        self.assertTrue(str(caught.exception).startswith(SPEC_BUILD_HEADER))
        self.assertEqual(problem_lines(caught.exception),
                         ['efi: out/manifest/efi.json invalid manifest'])
        self.assertEqual(command_lines(caught.exception), ['sh build.sh'])
        self.assertFalse(self.record_path('efi').exists())
        self.assertFalse((self.root / 'out/manifest/efi.pending.json').exists())
        self.begin('efi', {})
        self.touch('out/c2q.efi', b'efi payload')
        (self.root / 'out/manifest/efi.pending.json').write_text(deep)
        result = self.run_cli(self.root, 'finish', 'efi', 'out/c2q.efi')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count(SPEC_BUILD_HEADER), 1)
        self.assertIn('efi: out/manifest/efi.json invalid manifest', result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(self.root), result.stderr)
        self.assertEqual(result.stdout, '')

    def test_cli_begin_finish_and_rejections(self):
        env = dict(os.environ)
        script = str(self.root / 'build_manifest.py')
        result = subprocess.run([sys.executable, script, 'finish', 'sources',
                                 'out/integration/mock.adt'], cwd=self.root, env=env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count(SPEC_BUILD_HEADER), 1)
        self.assertNotIn('Traceback', result.stderr)
        self.assertIn('sources: out/manifest/sources.json missing', result.stderr)
        self.assertIn('  python3 diagnostic_sources.py\n', result.stderr)
        self.assertEqual(result.stdout, '')
        (self.root / 'probe.zig').unlink()
        result = subprocess.run([sys.executable, script, 'begin', 'efi'], cwd=self.root, env=env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count(SPEC_BUILD_HEADER), 1)
        self.assertNotIn('Traceback', result.stderr)
        self.assertIn('efi: probe.zig missing', result.stderr)
        self.assertEqual(result.stdout, '')
        shutil.copyfile(REPO / 'probe.zig', self.root / 'probe.zig')
        result = subprocess.run([sys.executable, script, 'begin', 'efi'], cwd=self.root, env=env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '')
        self.touch('out/c2q.efi', b'cli efi')
        result = subprocess.run([sys.executable, script, 'finish', 'efi', 'out/c2q.efi'],
                                cwd=self.root, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.bm.require(['out/c2q.efi']))
        self.assertEqual(result.stdout, 'manifest efi image out/c2q.efi %s\n' %
                         file_digest(self.path('out/c2q.efi')))
        result = subprocess.run([sys.executable, script, 'begin', 'cold', '--queue'],
                                cwd=self.root, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('sources: out/manifest/sources.json missing', result.stderr)
        self.assertIn('  python3 xnu_cold.py --queue\n', result.stderr)
        self.assertNotIn('Traceback', result.stderr)
        result = subprocess.run([sys.executable, script, 'begin', 'unknown'], cwd=self.root,
                                env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        result = subprocess.run([sys.executable, script, 'begin', 'efi'], cwd=self.root,
                                env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run([sys.executable, script, 'finish', 'efi', '../escape'],
                                cwd=self.root, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('invalid value outputs', result.stderr)
        self.assertNotIn('Traceback', result.stderr)


class ManifestDirectoryScan(ManifestTestCase):
    """Directory enumeration is shared, explicit-stack and never silently skips."""

    def assert_refusal(self, exc, header, lines, commands, forbidden=()):
        self.assertEqual(str(exc), refusal_text(header, lines, commands))
        for item in forbidden:
            self.assertNotIn(item, str(exc))

    @staticmethod
    def cold_depends():
        return ['cold: %s depends on stale sources' % path
                for path in sorted([SPEC_ADT] + list(SPEC_O2))]

    @staticmethod
    def sim_shim():
        return (
            'import json, os\n'
            '_real = os.scandir\n'
            'blocked = set(json.loads(os.environ.get("SHIM_BLOCK", "[]")))\n'
            'def scandir(path="."):\n'
            '    if str(path) in blocked:\n'
            '        raise PermissionError(13, "Permission denied", str(path))\n'
            '    return _real(path)\n'
            'os.scandir = scandir\n')

    @unittest.skipIf(IS_ROOT, 'real permissions are not enforced for root')
    def test_real_unlistable_directories_reject_every_stage_entry(self):
        self.touch('early/hidden/new.c', b'hidden early source\n')
        self.touch('patches/hidden/new.patch', b'hidden patch\n')
        hidden_early = self.root / 'early/hidden'
        hidden_patch = self.root / 'patches/hidden'
        built = self.build_all()
        targets = self.all_targets(built)
        self.assertEqual(len(self.bm.require(targets)), 191)
        early_digest = digest(b'hidden early source\n')[:12]
        patch_digest = digest(b'hidden patch\n')[:12]

        # E: a directory the process may enter but not list.
        hidden_early.chmod(0o111)
        self.addCleanup(hidden_early.chmod, 0o755)
        self.assertEqual(set(self.bm.require([SPEC_EFI])), {SPEC_EFI})
        self.assert_refusal(self.catch(['out/virt/virt.bin']), SPEC_RUN_HEADER,
                            ['early: early/hidden unreadable'], ['sh early/build.sh'],
                            [str(self.root)])
        self.assert_refusal(self.catch([SPEC_ADT]), SPEC_RUN_HEADER,
                            ['sources: early/hidden unreadable'],
                            ['python3 diagnostic_sources.py'], [str(self.root)])
        self.assert_refusal(self.catch(['out/virt/cold.elf']), SPEC_RUN_HEADER,
                            ['sources: early/hidden unreadable',
                             'cold: early/hidden unreadable'] + self.cold_depends(),
                            ['python3 diagnostic_sources.py --entry',
                             'python3 xnu_cold.py'], [str(self.root)])
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.begin('early', {'mode': 'none'})
        self.assert_refusal(caught.exception, SPEC_BUILD_HEADER,
                            ['early: early/hidden unreadable'], ['sh early/build.sh'],
                            [str(self.root)])
        self.assertFalse((self.root / 'out/manifest/early.pending.json').exists())
        self.assertFalse(self.record_path('early').exists())
        result = self.run_cli(self.root, 'begin', 'early')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['early: early/hidden unreadable'],
            ['sh early/build.sh']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(self.root), result.stderr)
        hidden_early.chmod(0o755)
        self.begin('early', {'mode': 'none'})
        hidden_early.chmod(0o111)
        outputs = spec_outputs('early', {'mode': 'none'})
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('early', outputs)
        self.assert_refusal(caught.exception, SPEC_BUILD_HEADER,
                            ['early: early/hidden unreadable',
                             'early: early/hidden/new.c changed during build '
                             '(recorded %s, found missing)' % early_digest],
                            ['sh early/build.sh'], [str(self.root)])
        self.assertFalse(self.record_path('early').exists())
        self.assertFalse((self.root / 'out/manifest/early.pending.json').exists())
        hidden_early.chmod(0o755)
        result = self.run_cli(self.root, 'begin', 'early')
        self.assertEqual(result.returncode, 0, result.stderr)
        hidden_early.chmod(0o111)
        result = self.run_cli(self.root, 'finish', 'early', *outputs)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER,
            ['early: early/hidden unreadable',
             'early: early/hidden/new.c changed during build '
             '(recorded %s, found missing)' % early_digest],
            ['sh early/build.sh']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(self.root), result.stderr)
        hidden_early.chmod(0o755)

        # S: the same directory failure is attributed to the sources stage.
        self.build_all()
        hidden_patch.chmod(0o111)
        self.addCleanup(hidden_patch.chmod, 0o755)
        self.assertEqual(set(self.bm.require([SPEC_EFI])), {SPEC_EFI})
        self.assertEqual(set(self.bm.require(['out/virt/virt.bin'])),
                         {'out/virt/virt.bin'})
        self.assert_refusal(self.catch([SPEC_ADT]), SPEC_RUN_HEADER,
                            ['sources: patches/hidden unreadable'],
                            ['python3 diagnostic_sources.py'], [str(self.root)])
        self.assert_refusal(self.catch(['out/virt/cold.elf']), SPEC_RUN_HEADER,
                            ['sources: patches/hidden unreadable'] + self.cold_depends(),
                            ['python3 diagnostic_sources.py --entry',
                             'python3 xnu_cold.py'], [str(self.root)])
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.begin('sources', {'entry': True, 'source': 'vendored', 'xnu': False})
        self.assert_refusal(caught.exception, SPEC_BUILD_HEADER,
                            ['sources: patches/hidden unreadable'],
                            ['python3 diagnostic_sources.py --entry'], [str(self.root)])
        self.assertFalse((self.root / 'out/manifest/sources.pending.json').exists())
        self.assertFalse(self.record_path('sources').exists())
        result = self.run_cli(self.root, 'begin', 'sources', '--entry')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['sources: patches/hidden unreadable'],
            ['python3 diagnostic_sources.py --entry']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(self.root), result.stderr)
        hidden_patch.chmod(0o755)
        self.begin('sources', {'entry': True, 'source': 'vendored', 'xnu': False})
        hidden_patch.chmod(0o111)
        outputs = spec_outputs('sources', spec_normalize(
            'sources', {'entry': True, 'source': 'vendored', 'xnu': False}, promote=True))
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('sources', outputs)
        self.assert_refusal(caught.exception, SPEC_BUILD_HEADER,
                            ['sources: patches/hidden unreadable',
                             'sources: patches/hidden/new.patch changed during build '
                             '(recorded %s, found missing)' % patch_digest],
                            ['python3 diagnostic_sources.py --entry'], [str(self.root)])
        self.assertFalse(self.record_path('sources').exists())
        self.assertFalse((self.root / 'out/manifest/sources.pending.json').exists())
        hidden_patch.chmod(0o755)
        result = self.run_cli(self.root, 'begin', 'sources', '--entry')
        self.assertEqual(result.returncode, 0, result.stderr)
        hidden_patch.chmod(0o111)
        result = self.run_cli(self.root, 'finish', 'sources', *outputs)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER,
            ['sources: patches/hidden unreadable',
             'sources: patches/hidden/new.patch changed during build '
             '(recorded %s, found missing)' % patch_digest],
            ['python3 diagnostic_sources.py --entry']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(self.root), result.stderr)
        hidden_patch.chmod(0o755)

        # A zero-permission directory cannot be listed even when it is empty.
        self.build_all()
        zero = self.root / 'early/hidden0'
        zero.mkdir()
        zero.chmod(0o000)
        self.addCleanup(zero.chmod, 0o700)
        self.assert_refusal(self.catch(['out/virt/virt.bin']), SPEC_RUN_HEADER,
                            ['early: early/hidden0 unreadable'], ['sh early/build.sh'],
                            [str(self.root)])
        result = self.run_cli(self.root, 'begin', 'early')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['early: early/hidden0 unreadable'],
            ['sh early/build.sh']) + '\n')
        zero.chmod(0o755)
        dts_zero = self.root / 'dts/hidden0'
        dts_zero.mkdir()
        (dts_zero / 'extra.dts').write_bytes(b'hidden dts\n')
        dts_zero.chmod(0o000)
        self.addCleanup(dts_zero.chmod, 0o700)
        self.assert_refusal(self.catch([SPEC_ADT]), SPEC_RUN_HEADER,
                            ['sources: dts/hidden0 unreadable'],
                            ['python3 diagnostic_sources.py'], [str(self.root)])
        result = self.run_cli(self.root, 'begin', 'sources', '--entry')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['sources: dts/hidden0 unreadable'],
            ['python3 diagnostic_sources.py --entry']) + '\n')
        dts_zero.chmod(0o755)

        # The scanned base directory itself cannot be listed.
        self.build_all()
        base = self.root / 'early'
        base.chmod(0o111)
        self.addCleanup(base.chmod, 0o755)
        self.assert_refusal(self.catch(['out/virt/virt.bin']), SPEC_RUN_HEADER,
                            ['early: early unreadable'], ['sh early/build.sh'],
                            [str(self.root)])
        result = self.run_cli(self.root, 'begin', 'early')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['early: early unreadable'],
            ['sh early/build.sh']) + '\n')
        base.chmod(0o755)
        patches = self.root / 'patches'
        patches.chmod(0o111)
        self.addCleanup(patches.chmod, 0o755)
        self.assert_refusal(self.catch([SPEC_ADT]), SPEC_RUN_HEADER,
                            ['sources: patches unreadable'],
                            ['python3 diagnostic_sources.py'], [str(self.root)])
        result = self.run_cli(self.root, 'begin', 'sources', '--entry')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['sources: patches unreadable'],
            ['python3 diagnostic_sources.py --entry']) + '\n')
        patches.chmod(0o755)

    def simulated_root(self):
        root, _bm = self.fresh_records()
        self.touch_in(root, 'early/hidden/new.c', b'hidden early source\n')
        self.touch_in(root, 'patches/hidden/new.patch', b'hidden patch\n')
        make_records(root)
        return root, load_manifest(root)

    def test_simulated_unlistable_directories_without_real_permissions(self):
        shim = Path(tempfile.mkdtemp(prefix='bm-sim-')).resolve()
        self.addCleanup(shutil.rmtree, shim, True)
        (shim / 'sitecustomize.py').write_text(self.sim_shim())
        real_scandir = os.scandir
        early_digest = digest(b'hidden early source\n')[:12]
        patch_digest = digest(b'hidden patch\n')[:12]

        def library_block(blocked_path):
            state = {blocked_path}

            def denied(path='.'):
                if str(path) in state:
                    raise PermissionError(13, 'Permission denied', str(path))
                return real_scandir(path)
            return denied

        root, bm = self.simulated_root()
        os.scandir = library_block(str(root / 'early/hidden'))
        try:
            self.assert_refusal(catch_stale(bm, ['out/virt/virt.bin']), SPEC_RUN_HEADER,
                                ['early: early/hidden unreadable'], ['sh early/build.sh'],
                                [str(root)])
            self.assert_refusal(catch_stale(bm, [SPEC_ADT]), SPEC_RUN_HEADER,
                                ['sources: early/hidden unreadable'],
                                ['python3 diagnostic_sources.py'], [str(root)])
            with self.assertRaises(bm.StaleBuild) as caught:
                bm.begin('early', {'mode': 'none'})
            self.assert_refusal(caught.exception, SPEC_BUILD_HEADER,
                                ['early: early/hidden unreadable'], ['sh early/build.sh'],
                                [str(root)])
            self.assertFalse((root / 'out/manifest/early.pending.json').exists())
            self.assertFalse((root / 'out/manifest/early.json').exists())
        finally:
            os.scandir = real_scandir
        env = {'PYTHONPATH': str(shim),
               'SHIM_BLOCK': json.dumps([str(root / 'early/hidden')])}
        result = self.run_cli(root, 'begin', 'early', env=env)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['early: early/hidden unreadable'],
            ['sh early/build.sh']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(root), result.stderr)

        root, bm = self.simulated_root()
        os.scandir = library_block(str(root / 'patches/hidden'))
        try:
            self.assertEqual(set(bm.require(['out/virt/virt.bin'])),
                             {'out/virt/virt.bin'})
            self.assertEqual(set(bm.require([SPEC_EFI])), {SPEC_EFI})
            self.assert_refusal(catch_stale(bm, [SPEC_ADT]), SPEC_RUN_HEADER,
                                ['sources: patches/hidden unreadable'],
                                ['python3 diagnostic_sources.py'], [str(root)])
            with self.assertRaises(bm.StaleBuild) as caught:
                bm.begin('sources', {'entry': False, 'source': 'vendored', 'xnu': False})
            self.assert_refusal(caught.exception, SPEC_BUILD_HEADER,
                                ['sources: patches/hidden unreadable'],
                                ['python3 diagnostic_sources.py'], [str(root)])
            self.assertFalse((root / 'out/manifest/sources.pending.json').exists())
            self.assertFalse((root / 'out/manifest/sources.json').exists())
        finally:
            os.scandir = real_scandir
        env = {'PYTHONPATH': str(shim),
               'SHIM_BLOCK': json.dumps([str(root / 'patches/hidden')])}
        result = self.run_cli(root, 'begin', 'sources', '--entry', env=env)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['sources: patches/hidden unreadable'],
            ['python3 diagnostic_sources.py --entry']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(root), result.stderr)

        root, bm = self.simulated_root()
        bm.begin('early', {'mode': 'none'})
        os.scandir = library_block(str(root / 'early/hidden'))
        try:
            with self.assertRaises(bm.StaleBuild) as caught:
                bm.finish('early', spec_outputs('early', {'mode': 'none'}))
        finally:
            os.scandir = real_scandir
        self.assert_refusal(caught.exception, SPEC_BUILD_HEADER,
                            ['early: early/hidden unreadable',
                             'early: early/hidden/new.c changed during build '
                             '(recorded %s, found missing)' % early_digest],
                            ['sh early/build.sh'], [str(root)])
        result = self.run_cli(root, 'begin', 'early',
                              env={'PYTHONPATH': str(shim), 'SHIM_BLOCK': '[]'})
        self.assertEqual(result.returncode, 0, result.stderr)
        env = {'PYTHONPATH': str(shim),
               'SHIM_BLOCK': json.dumps([str(root / 'early/hidden')])}
        result = self.run_cli(root, 'finish', 'early',
                              *spec_outputs('early', {'mode': 'none'}), env=env)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER,
            ['early: early/hidden unreadable',
             'early: early/hidden/new.c changed during build '
             '(recorded %s, found missing)' % early_digest],
            ['sh early/build.sh']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(root), result.stderr)

        root, bm = self.simulated_root()
        outputs = spec_outputs('sources', spec_normalize(
            'sources', {'entry': True, 'source': 'vendored', 'xnu': False}, promote=True))
        bm.begin('sources', {'entry': True, 'source': 'vendored', 'xnu': False})
        os.scandir = library_block(str(root / 'patches/hidden'))
        try:
            with self.assertRaises(bm.StaleBuild) as caught:
                bm.finish('sources', outputs)
        finally:
            os.scandir = real_scandir
        self.assert_refusal(caught.exception, SPEC_BUILD_HEADER,
                            ['sources: patches/hidden unreadable',
                             'sources: patches/hidden/new.patch changed during build '
                             '(recorded %s, found missing)' % patch_digest],
                            ['python3 diagnostic_sources.py --entry'], [str(root)])
        result = self.run_cli(root, 'begin', 'sources', '--entry',
                              env={'PYTHONPATH': str(shim), 'SHIM_BLOCK': '[]'})
        self.assertEqual(result.returncode, 0, result.stderr)
        env = {'PYTHONPATH': str(shim),
               'SHIM_BLOCK': json.dumps([str(root / 'patches/hidden')])}
        result = self.run_cli(root, 'finish', 'sources', *outputs, env=env)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER,
            ['sources: patches/hidden unreadable',
             'sources: patches/hidden/new.patch changed during build '
             '(recorded %s, found missing)' % patch_digest],
            ['python3 diagnostic_sources.py --entry']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(root), result.stderr)

    def test_cache_directories_are_pruned_only_in_early_scan(self):
        root, bm = self.fresh_records()
        for rel in ('early/__pycache__/cached.c', 'early/nested/__pycache__/cached.c',
                    'patches/__pycache__/cached.patch'):
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b'cache')
        # E prunes cache directories, so early/ keeps its 95 inputs; S follows B
        # and recurses into every ordinary file, including patches/__pycache__.
        self.assertEqual(bm.early_files(root), spec_early_scan(root))
        self.assertEqual(len(bm.early_files(root)), 97)
        self.assertEqual(bm.source_files(root), spec_source_files(root))
        self.assertIn('patches/__pycache__/cached.patch', bm.source_files(root))
        self.assertNotIn('early/__pycache__/cached.c', bm.source_files(root))
        targets = spec_complete_targets()
        # The records were published before the cache file existed, so S refuses.
        exc = catch_stale(bm, [SPEC_ADT])
        self.assertEqual(problem_lines(exc),
                         ['sources: out/manifest/sources.json missing key inputs'])
        self.assertEqual(command_lines(exc), ['python3 diagnostic_sources.py'])
        with self.assertRaises(bm.StaleBuild):
            bm.require(targets)
        # Stages that only read E are unaffected by the cache file under patches/.
        self.assertEqual(len(bm.require(list(SPEC_EARLY_BINS))), 8)
        self.assertEqual(set(bm.require([SPEC_EFI])), {SPEC_EFI})
        # Republishing sources records the file under patches/__pycache__.
        bm.begin('sources', {'entry': True, 'source': 'vendored', 'xnu': False})
        options = spec_normalize('sources', {'entry': True, 'source': 'vendored',
                                            'xnu': False}, promote=True)
        with contextlib.redirect_stdout(io.StringIO()):
            bm.finish('sources', spec_outputs('sources', options))
        record = json.loads((root / 'out/manifest/sources.json').read_text())
        self.assertIn('patches/__pycache__/cached.patch', record['inputs'])
        self.assertFalse(any('early/__pycache__' in rel for rel in record['inputs']))
        self.assertEqual(set(bm.require(targets)), set(targets))
        # E never descends into its cache directories, even when they deny access.
        real_scandir = os.scandir
        probed = []

        def spy(path='.'):
            probed.append(str(path))
            return real_scandir(path)

        os.scandir = spy
        try:
            self.assertEqual(len(bm.require(targets)), 191)
        finally:
            os.scandir = real_scandir
        self.assertFalse(any('/early/' in path.replace('\\', '/') and '__pycache__' in path
                             for path in probed), probed[:5])
        self.assertTrue(any(path.replace('\\', '/').endswith('patches/__pycache__')
                            for path in probed), probed[:5])
        early_cache = (root / 'early/__pycache__', root / 'early/nested/__pycache__')
        for path in early_cache:
            path.chmod(0o000)
            self.addCleanup(path.chmod, 0o755)
        self.assertEqual(set(bm.require(targets)), set(targets))
        for path in early_cache:
            path.chmod(0o755)
        # An unlistable cache directory under patches/ is an S failure.
        patch_cache = root / 'patches/__pycache__'
        patch_cache.chmod(0o000)
        self.addCleanup(patch_cache.chmod, 0o755)
        exc = catch_stale(bm, [SPEC_ADT])
        self.assertEqual(str(exc), refusal_text(SPEC_RUN_HEADER,
                                                ['sources: patches/__pycache__ unreadable'],
                                                ['python3 diagnostic_sources.py']))
        result = self.run_cli(root, 'begin', 'sources', '--entry')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['sources: patches/__pycache__ unreadable'],
            ['python3 diagnostic_sources.py --entry']) + '\n')
        patch_cache.chmod(0o755)

    def test_files_in_cache_directories_reject_add_and_modify(self):
        cases = (('patches', 'cached.patch'), ('drivers', 'module.c'), ('dts', 'board.dtsi'))
        for folder, leaf in cases:
            rel = '%s/__pycache__/%s' % (folder, leaf)
            with self.subTest(added=rel):
                root, bm = self.fresh_records()
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b'first bytes\n')
                self.assertEqual(bm.source_files(root), spec_source_files(root))
                self.assertIn(rel, bm.source_files(root))
                self.assertNotIn(rel, bm.early_files(root))
                exc = catch_stale(bm, [SPEC_ADT])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER,
                    ['sources: out/manifest/sources.json missing key inputs'],
                    ['python3 diagnostic_sources.py']))
                exc = catch_stale(bm, ['out/virt/cold.elf'])
                lines = problem_lines(exc)
                self.assertEqual(lines[0],
                                 'sources: out/manifest/sources.json missing key inputs')
                self.assertTrue(all(line.startswith('cold: ') and
                                    line.endswith(' depends on stale sources')
                                    for line in lines[1:]), lines[:3])
                self.assertEqual(command_lines(exc),
                                 ['python3 diagnostic_sources.py --entry',
                                  'python3 xnu_cold.py'])
                # Republish with the file present, then rewrite its bytes.
                bm.begin('sources', {'entry': True, 'source': 'vendored', 'xnu': False})
                options = spec_normalize('sources', {'entry': True, 'source': 'vendored',
                                                    'xnu': False}, promote=True)
                with contextlib.redirect_stdout(io.StringIO()):
                    bm.finish('sources', spec_outputs('sources', options))
                record = json.loads((root / 'out/manifest/sources.json').read_text())
                self.assertIn(rel, record['inputs'])
                old_digest = digest(b'first bytes\n')[:12]
                target.write_bytes(b'second bytes\n')
                new_digest = digest(b'second bytes\n')[:12]
                exc = catch_stale(bm, [SPEC_ADT])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER,
                    ['sources: %s changed (recorded %s, found %s)' % (
                        rel, old_digest, new_digest)],
                    ['python3 diagnostic_sources.py']))
                # A rewrite between begin and finish is not published either.
                bm.begin('sources', {'entry': True, 'source': 'vendored', 'xnu': False})
                target.write_bytes(b'third bytes\n')
                expected = refusal_text(
                    SPEC_BUILD_HEADER,
                    ['sources: %s changed during build (recorded %s, found %s)' % (
                        rel, digest(b'second bytes\n')[:12], digest(b'third bytes\n')[:12])],
                    ['python3 diagnostic_sources.py --entry'])
                with self.assertRaises(bm.StaleBuild) as caught:
                    bm.finish('sources', spec_outputs('sources', options))
                self.assertEqual(str(caught.exception), expected)
                self.assertFalse((root / 'out/manifest/sources.json').exists())
                self.assertFalse((root / 'out/manifest/sources.pending.json').exists())
                # The direct CLI finishes with the same refusal.
                result = self.run_cli(root, 'begin', 'sources', '--entry')
                self.assertEqual(result.returncode, 0, result.stderr)
                target.write_bytes(b'fourth bytes\n')
                result = self.run_cli(root, 'finish', 'sources', *spec_outputs('sources', options))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, refusal_text(
                    SPEC_BUILD_HEADER,
                    ['sources: %s changed during build (recorded %s, found %s)' % (
                        rel, digest(b'third bytes\n')[:12], digest(b'fourth bytes\n')[:12])],
                    ['python3 diagnostic_sources.py --entry']) + '\n')
                self.assertNotIn('Traceback', result.stderr)
                self.assertNotIn(str(root), result.stderr)

    def test_finish_refuses_when_an_included_cache_named_file_changes(self):
        dts_a = b'/dts-v1/;\n/ {\n\tmodel = "fixture one";\n};\n'
        dts_b = b'/dts-v1/;\n/ {\n\tmodel = "fixture two";\n};\n'
        self.touch('dts/__pycache__/board.dtsi', dts_a)
        self.touch('dts/c2q.dts', b'/dts-v1/;\n/include/ "__pycache__/board.dtsi"\n')
        built = self.build_all()
        record = self.read_record('sources')
        self.assertIn('dts/__pycache__/board.dtsi', record['inputs'])
        self.assertEqual(set(self.bm.require(self.all_targets(built))),
                         set(self.all_targets(built)))
        raw = {'entry': True, 'source': 'vendored', 'xnu': False}
        options = spec_normalize('sources', raw, promote=True)
        outputs = spec_outputs('sources', options)
        self.begin('sources', raw)
        # The included file really participates in compilation: both DTC runs
        # succeed and produce different device trees.
        dtc = shutil.which('dtc')
        if dtc:
            def compile_tree():
                folder = Path(tempfile.mkdtemp(prefix='bm-dtb-')).resolve()
                self.addCleanup(shutil.rmtree, folder, True)
                blob = folder / 'c2q.dtb'
                subprocess.run([dtc, '-I', 'dts', '-O', 'dtb', '-i', str(self.root / 'dts'),
                                '-o', str(blob), str(self.root / 'dts/c2q.dts')],
                               check=True, capture_output=True, timeout=30)
                return blob.read_bytes()
            first = compile_tree()
            self.touch('dts/__pycache__/board.dtsi', dts_b)
            second = compile_tree()
            self.assertNotEqual(first, second)
        else:
            self.touch('dts/__pycache__/board.dtsi', dts_b)
        expected = ['sources: dts/__pycache__/board.dtsi changed during build '
                    '(recorded %s, found %s)' % (digest(dts_a)[:12], digest(dts_b)[:12])]
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('sources', outputs)
        self.assertEqual(str(caught.exception), refusal_text(
            SPEC_BUILD_HEADER, expected, ['python3 diagnostic_sources.py --entry']))
        self.assertFalse(self.record_path('sources').exists())
        self.assertFalse((self.root / 'out/manifest/sources.pending.json').exists())
        exc = self.catch([SPEC_ADT])
        self.assertEqual(problem_lines(exc),
                         ['sources: out/manifest/sources.json missing'])
        # The same refusal through the direct CLI.
        result = self.run_cli(self.root, 'begin', 'sources', '--entry')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.touch('dts/__pycache__/board.dtsi', dts_a)
        result = self.run_cli(self.root, 'finish', 'sources', *outputs)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER,
            ['sources: dts/__pycache__/board.dtsi changed during build '
             '(recorded %s, found %s)' % (digest(dts_b)[:12], digest(dts_a)[:12])],
            ['python3 diagnostic_sources.py --entry']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(self.root), result.stderr)

    def test_nested_tree_inputs_are_recorded_and_recover(self):
        depth = 60
        for folder, leaf, stage, raw in (
                ('early', 'nested.c', 'early', {'mode': 'xnu'}),
                ('patches', 'nested.patch', 'sources',
                 {'entry': True, 'source': 'vendored', 'xnu': False})):
            with self.subTest(folder=folder):
                root = Path(tempfile.mkdtemp(prefix='bm-nest-')).resolve()
                self.addCleanup(shutil.rmtree, root, True)
                shutil.copytree(template(), root, dirs_exist_ok=True)
                deep_rel = folder + '/' + 'a/' * depth + leaf
                make_deep_tree(root / folder, depth, leaf)
                bm, built = make_records(root)
                options = spec_normalize(stage, raw, promote=True)
                outputs = spec_outputs(stage, options)
                record = json.loads((root / 'out/manifest/sources.json').read_text())
                self.assertIn(deep_rel, record['inputs'])
                if folder == 'early':
                    self.assertIn(deep_rel, bm.early_files(root))
                else:
                    self.assertIn(deep_rel, bm.source_files(root))
                self.assertEqual(len(bm.require(outputs)), len(outputs))
                bm.begin(stage, raw)
                buffer = io.StringIO()
                with contextlib.redirect_stdout(buffer):
                    bm.finish(stage, outputs)
                self.assertEqual(len(buffer.getvalue().splitlines()), len(outputs))
                self.assertEqual(set(bm.require(outputs)), set(outputs))

    def test_deep_directory_scan_uses_explicit_stack(self):
        depth = 1010
        configs = (
            ('early', 'deep.c', 'early', {'mode': 'xnu'}, ['--xnu'],
             ['python3 diagnostic_sources.py --xnu', 'sh early/build.sh --xnu'],
             ['early: out/integration/mock.adt depends on stale sources',
              'early: out/xnu-objects/bcopy.o depends on stale sources']),
            ('patches', 'deep.patch', 'sources',
             {'entry': True, 'source': 'vendored', 'xnu': False}, ['--entry'],
             ['python3 diagnostic_sources.py --entry'], []),
        )
        for folder, leaf, stage, raw, flags, commands, extra in configs:
            with self.subTest(folder=folder):
                options = spec_normalize(stage, raw, promote=True)
                outputs = spec_outputs(stage, options)
                deep_rel = folder + '/' + 'a/' * depth + leaf
                chain_rel = folder + '/' + 'a/' * depth
                deep_pattern = folder + r'/(?:a/)*a'
                prefixes = ['sources', 'early'] if folder == 'early' else ['sources']

                def make_root():
                    root = Path(tempfile.mkdtemp(prefix='bm-deep-')).resolve()
                    self.addCleanup(shutil.rmtree, root, True)
                    shutil.copytree(template(), root, dirs_exist_ok=True)
                    self.addCleanup(remove_deep_tree, root / folder, depth)
                    return root

                def stderr_pattern(header):
                    body = ['  %s: %s unreadable' % (prefix, deep_pattern)
                            for prefix in prefixes] + ['  ' + line for line in extra]
                    body.append(SPEC_REBUILD_HEADER)
                    body.extend('  ' + command for command in commands)
                    return '^' + re.escape(header) + '\n' + '\n'.join(body) + '\n$'

                root = make_root()
                bm = load_manifest(root)
                limit = os.pathconf(root, 'PC_PATH_MAX') if hasattr(os, 'pathconf') \
                    else 65536
                reachable = len(str(root / chain_rel)) + len(leaf) + 2 < limit
                if reachable:
                    make_deep_tree(root / folder, depth, leaf)
                    bm, built = make_records(root)
                    targets = complete_targets(bm)
                    self.assertEqual(len(bm.require(targets)), 191)
                    if folder == 'early':
                        self.assertIn(deep_rel, bm.early_files(root))
                        self.assertNotIn(deep_rel, bm.source_files(root))
                    else:
                        self.assertIn(deep_rel, bm.source_files(root))
                    inputs = bm.expected_inputs('sources', spec_normalize(
                        'sources', {'entry': True, 'source': 'vendored', 'xnu': False},
                        promote=True), root)
                    self.assertIn(deep_rel, inputs)
                    record = json.loads((root / 'out/manifest/sources.json').read_text())
                    self.assertIn(deep_rel, record['inputs'])
                    if stage == 'early':
                        record = json.loads((root / 'out/manifest/early.json').read_text())
                        self.assertIn(deep_rel, record['inputs'])
                    bm.begin(stage, raw)
                    buffer = io.StringIO()
                    with contextlib.redirect_stdout(buffer):
                        bm.finish(stage, outputs)
                    self.assertEqual(len(buffer.getvalue().splitlines()), len(outputs))
                    self.assertEqual(set(bm.require(outputs)), set(outputs))
                    result = self.run_cli(root, 'begin', stage, *flags)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    result = self.run_cli(root, 'finish', stage, *outputs)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(len(result.stdout.splitlines()), len(outputs))
                else:
                    make_records(root)
                    bm.begin(stage, raw)
                    make_deep_tree(root / folder, depth, leaf)
                    with self.assertRaises(bm.StaleBuild) as caught:
                        bm.finish(stage, outputs)
                    message = str(caught.exception)
                    self.assertTrue(message.startswith(SPEC_BUILD_HEADER), message)
                    lines = problem_lines(caught.exception)
                    self.assertEqual(len(lines), len(prefixes) + len(extra), lines[:2])
                    for index, prefix in enumerate(prefixes):
                        self.assertRegex(lines[index],
                                         r'^%s: %s unreadable$' % (prefix, deep_pattern))
                    self.assertEqual(lines[len(prefixes):], extra)
                    self.assertEqual(command_lines(caught.exception), commands)
                    self.assertNotIn(str(root), message)
                    self.assertFalse((root / 'out/manifest' / (stage + '.json')).exists())
                    result = self.run_cli(root, 'begin', stage, *flags)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, '')
                    self.assertEqual(result.stderr.count(SPEC_BUILD_HEADER), 1)
                    self.assertRegex(result.stderr, stderr_pattern(SPEC_BUILD_HEADER))
                    self.assertNotIn('Traceback', result.stderr)
                    self.assertNotIn(str(root), result.stderr)
                    cli_root = make_root()
                    cli_bm = make_records(cli_root)[0]
                    result = self.run_cli(cli_root, 'begin', stage, *flags)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    make_deep_tree(cli_root / folder, depth, leaf)
                    result = self.run_cli(cli_root, 'finish', stage, *outputs)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, '')
                    self.assertEqual(result.stderr.count(SPEC_BUILD_HEADER), 1)
                    self.assertRegex(result.stderr, stderr_pattern(SPEC_BUILD_HEADER))
                    self.assertNotIn('Traceback', result.stderr)
                    self.assertNotIn(str(cli_root), result.stderr)
                    self.assertNotIn('RecursionError', result.stderr)

    @staticmethod
    def touch_in(root, rel, data):
        target = Path(root) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target



class ManifestDiagnostics(ManifestTestCase):
    """External text passes one check before it can appear in a diagnostic."""

    def assert_diagnostic(self, exc, header, lines, commands, forbidden=()):
        self.assertEqual(str(exc), refusal_text(header, lines, commands))
        for item in forbidden:
            self.assertNotIn(item, str(exc))

    def test_record_and_pending_text_is_checked_before_diagnostics(self):
        root, bm = self.fresh_records()
        unsafe = 'early/ok\n' + str(root) + '/leak'
        root_text = str(root)
        record_path = root / 'out/manifest/sources.json'
        original = record_path.read_text()

        def mutate(mutator):
            data = json.loads(original)
            mutator(data)
            return json.dumps(data, indent=2, sort_keys=True) + '\n'

        record_cases = [
            ('inputs key newline',
             mutate(lambda r, k=unsafe: r['inputs'].__setitem__(k, '0' * 64)),
             'unexpected key inputs'),
            ('inputs key absolute',
             mutate(lambda r, k=root_text + '/leak.c': r['inputs'].__setitem__(k, '0' * 64)),
             'invalid value inputs'),
            ('inputs key parent',
             mutate(lambda r: r['inputs'].__setitem__('early/../escape.c', '0' * 64)),
             'invalid value inputs'),
            ('inputs key surrogate',
             mutate(lambda r: r['inputs'].__setitem__('\ud800', '0' * 64)),
             'invalid value inputs'),
            ('inputs key control',
             mutate(lambda r: r['inputs'].__setitem__('early/bad\x01.c', '0' * 64)),
             'unexpected key inputs'),
            ('inputs value newline',
             mutate(lambda r, k=unsafe: r['inputs'].__setitem__('board.toml', k)),
             'invalid value inputs'),
            ('inputs value absolute',
             mutate(lambda r, k=root_text + '/leak': r['inputs'].__setitem__('board.toml', k)),
             'invalid value inputs'),
            ('outputs key newline',
             mutate(lambda r, k=unsafe: r['outputs'].__setitem__(k, '0' * 64)),
             'unexpected key outputs'),
            ('outputs key absolute',
             mutate(lambda r, k=root_text + '/leak.o': r['outputs'].__setitem__(k, '0' * 64)),
             'invalid value outputs'),
            ('outputs value newline',
             mutate(lambda r, k=unsafe: r['outputs'].__setitem__(SPEC_ADT, k)),
             'invalid value outputs'),
            ('outputs value absolute',
             mutate(lambda r, k=root_text + '/fake': r['outputs'].__setitem__(SPEC_ADT, k)),
             'invalid value outputs'),
            ('options key newline',
             mutate(lambda r, k=unsafe: r['options'].__setitem__(k, True)),
             'unexpected key options'),
            ('options value newline',
             mutate(lambda r, k=unsafe: r['options'].__setitem__('source', k)),
             'invalid value options'),
            ('options value absolute',
             mutate(lambda r, k=root_text + '/leak': r['options'].__setitem__('source', k)),
             'invalid value options'),
            ('options not object',
             mutate(lambda r, k=unsafe: r.__setitem__('options', [k])),
             'invalid value options'),
            ('stage value newline',
             mutate(lambda r, k=unsafe: r.__setitem__('stage', k)),
             'stage mismatch (expected sources, found <invalid>)'),
            ('stage value absolute',
             mutate(lambda r, k=root_text + '/leak': r.__setitem__('stage', k)),
             'stage mismatch (expected sources, found <invalid>)'),
            ('stage value list',
             mutate(lambda r, k=unsafe: r.__setitem__('stage', [k])),
             'invalid value stage'),
            ('schema value newline',
             mutate(lambda r, k=unsafe: r.__setitem__('schema_version', k)),
             'invalid value schema_version'),
            ('kind key newline',
             mutate(lambda r, k=unsafe: r.__setitem__(k, 'x')),
             'unexpected key <invalid>'),
            ('kind field newline value',
             mutate(lambda r, k=unsafe: r.__setitem__('kind', k)),
             'unexpected key kind'),
            ('inputs not object',
             mutate(lambda r, k=unsafe: r.__setitem__('inputs', [k])),
             'invalid value inputs'),
            ('outputs not object',
             mutate(lambda r, k=unsafe: r.__setitem__('outputs', {k: 1})),
             'invalid value outputs'),
        ]
        forbidden = (unsafe, root_text, '/leak', 'escape.c', '\ud800', '\x01')
        for name, text, reason in record_cases:
            with self.subTest(library=name):
                record_path.write_text(text)
                exc = catch_stale(bm, [SPEC_ADT])
                self.assert_diagnostic(exc, SPEC_RUN_HEADER,
                                       ['sources: out/manifest/sources.json ' + reason],
                                       ['python3 diagnostic_sources.py'], forbidden)
        for name, text, reason in record_cases:
            with self.subTest(cli=name):
                record_path.write_text(text)
                result = self.run_cli(root, 'begin', 'early', '--xnu')
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, refusal_text(
                    SPEC_BUILD_HEADER,
                    ['sources: out/manifest/sources.json ' + reason,
                     'early: out/integration/mock.adt depends on stale sources',
                     'early: out/xnu-objects/bcopy.o depends on stale sources'],
                    ['python3 diagnostic_sources.py --xnu',
                     'sh early/build.sh --xnu']) + '\n')
                self.assertNotIn('Traceback', result.stderr)
                for item in forbidden:
                    self.assertNotIn(item, result.stderr)
        record_path.write_text(original)

        pending_path = root / 'out/manifest/efi.pending.json'
        pending_cases = [
            ('inputs key newline',
             lambda d, k=unsafe: d['inputs'].__setitem__(k, '0' * 64),
             'invalid value inputs'),
            ('inputs key absolute',
             lambda d, k=root_text + '/leak.c': d['inputs'].__setitem__(k, '0' * 64),
             'invalid value inputs'),
            ('inputs key parent',
             lambda d: d['inputs'].__setitem__('early/../escape.c', '0' * 64),
             'invalid value inputs'),
            ('inputs key surrogate',
             lambda d: d['inputs'].__setitem__('\ud800', '0' * 64),
             'invalid value inputs'),
            ('inputs key control',
             lambda d: d['inputs'].__setitem__('early/bad\x01.c', '0' * 64),
             'invalid value inputs'),
            ('inputs value newline',
             lambda d, k=unsafe: d['inputs'].__setitem__('probe.zig', k),
             'invalid value inputs'),
            ('inputs value absolute',
             lambda d, k=root_text + '/leak': d['inputs'].__setitem__('probe.zig', k),
             'invalid value inputs'),
            ('options key newline',
             lambda d, k=unsafe: d.__setitem__('options', {k: True}),
             'unexpected key options'),
            ('options not object',
             lambda d, k=unsafe: d.__setitem__('options', [k]),
             'invalid value options'),
            ('stage value newline',
             lambda d, k=unsafe: d.__setitem__('stage', k),
             'stage mismatch (expected efi, found <invalid>)'),
            ('stage value absolute',
             lambda d, k=root_text + '/leak': d.__setitem__('stage', k),
             'stage mismatch (expected efi, found <invalid>)'),
            ('schema value newline',
             lambda d, k=unsafe: d.__setitem__('schema_version', k),
             'invalid value schema_version'),
            ('extra key newline',
             lambda d, k=unsafe: d.__setitem__(k, 'x'),
             'unexpected key <invalid>'),
            ('kind field newline value',
             lambda d, k=unsafe: d.__setitem__('kind', k),
             'unexpected key kind'),
            ('inputs not object',
             lambda d, k=unsafe: d.__setitem__('inputs', [k]),
             'invalid value inputs'),
        ]
        for name, damage, reason in pending_cases:
            with self.subTest(library_pending=name):
                bm.begin('efi', {})
                data = json.loads(pending_path.read_text())
                damage(data)
                pending_path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
                with self.assertRaises(bm.StaleBuild) as caught:
                    bm.finish('efi', [SPEC_EFI])
                self.assert_diagnostic(caught.exception, SPEC_BUILD_HEADER,
                                       ['efi: out/manifest/efi.json ' + reason],
                                       ['sh build.sh'], forbidden)
                self.assertFalse((root / 'out/manifest/efi.json').exists())
                self.assertFalse(pending_path.exists())
            with self.subTest(cli_pending=name):
                bm.begin('efi', {})
                data = json.loads(pending_path.read_text())
                damage(data)
                pending_path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
                result = self.run_cli(root, 'finish', 'efi', SPEC_EFI)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, refusal_text(
                    SPEC_BUILD_HEADER, ['efi: out/manifest/efi.json ' + reason],
                    ['sh build.sh']) + '\n')
                self.assertNotIn('Traceback', result.stderr)
                for item in forbidden:
                    self.assertNotIn(item, result.stderr)

        for name, value in (('newline', unsafe), ('absolute', root_text + '/leak')):
            with self.subTest(early_pending_options=name):
                outputs = spec_outputs('early', {'mode': 'none'})
                bm.begin('early', {'mode': 'none'})
                early_pending = root / 'out/manifest/early.pending.json'
                data = json.loads(early_pending.read_text())
                data['options'] = {'mode': value}
                early_pending.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
                with self.assertRaises(bm.StaleBuild) as caught:
                    bm.finish('early', outputs)
                self.assert_diagnostic(caught.exception, SPEC_BUILD_HEADER,
                                       ['early: out/manifest/early.json invalid value options'],
                                       ['sh early/build.sh'], forbidden)
                bm.begin('early', {'mode': 'none'})
                data = json.loads(early_pending.read_text())
                data['options'] = {'mode': value}
                early_pending.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
                result = self.run_cli(root, 'finish', 'early', *outputs)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, refusal_text(
                    SPEC_BUILD_HEADER,
                    ['early: out/manifest/early.json invalid value options'],
                    ['sh early/build.sh']) + '\n')
                self.assertNotIn('Traceback', result.stderr)
                for item in forbidden:
                    self.assertNotIn(item, result.stderr)

    def test_cli_arguments_scan_text_and_manifest_output_never_echo_unsafe_text(self):
        root, bm = self.fresh_records()
        unsafe = 'early/ok\n' + str(root) + '/leak'
        root_text = str(root)
        bm.begin('efi', {})
        result = self.run_cli(root, 'finish', 'efi', unsafe)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        # A canonical relative argument is accepted as an output key name and
        # refused as an unexpected key; the diagnostic never echoes it.
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER,
            ['efi: out/manifest/efi.json missing key outputs',
             'efi: out/manifest/efi.json unexpected key outputs'],
            ['sh build.sh']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(unsafe, result.stderr)
        self.assertNotIn(root_text, result.stderr)
        for argv, message in (
                (('begin', 'sources', '--entry', unsafe), 'Unknown option <invalid>\n'),
                (('begin', unsafe), 'Unknown build stage: <invalid>\n'),
                (('begin', 'early', unsafe), 'Invalid early options\n')):
            with self.subTest(argv=argv[:2]):
                result = self.run_cli(root, *argv)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, message)
                self.assertNotIn(unsafe, result.stderr)
                self.assertNotIn(root_text, result.stderr)
        for value, message in (
                (unsafe, 'Unknown manifest target'),
                (root_text + '/leak', 'Invalid manifest target'),
                ('early/../leak', 'Invalid manifest target'),
                ('\ud800', 'Invalid manifest target'),
                ('generated: ' + root_text + '/leak', 'Unknown manifest target'),
                ('x\u2028leak', 'Unknown manifest target')):
            with self.subTest(target=value[:8]):
                with self.assertRaises(ValueError) as caught:
                    bm.require([value])
                self.assertEqual(str(caught.exception), message)
                self.assertNotIn(root_text, str(caught.exception))
                self.assertNotIn(value, str(caught.exception))
        with self.assertRaises(ValueError) as caught:
            bm.begin('early', {'mode': unsafe})
        self.assertEqual(str(caught.exception), 'Invalid manifest option mode')
        with self.assertRaises(ValueError) as caught:
            bm.begin('early', {'mode': 'none', 'extra': unsafe})
        self.assertEqual(str(caught.exception), 'Invalid manifest option keys')

        # Names with newlines or control characters are canonical POSIX paths,
        # so they are valid inputs of E and S; diagnostics hide them behind the
        # record path and a fixed reason instead of rejecting the record.
        (root / 'early/bad\nname.c').write_bytes(b'x')
        (root / 'early/ctrl\x01.h').write_bytes(b'y')
        (root / 'early/sub\nname').mkdir()
        (root / 'early/sub\nname/inner.c').write_bytes(b'z')
        self.assertEqual(bm.early_files(root), spec_early_scan(root))
        self.assertEqual(len(bm.early_files(root)), 100)
        forbidden = (root_text, 'bad\nname', 'ctrl\x01', 'sub\nname')
        exc = catch_stale(bm, ['out/virt/virt.bin'])
        self.assertEqual(str(exc), refusal_text(
            SPEC_RUN_HEADER, ['early: out/manifest/early.json missing key inputs'],
            ['sh early/build.sh']))
        for item in forbidden:
            self.assertNotIn(item, str(exc))
        bm.begin('early', {'mode': 'none'})
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            bm.finish('early', spec_outputs('early', {'mode': 'none'}))
        self.assertNotIn('bad\nname', buffer.getvalue())
        self.assertEqual(set(bm.require(['out/virt/virt.bin'])), {'out/virt/virt.bin'})
        saved = (root / 'early/bad\nname.c').read_bytes()
        (root / 'early/bad\nname.c').write_bytes(b'changed')
        exc = catch_stale(bm, ['out/virt/virt.bin'])
        self.assertEqual(str(exc), refusal_text(
            SPEC_RUN_HEADER, ['early: out/manifest/early.json invalid value inputs'],
            ['sh early/build.sh']))
        for item in forbidden:
            self.assertNotIn(item, str(exc))
        result = self.run_cli(root, 'finish', 'early',
                              *spec_outputs('early', {'mode': 'none'}))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['early: out/manifest/early.json missing'],
            ['sh early/build.sh']) + '\n')
        self.assertNotIn('bad\nname', result.stderr)
        (root / 'early/bad\nname.c').write_bytes(saved)
        self.assertEqual(set(bm.require(['out/virt/virt.bin'])), {'out/virt/virt.bin'})
        (root / 'early/bad\nname.c').unlink()
        exc = catch_stale(bm, ['out/virt/virt.bin'])
        self.assertEqual(str(exc), refusal_text(
            SPEC_RUN_HEADER, ['early: out/manifest/early.json unexpected key inputs'],
            ['sh early/build.sh']))
        for rel in ('early/ctrl\x01.h', 'early/sub\nname/inner.c'):
            (root / rel).unlink()
        (root / 'early/sub\nname').rmdir()
        bm.begin('early', {'mode': 'none'})
        with contextlib.redirect_stdout(io.StringIO()):
            bm.finish('early', spec_outputs('early', {'mode': 'none'}))
        self.assertEqual(set(bm.require(['out/virt/virt.bin'])), {'out/virt/virt.bin'})

        (root / 'patches/x\nname.patch').write_bytes(b'patch\n')
        (root / 'dts/sub\nname').mkdir()
        (root / 'dts/sub\nname/x.dts').write_bytes(b'dts\n')
        self.assertEqual(bm.source_files(root), spec_source_files(root))
        for rel in ('patches/x\nname.patch', 'dts/sub\nname/x.dts'):
            self.assertIn(rel, bm.source_files(root))
        exc = catch_stale(bm, [SPEC_ADT])
        self.assertEqual(str(exc), refusal_text(
            SPEC_RUN_HEADER, ['sources: out/manifest/sources.json missing key inputs'],
            ['python3 diagnostic_sources.py']))
        for item in (root_text, 'x\nname', 'sub\nname'):
            self.assertNotIn(item, str(exc))
        raw = {'entry': True, 'source': 'vendored', 'xnu': False}
        bm.begin('sources', raw)
        outputs = spec_outputs('sources', spec_normalize('sources', raw, promote=True))
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            bm.finish('sources', outputs)
        self.assertNotIn('x\nname', buffer.getvalue())
        self.assertNotIn('sub\nname', buffer.getvalue())
        self.assertEqual(set(bm.require([SPEC_ADT])), {SPEC_ADT})
        (root / 'dts/sub\nname/x.dts').write_bytes(b'changed\n')
        exc = catch_stale(bm, [SPEC_ADT])
        self.assertEqual(str(exc), refusal_text(
            SPEC_RUN_HEADER, ['sources: out/manifest/sources.json invalid value inputs'],
            ['python3 diagnostic_sources.py']))
        for item in (root_text, 'x\nname', 'sub\nname'):
            self.assertNotIn(item, str(exc))
        (root / 'dts/sub\nname/x.dts').unlink()
        (root / 'dts/sub\nname').rmdir()
        (root / 'patches/x\nname.patch').unlink()
        bm.begin('sources', raw)
        with contextlib.redirect_stdout(io.StringIO()):
            bm.finish('sources', outputs)
        self.assertEqual(set(bm.require([SPEC_ADT])), {SPEC_ADT})

        # A name that appears during the build is refused before any record or
        # manifest line is written, and the new name is never echoed.
        bm.begin('sources', raw)
        for rel in ('patches/late\nname.patch', 'patches/late\u2028name.patch'):
            with self.subTest(late=rel[:12]):
                target = root / rel
                created = not target.exists()
                if created:
                    target.write_bytes(b'x')
                buffer = io.StringIO()
                with self.assertRaises(bm.StaleBuild) as caught:
                    with contextlib.redirect_stdout(buffer):
                        bm.finish('sources', outputs)
                self.assertEqual(buffer.getvalue(), '')
                self.assertEqual(str(caught.exception), refusal_text(
                    SPEC_BUILD_HEADER,
                    ['sources: out/manifest/sources.json invalid value inputs'],
                    ['python3 diagnostic_sources.py --entry']))
                for item in (root_text, 'late\nname', 'late\u2028name', '\u2028'):
                    self.assertNotIn(item, str(caught.exception))
                self.assertFalse((root / 'out/manifest/sources.json').exists())
                self.assertFalse((root / 'out/manifest/sources.pending.json').exists())
                target.unlink()
                bm.begin('sources', raw)

        # The published manifest line has fixed stage and kind fields.
        bm.begin('efi', {})
        result = self.run_cli(root, 'finish', 'efi', SPEC_EFI)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'manifest efi image out/c2q.efi %s\n' %
                         digest((root / SPEC_EFI).read_bytes()))

    def test_unconfirmed_recorded_keys_never_reach_diagnostics(self):
        root, bm = self.fresh_records()
        root_text = str(root)
        pending_path = root / 'out/manifest/efi.pending.json'
        record_path = root / 'out/manifest/sources.json'
        original_record = record_path.read_text()
        leak = root_text + '/leak.c'
        # Keys that are canonical relative paths pass record validity (spec B)
        # and are refused as unexpected keys; invalid shapes are refused as
        # invalid values.  Neither reason ever echoes the key.
        variants = (
            ('space absolute', 'generated: ' + leak, 'unexpected key inputs',
             'unexpected key outputs'),
            ('line separator', 'x\u2028' + leak, 'unexpected key inputs',
             'unexpected key outputs'),
            ('paragraph separator', 'x\u2029' + leak, 'unexpected key inputs',
             'unexpected key outputs'),
            ('next line', 'x\u0085' + leak, 'unexpected key inputs',
             'unexpected key outputs'),
            ('tab', 'x\t' + leak, 'unexpected key inputs', 'unexpected key outputs'),
            ('bidi override', 'x\u202e' + leak, 'unexpected key inputs',
             'unexpected key outputs'),
            ('drive', 'C:/' + root_text.lstrip('/') + '/leak.c', 'invalid value inputs',
             'invalid value outputs'),
            ('file url', 'file://' + root_text.lstrip('/') + '/leak.c', 'invalid value inputs',
             'invalid value outputs'),
            ('absolute', leak, 'invalid value inputs', 'invalid value outputs'),
            ('parent', 'early/../' + root_text.lstrip('/') + '/leak.c', 'invalid value inputs',
             'invalid value outputs'),
        )
        forbidden = (root_text, root.name, '/leak.c', 'leak.c', 'generated:', '\u2028', '\u2029',
                     '\u0085', '\u202e', '\t')
        for name, key, record_reason, output_reason in variants:
            with self.subTest(library_pending=name):
                bm.begin('efi', {})
                data = json.loads(pending_path.read_text())
                data['inputs'][key] = '0' * 64
                pending_path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
                with self.assertRaises(bm.StaleBuild) as caught:
                    bm.finish('efi', [SPEC_EFI])
                text = str(caught.exception)
                self.assertEqual(text, refusal_text(
                    SPEC_BUILD_HEADER, ['efi: out/manifest/efi.json invalid value inputs'],
                    ['sh build.sh']))
                for item in forbidden:
                    self.assertNotIn(item, text)
                self.assertFalse((root / 'out/manifest/efi.json').exists())
                self.assertFalse(pending_path.exists())
            with self.subTest(cli_pending=name):
                bm.begin('efi', {})
                data = json.loads(pending_path.read_text())
                data['inputs'][key] = '0' * 64
                pending_path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
                result = self.run_cli(root, 'finish', 'efi', SPEC_EFI)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, refusal_text(
                    SPEC_BUILD_HEADER, ['efi: out/manifest/efi.json invalid value inputs'],
                    ['sh build.sh']) + '\n')
                self.assertNotIn('Traceback', result.stderr)
                for item in forbidden:
                    self.assertNotIn(item, result.stderr)
            with self.subTest(library_record=name):
                record = json.loads(original_record)
                record['inputs'][key] = '0' * 64
                record_path.write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')
                exc = catch_stale(bm, [SPEC_ADT])
                text = str(exc)
                self.assertEqual(text, refusal_text(
                    SPEC_RUN_HEADER,
                    ['sources: out/manifest/sources.json ' + record_reason],
                    ['python3 diagnostic_sources.py']))
                for item in forbidden:
                    self.assertNotIn(item, text)
            with self.subTest(cli_record=name):
                result = self.run_cli(root, 'begin', 'early', '--upstream')
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, refusal_text(
                    SPEC_BUILD_HEADER,
                    ['sources: out/manifest/sources.json ' + record_reason,
                     'early: out/integration/mock.adt depends on stale sources'],
                    ['python3 diagnostic_sources.py', 'sh early/build.sh --upstream'])+ '\n')
                self.assertNotIn('Traceback', result.stderr)
                for item in forbidden:
                    self.assertNotIn(item, result.stderr)
            with self.subTest(library_outputs=name):
                record = json.loads(original_record)
                record['outputs'][key + '.o'] = '0' * 64
                record_path.write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')
                exc = catch_stale(bm, [SPEC_ADT])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER,
                    ['sources: out/manifest/sources.json ' + output_reason],
                    ['python3 diagnostic_sources.py']))
                for item in forbidden:
                    self.assertNotIn(item, str(exc))
        record_path.write_text(original_record)

        # Legal keys keep their relative paths when a normal input is removed or renamed.
        early = root / 'early/cold.S'
        renamed = root / 'early/cold_renamed.S'
        saved_early = early.read_bytes()
        old_short = digest(saved_early)[:12]
        bm.begin('early', {'mode': 'none'})
        early.unlink()
        outputs = spec_outputs('early', {'mode': 'none'})
        with self.assertRaises(bm.StaleBuild) as caught:
            bm.finish('early', outputs)
        self.assertEqual(str(caught.exception), refusal_text(
            SPEC_BUILD_HEADER,
            ['early: early/cold.S changed during build (recorded %s, found missing)' %
             old_short],
            ['sh early/build.sh']))
        self.assertFalse((root / 'out/manifest/early.json').exists())
        early.write_bytes(saved_early)
        bm.begin('early', {'mode': 'none'})
        early.rename(renamed)
        with self.assertRaises(bm.StaleBuild) as caught:
            bm.finish('early', outputs)
        self.assertEqual(str(caught.exception), refusal_text(
            SPEC_BUILD_HEADER,
            ['early: early/cold.S changed during build (recorded %s, found missing)' %
             old_short,
             'early: early/cold_renamed.S changed during build (recorded missing, found %s)' %
             old_short],
            ['sh early/build.sh']))
        renamed.rename(early)
        # A deleted or modified fixed dependency is still named by its relative path.
        board = root / 'board.toml'
        saved_board = board.read_bytes()
        board.write_bytes(saved_board + b'\n# changed\n')
        exc = catch_stale(bm, [SPEC_ADT])
        self.assertEqual(str(exc), refusal_text(
            SPEC_RUN_HEADER,
            ['sources: board.toml changed (recorded %s, found %s)' % (
                digest(saved_board)[:12], digest(saved_board + b'\n# changed\n')[:12])],
            ['python3 diagnostic_sources.py']))
        board.write_bytes(saved_board)
        self.assertEqual(set(bm.require([SPEC_ADT])), {SPEC_ADT})
        board.unlink()
        exc = catch_stale(bm, [SPEC_ADT])
        self.assertEqual(str(exc), refusal_text(
            SPEC_RUN_HEADER, ['sources: board.toml missing'],
            ['python3 diagnostic_sources.py']))
        board.write_bytes(saved_board)
        self.assertEqual(set(bm.require([SPEC_ADT])), {SPEC_ADT})
        # A staged key in the allowed E/S shapes is still confirmed and echoed
        # with the fixed reason and the recorded digest.
        sources_raw = {'entry': True, 'source': 'vendored', 'xnu': False}
        sources_pending = root / 'out/manifest/sources.pending.json'
        bm.begin('sources', sources_raw)
        data = json.loads(sources_pending.read_text())
        data['inputs']['patches/ghost.patch'] = '0' * 64
        sources_pending.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
        with self.assertRaises(bm.StaleBuild) as caught:
            bm.finish('sources', spec_outputs(
                'sources', spec_normalize('sources', sources_raw, promote=True)))
        self.assertEqual(str(caught.exception), refusal_text(
            SPEC_BUILD_HEADER,
            ['sources: patches/ghost.patch changed during build '
             '(recorded %s, found missing)' % ('0' * 12)],
            ['python3 diagnostic_sources.py --entry']))
        self.assertFalse(record_path.exists())
        self.assertFalse(sources_pending.exists())

    def test_specification_name_characters_are_valid_and_visible(self):
        """Spaces, CJK, @ and + are ordinary name characters in S and E."""
        cases = (
            ('early/board v2.h', 'early', ('sources', 'cold', 'smp', 'early')),
            ('patches/补丁.patch', 'sources', ('sources',)),
            ('drivers/serial@0.c', 'sources', ('sources',)),
            ('dts/board+2.dtsi', 'sources', ('sources',)),
        )

        def republish(bm, root):
            for name in ('sources', 'cold', 'smp', 'early', 'efi'):
                raw = SPEC_FULL_RAW[name]
                bm.begin(name, raw)
                options = spec_normalize(name, raw, promote=True)
                with contextlib.redirect_stdout(io.StringIO()):
                    bm.finish(name, spec_outputs(name, options))

        for rel, owner, consumers in cases:
            with self.subTest(stable=rel):
                root, bm = self.fresh_records()
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b'original\n')
                republish(bm, root)
                targets = []
                for name in ('sources', 'cold', 'smp', 'early', 'efi'):
                    raw = SPEC_FULL_RAW[name]
                    targets.extend(spec_outputs(name, spec_normalize(name, raw, promote=True)))
                self.assertEqual(set(bm.require(targets)), set(targets))
                for name in ('sources', 'cold', 'smp', 'early', 'efi'):
                    raw = SPEC_FULL_RAW[name]
                    expected = spec_inputs(root, name, spec_normalize(name, raw, promote=True))
                    record = json.loads((root / 'out/manifest' / (name + '.json')).read_text())
                    if name in consumers:
                        self.assertIn(rel, expected)
                        self.assertEqual(record['inputs'][rel], digest(b'original\n'))
                    else:
                        self.assertNotIn(rel, expected)
                        self.assertNotIn(rel, record['inputs'])
                    self.assertNotIn(str(root), record['inputs'])
                old = digest(b'original\n')[:12]
                new = digest(b'changed\n')[:12]
                target.write_bytes(b'changed\n')
                if owner == 'early':
                    exc = catch_stale(bm, ['out/virt/virt.bin'])
                    self.assertEqual(str(exc), refusal_text(
                        SPEC_RUN_HEADER,
                        ['early: %s changed (recorded %s, found %s)' % (rel, old, new)],
                        ['sh early/build.sh']))
                else:
                    exc = catch_stale(bm, [SPEC_ADT])
                    self.assertEqual(str(exc), refusal_text(
                        SPEC_RUN_HEADER,
                        ['sources: %s changed (recorded %s, found %s)' % (rel, old, new)],
                        ['python3 diagnostic_sources.py']))
                self.assertIn(rel, str(exc))
                self.assertNotIn(str(root), str(exc))
                target.unlink()
                if owner == 'early':
                    exc = catch_stale(bm, ['out/virt/virt.bin'])
                    self.assertEqual(str(exc), refusal_text(
                        SPEC_RUN_HEADER,
                        ['early: out/manifest/early.json unexpected key inputs'],
                        ['sh early/build.sh']))
                else:
                    exc = catch_stale(bm, [SPEC_ADT])
                    self.assertEqual(str(exc), refusal_text(
                        SPEC_RUN_HEADER,
                        ['sources: out/manifest/sources.json unexpected key inputs'],
                        ['python3 diagnostic_sources.py']))
                self.assertNotIn(str(root), str(exc))
            # A file created between begin and finish is refused with its path.
            for phase in ('added', 'modified', 'deleted'):
                with self.subTest(during=phase, rel=rel):
                    root, bm = self.fresh_records()
                    target = root / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    stage = 'early' if owner == 'early' else 'sources'
                    raw = {'mode': 'none'} if stage == 'early' else \
                        {'entry': True, 'source': 'vendored', 'xnu': False}
                    if phase != 'added':
                        target.write_bytes(b'original\n')
                    bm.begin(stage, raw)
                    if phase == 'added':
                        target.write_bytes(b'new\n')
                    elif phase == 'modified':
                        target.write_bytes(b'changed\n')
                    else:
                        target.unlink()
                    options = spec_normalize(stage, raw, promote=True)
                    outputs = spec_outputs(stage, options)
                    header = SPEC_BUILD_HEADER
                    if phase == 'added':
                        detail = 'changed during build (recorded missing, found %s)' % \
                            digest(b'new\n')[:12]
                    elif phase == 'modified':
                        detail = 'changed during build (recorded %s, found %s)' % (old, new)
                    else:
                        detail = 'changed during build (recorded %s, found missing)' % old
                    command = ['sh early/build.sh'] if stage == 'early' else \
                        ['python3 diagnostic_sources.py --entry']
                    with self.assertRaises(bm.StaleBuild) as caught:
                        with contextlib.redirect_stdout(io.StringIO()):
                            bm.finish(stage, outputs)
                    self.assertEqual(str(caught.exception), refusal_text(
                        header, ['%s: %s %s' % (stage, rel, detail)], command))
                    self.assertIn(rel, str(caught.exception))
                    self.assertNotIn(str(root), str(caught.exception))
                    self.assertFalse((root / 'out/manifest' / (stage + '.json')).exists())
                    self.assertFalse(
                        (root / 'out/manifest' / (stage + '.pending.json')).exists())

    def test_unknown_target_and_cli_arguments_use_fixed_text(self):
        root, bm = self.fresh_records()
        root_text = str(root)
        samples = (
            ('generated: ' + root_text + '/leak.c', 'Unknown manifest target'),
            ('x\u2028' + root_text + '/leak.c', 'Unknown manifest target'),
            ('early/board v2.h', 'Unknown manifest target'),
            ('x\t' + root_text + '/leak.c', 'Unknown manifest target'),
            (root_text + '/leak.c', 'Invalid manifest target'),
            (str(root / 'out/virt/virt.bin'), 'Invalid manifest target'),
            ('early/../leak.c', 'Invalid manifest target'),
            ('\ud800', 'Invalid manifest target'),
            ('', 'Invalid manifest target'),
        )
        for value, message in samples:
            with self.subTest(target=value[:10]):
                with self.assertRaises(ValueError) as caught:
                    bm.require([value])
                self.assertEqual(str(caught.exception), message)
                for fragment in (root_text, root.name, 'generated:', '\u2028'):
                    self.assertNotIn(fragment, str(caught.exception))
        with self.assertRaises(ValueError) as caught:
            bm.require([Path('generated: ' + root_text + '/leak.c')])
        self.assertEqual(str(caught.exception), 'Unknown manifest target')
        self.assertNotIn(root_text, str(caught.exception))
        for argv, message in (
                (('begin', 'early', root_text + '/leak'), 'Invalid early options\n'),
                (('begin', 'efi', root_text + '/leak'), 'Unexpected option <invalid>\n'),
                (('begin', 'cold', '--x\u2028' + root_text), 'Unknown option <invalid>\n'),
                (('begin', 'sources', '--entry', 'generated: ' + root_text),
                 'Unknown option <invalid>\n'),
                (('begin', 'late\u2028' + root_text), 'Unknown build stage: <invalid>\n')):
            with self.subTest(argv=argv[:3]):
                result = self.run_cli(root, *argv)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, message)
                self.assertNotIn('Traceback', result.stderr)
                self.assertNotIn(root_text, result.stderr)
        bm.begin('efi', {})
        result = self.run_cli(root, 'finish', 'efi', root_text + '/leak')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER,
            ['efi: out/manifest/efi.json invalid value outputs',
             'efi: out/manifest/efi.json missing key outputs'],
            ['sh build.sh']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(root_text, result.stderr)

    def test_scan_errors_links_and_new_files_never_echo_unsafe_text(self):
        def hidden_root(prefix='bm-hidden-'):
            root = Path(tempfile.mkdtemp(prefix=prefix)).resolve()
            self.addCleanup(shutil.rmtree, root, True)
            shutil.copytree(records_template(), root, dirs_exist_ok=True)
            return root, load_manifest(root)

        def root_parts(root):
            return [part for part in str(root).split('/') if part]

        early_outputs = spec_outputs('early', {'mode': 'none'})
        # A new header whose name contains U+2028: library and CLI finish.
        root, bm = hidden_root()
        root_text = str(root)
        bm.begin('early', {'mode': 'none'})
        (root / 'early/pre\u2028fix.h').write_bytes(b'x')
        with self.assertRaises(bm.StaleBuild) as caught:
            with contextlib.redirect_stdout(io.StringIO()):
                bm.finish('early', early_outputs)
        self.assertEqual(str(caught.exception), refusal_text(
            SPEC_BUILD_HEADER, ['early: out/manifest/early.json invalid value inputs'],
            ['sh early/build.sh']))
        for fragment in (root_text, root_text.lstrip('/'), root.name, '\u2028', 'pre'):
            self.assertNotIn(fragment, str(caught.exception))
        self.assertFalse((root / 'out/manifest/early.json').exists())
        self.assertFalse((root / 'out/manifest/early.pending.json').exists())

        root, bm = hidden_root()
        root_text = str(root)
        self.assertEqual(self.run_cli(root, 'begin', 'early').returncode, 0)
        (root / 'early/pre\u2028fix.h').write_bytes(b'x')
        result = self.run_cli(root, 'finish', 'early', *early_outputs)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['early: out/manifest/early.json invalid value inputs'],
            ['sh early/build.sh']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        for fragment in (root_text, root_text.lstrip('/'), root.name, '\u2028', 'pre'):
            self.assertNotIn(fragment, result.stderr)

        # A directory named with U+2028 plus one directory per root component,
        # with a header below it: library and CLI finish hide the whole path.
        for entry in ('library', 'cli'):
            with self.subTest(nested=entry):
                root, bm = hidden_root()
                root_text = str(root)
                self.assertEqual(self.run_cli(root, 'begin', 'early').returncode, 0)
                nested = root / 'early/pre\u2028'
                for part in root_parts(root):
                    nested = nested / part
                nested.mkdir(parents=True)
                (nested / 'test.h').write_bytes(b'x')
                if entry == 'library':
                    with self.assertRaises(bm.StaleBuild) as caught:
                        with contextlib.redirect_stdout(io.StringIO()):
                            bm.finish('early', early_outputs)
                    text = str(caught.exception)
                    self.assertEqual(text, refusal_text(
                        SPEC_BUILD_HEADER,
                        ['early: out/manifest/early.json invalid value inputs'],
                        ['sh early/build.sh']))
                else:
                    result = self.run_cli(root, 'finish', 'early', *early_outputs)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, '')
                    self.assertEqual(result.stderr, refusal_text(
                        SPEC_BUILD_HEADER,
                        ['early: out/manifest/early.json invalid value inputs'],
                        ['sh early/build.sh']) + '\n')
                    self.assertNotIn('Traceback', result.stderr)
                    text = result.stderr
                for fragment in (root_text, root_text.lstrip('/'), root.name,
                                 '\u2028', 'test.h'):
                    self.assertNotIn(fragment, text)
                self.assertFalse((root / 'out/manifest/early.json').exists())
                self.assertFalse((root / 'out/manifest/early.pending.json').exists())

        # The same layout as a directory link is refused without echoing it.
        root, bm = hidden_root()
        root_text = str(root)
        self.assertEqual(self.run_cli(root, 'begin', 'early').returncode, 0)
        link = root / 'early/link\u2028'
        for part in root_parts(root)[:-1]:
            link = link / part
        link.parent.mkdir(parents=True)
        os.symlink(root / 'dts', link)
        result = self.run_cli(root, 'finish', 'early', *early_outputs)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['early: out/manifest/early.json invalid value inputs'],
            ['sh early/build.sh']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        for fragment in (root_text, root_text.lstrip('/'), root.name, '\u2028'):
            self.assertNotIn(fragment, result.stderr)

        # A directory link whose name embeds the root text without U+2028.
        root, bm = hidden_root()
        root_text = str(root)
        self.assertEqual(self.run_cli(root, 'begin', 'early').returncode, 0)
        link = root / 'early' / '/'.join(root_parts(root) + ['dirlink'])
        link.parent.mkdir(parents=True)
        os.symlink(root / 'dts', link)
        result = self.run_cli(root, 'finish', 'early', *early_outputs)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['early: out/manifest/early.json invalid value inputs'],
            ['sh early/build.sh']) + '\n')
        for fragment in (root_text, root_text.lstrip('/'), root.name):
            self.assertNotIn(fragment, result.stderr)

        # An unlistable directory whose relative path embeds the root text.
        root, bm = hidden_root()
        root_text = str(root)
        bm.begin('early', {'mode': 'none'})
        hidden_dir = root / 'early/pre\u2028' / '/'.join(root_parts(root))
        hidden_dir.mkdir(parents=True)
        (hidden_dir / 'inner.c').write_bytes(b'x')
        os.chmod(hidden_dir, 0)
        self.addCleanup(os.chmod, hidden_dir, 0o700)
        with self.assertRaises(bm.StaleBuild) as caught:
            with contextlib.redirect_stdout(io.StringIO()):
                bm.finish('early', early_outputs)
        self.assertEqual(str(caught.exception), refusal_text(
            SPEC_BUILD_HEADER, ['early: out/manifest/early.json invalid value inputs'],
            ['sh early/build.sh']))
        for fragment in (root_text, root_text.lstrip('/'), root.name, '\u2028'):
            self.assertNotIn(fragment, str(caught.exception))
        root, bm = hidden_root()
        root_text = str(root)
        hidden_dir = root / 'early/pre\u2028' / '/'.join(root_parts(root))
        hidden_dir.mkdir(parents=True)
        (hidden_dir / 'inner.c').write_bytes(b'x')
        os.chmod(hidden_dir, 0)
        self.addCleanup(os.chmod, hidden_dir, 0o700)
        exc = catch_stale(bm, ['out/virt/virt.bin'])
        self.assertEqual(str(exc), refusal_text(
            SPEC_RUN_HEADER, ['early: out/manifest/early.json invalid value inputs'],
            ['sh early/build.sh']))
        for fragment in (root_text, root_text.lstrip('/'), root.name, '\u2028'):
            self.assertNotIn(fragment, str(exc))

        # A valid name with an embedded absolute-path fragment is a normal
        # input, is published unchanged, and is hidden only in diagnostics.
        for rel in ('early/a /b/x.h', 'early/file:/tmp/x.h'):
            with self.subTest(fragment_name=rel):
                root, bm = hidden_root()
                root_text = str(root)
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b'original\n')
                self.assertTrue(bm._valid_path(rel))
                self.assertFalse(bm._displayable(rel, root))
                self.assertFalse(bm._display_path(rel, root))
                self.assertIn(rel, bm.early_files(root))
                self.assertEqual(bm.early_files(root), spec_early_scan(root))
                bm.begin('early', {'mode': 'none'})
                with contextlib.redirect_stdout(io.StringIO()):
                    bm.finish('early', early_outputs)
                self.assertEqual(set(bm.require(['out/virt/virt.bin'])),
                                 {'out/virt/virt.bin'})
                target.write_bytes(b'changed\n')
                exc = catch_stale(bm, ['out/virt/virt.bin'])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER,
                    ['early: out/manifest/early.json invalid value inputs'],
                    ['sh early/build.sh']))
                self.assertNotIn(root_text, str(exc))
                self.assertNotIn(rel, str(exc))

    def test_common_repository_directory_names_do_not_hide_diagnostics(self):
        """Root directory names like early or sources are ordinary path text."""
        def named_root(name):
            base = Path(tempfile.mkdtemp(prefix='bm-dir-')).resolve()
            self.addCleanup(shutil.rmtree, base, True)
            root = base / name
            shutil.copytree(records_template(), root, dirs_exist_ok=True)
            return root, load_manifest(root)

        fixed_reasons = (
            'missing',
            'unreadable',
            'changed (recorded aaaaaaaaaaaa, found bbbbbbbbbbbb)',
            'depends on stale sources',
            'requires --entry (found none)',
            'changed during build (recorded aaaaaaaaaaaa, found bbbbbbbbbbbb)',
        )
        for name in ('early', 'patches', 'drivers', 'manifest', 'sources'):
            with self.subTest(repository=name):
                root, bm = named_root(name)
                for path in ('build.sh', 'early/build.sh', 'early/virt.c',
                             'out/manifest/early.json', 'patches/xnu/before-os.series',
                             'drivers/serial@0.c', 'dts/board+2.dtsi', 'out/c2q.efi'):
                    self.assertTrue(bm._display_path(path, root), (name, path))
                for reason in fixed_reasons:
                    self.assertTrue(bm._displayable(reason, root), (name, reason))

                board = root / 'board.toml'
                saved_board = board.read_bytes()
                changed_board = saved_board + b'\n# changed\n'
                board.write_bytes(changed_board)
                exc = catch_stale(bm, [SPEC_ADT])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER,
                    ['sources: board.toml changed (recorded %s, found %s)' % (
                        digest(saved_board)[:12], digest(changed_board)[:12])],
                    ['python3 diagnostic_sources.py']))
                board.unlink()
                exc = catch_stale(bm, [SPEC_ADT])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER, ['sources: board.toml missing'],
                    ['python3 diagnostic_sources.py']))
                board.write_bytes(saved_board)
                self.assertEqual(set(bm.require([SPEC_ADT])), {SPEC_ADT})

                virt = root / 'early/virt.c'
                saved_virt = virt.read_bytes()
                changed_virt = saved_virt + b'\n// changed\n'
                virt.write_bytes(changed_virt)
                exc = catch_stale(bm, ['out/virt/virt.bin'])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER,
                    ['early: early/virt.c changed (recorded %s, found %s)' % (
                        digest(saved_virt)[:12], digest(changed_virt)[:12])],
                    ['sh early/build.sh']))
                virt.write_bytes(saved_virt)

                probe = root / 'probe.zig'
                saved_probe = probe.read_bytes()
                probe.unlink()
                exc = catch_stale(bm, [SPEC_EFI])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER, ['efi: probe.zig missing'], ['sh build.sh']))
                probe.write_bytes(saved_probe)

                board.write_bytes(changed_board)
                exc = catch_stale(bm, ['out/virt/cold.elf'])
                lines = problem_lines(exc)
                self.assertIn('sources: board.toml changed (recorded %s, found %s)' % (
                    digest(saved_board)[:12], digest(changed_board)[:12]), lines)
                self.assertIn('cold: out/integration/mock.adt depends on stale sources',
                              lines)
                board.write_bytes(saved_board)
                self.assertEqual(set(bm.require([SPEC_EFI])), {SPEC_EFI})

                cold_s = root / 'early/cold.S'
                saved_cold = cold_s.read_bytes()
                cold_s.unlink()
                os.mkfifo(cold_s)
                exc = catch_stale(bm, ['out/virt/virt.bin'])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER, ['early: early/cold.S unreadable'],
                    ['sh early/build.sh']))
                cold_s.unlink()
                cold_s.write_bytes(saved_cold)

                raw = {key: False for key in SPEC_OPTION_KEYS['cold']}
                raw['platform'] = True
                bm.begin('cold', raw)
                with contextlib.redirect_stdout(io.StringIO()):
                    bm.finish('cold', spec_outputs(
                        'cold', spec_normalize('cold', raw, promote=True)))
                exc = catch_stale(bm, ['out/virt/ctxpair.elf'])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER,
                    ['cold: out/virt/ctxpair.elf requires --context (found --platform)'],
                    ['python3 xnu_cold.py --context']))

        # A single-level repository root such as /build keeps normal names.
        _, bm = self.fresh_records()
        synthetic = Path('/build')
        for path in ('build.sh', 'early/build.sh', 'early/virt.c',
                     'out/manifest/early.json'):
            self.assertTrue(bm._display_path(path, synthetic), path)
        for reason in fixed_reasons:
            self.assertTrue(bm._displayable(reason, synthetic), reason)
        for text in ('/build/leak.c', 'generated: /build/leak.c',
                     '/sources/leak.c', 'early/x\u2028leak.c', 'early/line\nbreak.c'):
            self.assertFalse(bm._displayable(text, synthetic), text)
        for name in ('early', 'patches', 'drivers', 'manifest', 'sources'):
            root, bm = named_root(name)
            root_text = str(root)
            self.assertFalse(bm._displayable(root_text + '/leak.c', root), name)
            self.assertFalse(bm._displayable(root_text.lstrip('/') + '/leak.c', root), name)
            self.assertFalse(bm._displayable('generated: ' + root_text + '/leak.c', root),
                             name)
            self.assertFalse(bm._displayable('early/x\u2028leak.c', root), name)
            self.assertFalse(bm._displayable('early/a /b.c', root), name)
            self.assertFalse(bm._displayable('early/file:/tmp/x.c', root), name)

    def test_exception_text_is_never_spliced_into_diagnostics(self):
        root, bm = self.fresh_records()
        secret = str(root) + '/secret-abs/leak'
        real_scandir = os.scandir
        state = {'suffix': '/early'}

        def denied(path='.'):
            if str(path).replace('\\', '/').endswith(state['suffix']):
                raise PermissionError(13, 'Permission denied for ' + secret, secret)
            return real_scandir(path)

        os.scandir = denied
        try:
            exc = catch_stale(bm, ['out/virt/virt.bin'])
            self.assert_diagnostic(exc, SPEC_RUN_HEADER, ['early: early unreadable'],
                                   ['sh early/build.sh'],
                                   (secret, 'secret-abs', 'Permission denied', str(root)))
            state['suffix'] = '/dts'
            exc = catch_stale(bm, [SPEC_ADT])
            self.assert_diagnostic(exc, SPEC_RUN_HEADER, ['sources: dts unreadable'],
                                   ['python3 diagnostic_sources.py'],
                                   (secret, 'secret-abs', 'Permission denied', str(root)))
        finally:
            os.scandir = real_scandir
        shim = Path(tempfile.mkdtemp(prefix='bm-shim-')).resolve()
        self.addCleanup(shutil.rmtree, shim, True)
        (shim / 'sitecustomize.py').write_text(
            'import os\n'
            'from pathlib import Path\n'
            'secret = os.environ["SHIM_SECRET"]\n'
            'suffix = os.environ.get("SHIM_SUFFIX", "")\n'
            'if suffix:\n'
            '    _scandir = os.scandir\n'
            '    def scandir(path="."):\n'
            '        if str(path).replace("\\\\", "/").endswith(suffix):\n'
            '            raise PermissionError(13, "Permission denied for " + secret, secret)\n'
            '        return _scandir(path)\n'
            '    os.scandir = scandir\n'
            'if os.environ.get("SHIM_READ"):\n'
            '    _open = os.open\n'
            '    def bad_open(path, flags, *args, **kwargs):\n'
            '        if str(path).endswith("sources.json"):\n'
            '            raise OSError(5, "Input/output error at " + secret, secret)\n'
            '        return _open(path, flags, *args, **kwargs)\n'
            '    os.open = bad_open\n')
        env = {'PYTHONPATH': str(shim), 'SHIM_SECRET': secret, 'SHIM_SUFFIX': '/early'}
        result = self.run_cli(root, 'begin', 'early', env=env)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['early: early unreadable'], ['sh early/build.sh']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(secret, result.stderr)
        self.assertNotIn(str(root), result.stderr)
        env = {'PYTHONPATH': str(shim), 'SHIM_SECRET': secret, 'SHIM_READ': '1'}
        result = self.run_cli(root, 'begin', 'early', '--xnu', env=env)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER,
            ['sources: out/manifest/sources.json unreadable',
             'early: out/integration/mock.adt depends on stale sources',
             'early: out/xnu-objects/bcopy.o depends on stale sources'],
            ['python3 diagnostic_sources.py --xnu', 'sh early/build.sh --xnu']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn('Input/output error', result.stderr)
        self.assertNotIn(secret, result.stderr)
        bm.begin('efi', {})
        real_replace = os.replace

        def deny_replace(*args, **kwargs):
            raise OSError(5, 'replace failed for ' + secret, secret)

        os.replace = deny_replace
        try:
            with self.assertRaises(bm.StaleBuild) as caught:
                bm.finish('efi', [SPEC_EFI])
        finally:
            os.replace = real_replace
        self.assert_diagnostic(caught.exception, SPEC_BUILD_HEADER,
                               ['efi: out/manifest/efi.json unreadable'], ['sh build.sh'],
                               (secret, 'replace failed', str(root)))
        self.assertFalse((root / 'out/manifest/efi.json').exists())


class ManifestCompositeRecovery(ManifestTestCase):
    """Staged and upstream failures combine into the complete rebuild order."""

    UPSTREAM_CONFIGS = (
        ('cold', {'context': True}, 'python3 xnu_cold.py --context',
         'python3 diagnostic_sources.py --entry', SPEC_ADT),
        ('cold', {'queue': True}, 'python3 xnu_cold.py --queue',
         'python3 diagnostic_sources.py --entry', SPEC_ADT),
        ('smp', {}, 'python3 -c "import xnu_smp; xnu_smp.build()"',
         'python3 diagnostic_sources.py --entry', 'out/xnu-objects/start.o'),
        ('early', {'mode': 'xnu'}, 'sh early/build.sh --xnu',
         'python3 diagnostic_sources.py --xnu', SPEC_ADT),
        ('early', {'mode': 'upstream'}, 'sh early/build.sh --upstream',
         'python3 diagnostic_sources.py', SPEC_ADT),
    )
    NO_UPSTREAM_CONFIGS = (
        ('sources', {'entry': True, 'source': 'vendored', 'xnu': False},
         'python3 diagnostic_sources.py --entry'),
        ('early', {'mode': 'none'}, 'sh early/build.sh'),
        ('efi', {}, 'sh build.sh'),
    )
    UPSTREAM_FAULTS = ('pending_missing', 'upstream_missing', 'both_missing',
                       'upstream_record_corrupt', 'options_invalid',
                       'options_invalid_and_record_corrupt')
    CONTROL_FAULTS = ('pending_missing', 'options_invalid', 'record_corrupt_only',
                      'pending_missing_and_record_corrupt')

    def execute_returned(self, root, bm, commands, source_option):
        """Run the returned rebuild commands verbatim, recreating each stage output."""
        fixture = records_template()

        def restore(rel):
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((fixture / rel).read_bytes())

        printed = []
        for command in commands:
            if command.startswith('python3 diagnostic_sources.py'):
                raw = {'entry': '--entry' in command, 'source': source_option,
                       'xnu': '--xnu' in command}
                stage = 'sources'
            elif command.startswith('python3 xnu_cold.py'):
                raw = {name: ('--' + name) in command for name in SPEC_OPTION_KEYS['cold']}
                stage = 'cold'
            elif command == SPEC_SMP_COMMAND:
                raw, stage = {}, 'smp'
            elif command.startswith('sh early/build.sh'):
                mode = ('xnu' if '--xnu' in command else
                        'upstream' if '--upstream' in command else 'none')
                raw, stage = {'mode': mode}, 'early'
            elif command == 'sh build.sh':
                raw, stage = {}, 'efi'
            else:
                raise AssertionError('unexpected rebuild command: ' + command)
            bm.begin(stage, raw)
            options = spec_normalize(stage, raw, promote=True)
            if stage == 'cold' and options['context']:
                bm.begin('smp', {})
                for rel in spec_outputs('smp', {}):
                    restore(rel)
                with contextlib.redirect_stdout(io.StringIO()):
                    bm.finish('smp', spec_outputs('smp', {}))
            for rel in spec_outputs(stage, options):
                restore(rel)
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                bm.finish(stage, spec_outputs(stage, options))
            printed.extend(buffer.getvalue().splitlines())
        return printed

    def test_pending_and_upstream_faults_generate_exact_commands_and_recover(self):
        for stage, raw, stage_command, upstream_command, upstream_path in \
                self.UPSTREAM_CONFIGS:
            options = spec_normalize(stage, raw, promote=True)
            outputs = spec_outputs(stage, options)
            for fault in self.UPSTREAM_FAULTS:
                with self.subTest(stage=stage, raw=raw, fault=fault):
                    root, bm = self.fresh_records()
                    source_option = json.loads(
                        (root / 'out/manifest/sources.json').read_text())['options']['source']
                    bm.begin(stage, raw)
                    pending_path = root / 'out/manifest' / (stage + '.pending.json')
                    expected_commands = [stage_command]
                    evidence = []
                    record_rel = 'out/manifest/%s.json' % stage
                    if fault == 'pending_missing':
                        pending_path.unlink()
                        evidence.append((stage, record_rel, 'missing'))
                    elif fault == 'options_invalid':
                        data = json.loads(pending_path.read_text())
                        data['options'] = ['invalid']
                        pending_path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
                        evidence.append((stage, record_rel, 'invalid value options'))
                    elif fault == 'upstream_missing':
                        (root / upstream_path).unlink()
                        expected_commands = [upstream_command, stage_command]
                        evidence.extend([('sources', upstream_path, 'missing'),
                                         (stage, upstream_path, 'missing')])
                    elif fault == 'both_missing':
                        pending_path.unlink()
                        (root / upstream_path).unlink()
                        expected_commands = [upstream_command, stage_command]
                        evidence.extend([
                            (stage, record_rel, 'missing'),
                            ('sources', upstream_path, 'missing'),
                            (stage, upstream_path, 'depends on stale sources')])
                    elif fault == 'upstream_record_corrupt':
                        (root / 'out/manifest/sources.json').write_text('{broken')
                        expected_commands = [upstream_command, stage_command]
                        evidence.extend([
                            ('sources', 'out/manifest/sources.json', 'invalid manifest'),
                            (stage, upstream_path, 'depends on stale sources')])
                    else:
                        data = json.loads(pending_path.read_text())
                        data['options'] = ['invalid']
                        pending_path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
                        (root / 'out/manifest/sources.json').write_text('{broken')
                        expected_commands = [upstream_command, stage_command]
                        evidence.extend([
                            (stage, record_rel, 'invalid value options'),
                            ('sources', 'out/manifest/sources.json', 'invalid manifest'),
                            (stage, upstream_path, 'depends on stale sources')])
                    with self.assertRaises(bm.StaleBuild) as caught:
                        bm.finish(stage, outputs)
                    message = str(caught.exception)
                    self.assertTrue(message.startswith(SPEC_BUILD_HEADER), message)
                    found = problem_lines(caught.exception)
                    self.assertEqual(command_lines(caught.exception), expected_commands)
                    for stage_name, path, reason in evidence:
                        self.assertIn('%s: %s %s' % (stage_name, path, reason), found)
                    self.assertEqual({line.split(':', 1)[0] for line in found},
                                     {item[0] for item in evidence}, found)
                    self.assertEqual(len(found), len(set(found)))
                    self.assertNotIn(str(root), message)
                    self.assertFalse((root / record_rel).exists())
                    self.assertFalse(pending_path.exists())
                    self.execute_returned(root, bm, command_lines(caught.exception),
                                          source_option)
                    self.assertEqual(set(bm.require(outputs)), set(outputs))

    def test_stages_without_upstream_never_gain_extra_commands(self):
        for stage, raw, stage_command in self.NO_UPSTREAM_CONFIGS:
            options = spec_normalize(stage, raw, promote=True)
            outputs = spec_outputs(stage, options)
            for fault in self.CONTROL_FAULTS:
                with self.subTest(stage=stage, raw=raw, fault=fault):
                    root, bm = self.fresh_records()
                    source_option = json.loads(
                        (root / 'out/manifest/sources.json').read_text())['options']['source']
                    bm.begin(stage, raw)
                    pending_path = root / 'out/manifest' / (stage + '.pending.json')
                    if fault == 'record_corrupt_only':
                        (root / 'out/manifest/sources.json').write_text('{broken')
                        buffer = io.StringIO()
                        with contextlib.redirect_stdout(buffer):
                            bm.finish(stage, outputs)
                        printed = buffer.getvalue().splitlines()
                        self.assertEqual(len(printed), len(outputs))
                        self.assertTrue(all(line.startswith('manifest ') for line in printed))
                        self.assertEqual(set(bm.require(outputs)), set(outputs))
                        continue
                    if fault in ('pending_missing', 'pending_missing_and_record_corrupt'):
                        pending_path.unlink()
                        reason = 'missing'
                    else:
                        data = json.loads(pending_path.read_text())
                        data['options'] = ['invalid']
                        pending_path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')
                        reason = 'invalid value options'
                    if fault == 'pending_missing_and_record_corrupt':
                        (root / 'out/manifest/sources.json').write_text('{broken')
                    with self.assertRaises(bm.StaleBuild) as caught:
                        bm.finish(stage, outputs)
                    self.assertEqual(command_lines(caught.exception), [stage_command])
                    self.assertEqual(
                        problem_lines(caught.exception),
                        ['%s: out/manifest/%s.json %s' % (stage, stage, reason)])
                    if stage == 'sources' and fault == 'pending_missing_and_record_corrupt':
                        self.assertEqual(
                            (root / 'out/manifest/sources.json').read_text(), '{broken')
                    else:
                        self.assertFalse((root / ('out/manifest/%s.json' % stage)).exists())
                    self.assertFalse(pending_path.exists())
                    self.assertNotIn(str(root), str(caught.exception))
                    self.execute_returned(root, bm, [stage_command], source_option)
                    self.assertEqual(set(bm.require(outputs)), set(outputs))


class ManifestUnrelatedLeaves(ManifestTestCase):
    """Non-input leaves are ignored; input-suffix and directory links still fail."""

    def test_unrelated_leaf_items_do_not_affect_any_stage(self):
        built = self.build_all()
        targets = self.all_targets(built)
        os.symlink('missing-target', self.root / 'early/unrelated.txt')
        os.mkfifo(self.root / 'early/pipe.txt')
        self.touch('early/notes.txt', b'not an input')
        self.assertEqual(self.bm.early_files(self.root), spec_early_scan(self.root))
        self.assertEqual(len(self.bm.early_files(self.root)), 97)
        self.assertEqual(len(self.bm.require(targets)), 191)
        for stage in SPEC_STAGES:
            raw = SPEC_FULL_RAW[stage]
            self.begin(stage, raw)
            options = spec_normalize(stage, raw, promote=True)
            self.finish(stage, spec_outputs(stage, options))
        for stage in SPEC_STAGES:
            record = self.read_record(stage)
            for rel in ('early/unrelated.txt', 'early/pipe.txt', 'early/notes.txt'):
                self.assertNotIn(rel, record['inputs'])
        self.assertEqual(len(self.bm.require(targets)), 191)

    def test_input_suffix_links_and_directory_links_are_rejected(self):
        def case(setup):
            root, bm = self.fresh_records()
            setup(root)
            return root, bm

        root, bm = case(lambda r: os.symlink('missing-target', r / 'early/bad.c'))
        exc = catch_stale(bm, ['out/virt/virt.bin'])
        self.assertEqual(str(exc), refusal_text(SPEC_RUN_HEADER,
                                                ['early: early/bad.c unreadable'],
                                                ['sh early/build.sh']))
        self.assertNotIn(str(root), str(exc))
        exc = catch_stale(bm, [SPEC_ADT])
        self.assertEqual(str(exc), refusal_text(SPEC_RUN_HEADER,
                                                ['sources: early/bad.c unreadable'],
                                                ['python3 diagnostic_sources.py']))
        result = self.run_cli(root, 'begin', 'early')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER, ['early: early/bad.c unreadable'],
            ['sh early/build.sh']) + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(root), result.stderr)

        for name in ('dirlink', 'dirlink.txt'):
            with self.subTest(dirlink=name):
                root, bm = case(lambda r, n=name: os.symlink(r / 'dts', r / 'early' / n))
                exc = catch_stale(bm, ['out/virt/virt.bin'])
                self.assertEqual(str(exc), refusal_text(SPEC_RUN_HEADER,
                                                        ['early: early/%s unreadable' % name],
                                                        ['sh early/build.sh']))
        root, bm = case(lambda r: os.mkfifo(r / 'early/pipe.c'))
        exc = catch_stale(bm, ['out/virt/virt.bin'])
        self.assertEqual(str(exc), refusal_text(SPEC_RUN_HEADER,
                                                ['early: early/pipe.c unreadable'],
                                                ['sh early/build.sh']))
        root, bm = case(lambda r: os.mkfifo(r / 'early/pipe.txt'))
        self.assertEqual(set(bm.require(['out/virt/virt.bin'])), {'out/virt/virt.bin'})
        root, bm = case(lambda r: (r / 'early/notes.txt').write_bytes(b'notes\n'))
        self.assertEqual(set(bm.require(['out/virt/virt.bin'])), {'out/virt/virt.bin'})

        for rel in ('patches/unrelated.txt', 'dts/unrelated.dts'):
            with self.subTest(dangling=rel):
                root, bm = case(lambda r, p=rel: os.symlink('missing-target', r / p))
                exc = catch_stale(bm, [SPEC_ADT])
                self.assertEqual(str(exc), refusal_text(SPEC_RUN_HEADER,
                                                        ['sources: %s unreadable' % rel],
                                                        ['python3 diagnostic_sources.py']))
                self.assertNotIn(str(root), str(exc))
                self.assertEqual(set(bm.require([SPEC_EFI])), {SPEC_EFI})
                self.assertEqual(set(bm.require(['out/virt/virt.bin'])),
                                 {'out/virt/virt.bin'})
                result = self.run_cli(root, 'begin', 'sources', '--entry')
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, refusal_text(
                    SPEC_BUILD_HEADER, ['sources: %s unreadable' % rel],
                    ['python3 diagnostic_sources.py --entry']) + '\n')
                self.assertNotIn('Traceback', result.stderr)
                self.assertNotIn(str(root), result.stderr)
        for setup, rel in (
                (lambda r: os.symlink(r / 'dts', r / 'patches/dirlink'), 'patches/dirlink'),
                (lambda r: os.mkfifo(r / 'dts/pipe'), 'dts/pipe')):
            with self.subTest(leaf=rel):
                root, bm = case(setup)
                exc = catch_stale(bm, [SPEC_ADT])
                self.assertEqual(str(exc), refusal_text(SPEC_RUN_HEADER,
                                                        ['sources: %s unreadable' % rel],
                                                        ['python3 diagnostic_sources.py']))
        root, bm = case(lambda r: os.symlink('missing-target', r / 'feeds.toml'))
        exc = catch_stale(bm, [SPEC_ADT])
        self.assertEqual(str(exc), refusal_text(SPEC_RUN_HEADER,
                                                ['sources: feeds.toml unreadable'],
                                                ['python3 diagnostic_sources.py']))
        root, bm = case(lambda r: (r / 'patches/unrelated.txt').write_bytes(b'patch text\n'))
        exc = catch_stale(bm, [SPEC_ADT])
        self.assertEqual(str(exc), refusal_text(
            SPEC_RUN_HEADER, ['sources: out/manifest/sources.json missing key inputs'],
            ['python3 diagnostic_sources.py']))
        self.assertIn('patches/unrelated.txt', bm.source_files(root))
        self.assertNotIn('patches/unrelated.txt', bm.early_files(root))
        self.assertEqual(bm.source_files(root), spec_source_files(root))

    def test_unrelated_invalid_names_are_skipped_only_in_early(self):
        built = self.build_all()
        targets = self.all_targets(built)
        odd = ['early/back\\slash.txt', 'early/line\nbreak.txt']
        for rel in odd:
            self.touch(rel, b'not an input')
        raw_name = os.fsencode(str(self.root)) + b'/early/raw\xff.txt'
        try:
            handle = os.open(raw_name, os.O_CREAT | os.O_WRONLY)
        except OSError:
            pass  # hosts that reject non UTF-8 names are covered on Linux CI
        else:
            os.write(handle, b'non UTF-8 name')
            os.close(handle)
            odd.append('early/raw\udcff.txt')
        # Leaves outside E are skipped before their names are checked, so the
        # E scan and every stage record stay exactly as before.
        self.assertEqual(self.bm.early_files(self.root), spec_early_scan(self.root))
        self.assertEqual(len(self.bm.early_files(self.root)), 97)
        self.assertEqual(len(self.bm.require(targets)), 191)
        for stage in SPEC_STAGES:
            options = SPEC_FULL_RAW[stage]
            self.begin(stage, options)
            normalized = spec_normalize(stage, options, promote=True)
            self.finish(stage, spec_outputs(stage, normalized))
        for stage in SPEC_STAGES:
            record = self.read_record(stage)
            for rel in odd:
                self.assertNotIn(rel, record['inputs'])
        self.assertEqual(len(self.bm.require(targets)), 191)

        # Files with an E suffix keep rejecting invalid names without echoing them.
        rejected = (('early/back\\slash.c', 'back\\slash'),)
        for rel, fragment in rejected:
            with self.subTest(rejected=rel[:14]):
                root, bm = self.fresh_records()
                self.touch_in(root, rel, b'x')
                exc = catch_stale(bm, ['out/virt/virt.bin'])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER, ['early: out/manifest/early.json invalid value inputs'],
                    ['sh early/build.sh']))
                self.assertNotIn(fragment, str(exc))
                self.assertNotIn(str(root), str(exc))
                result = self.run_cli(root, 'begin', 'early')
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, refusal_text(
                    SPEC_BUILD_HEADER,
                    ['early: out/manifest/early.json invalid value inputs'],
                    ['sh early/build.sh']) + '\n')
                self.assertNotIn('Traceback', result.stderr)
                self.assertNotIn(fragment, result.stderr)
                self.assertNotIn(str(root), result.stderr)
        # Newline and control characters are canonical POSIX name characters:
        # such files are valid E inputs, only their display is withheld.
        for rel in ('early/line\nbreak.c', 'early/sub\nname/inner.c'):
            with self.subTest(hidden_input=rel[:14]):
                root, bm = self.fresh_records()
                self.touch_in(root, rel, b'x')
                self.assertEqual(bm.early_files(root), spec_early_scan(root))
                self.assertIn(rel, bm.early_files(root))
                exc = catch_stale(bm, ['out/virt/virt.bin'])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER,
                    ['early: out/manifest/early.json missing key inputs'],
                    ['sh early/build.sh']))
                self.assertNotIn(str(root), str(exc))
                self.assertNotIn(rel, str(exc))
                bm.begin('early', {'mode': 'none'})
                with contextlib.redirect_stdout(io.StringIO()):
                    bm.finish('early', spec_outputs('early', {'mode': 'none'}))
                self.assertEqual(set(bm.require(['out/virt/virt.bin'])),
                                 {'out/virt/virt.bin'})
                (root / rel).write_bytes(b'changed')
                exc = catch_stale(bm, ['out/virt/virt.bin'])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER,
                    ['early: out/manifest/early.json invalid value inputs'],
                    ['sh early/build.sh']))
                self.assertNotIn(str(root), str(exc))
                self.assertNotIn(rel, str(exc))
        # Raw non UTF-8 names with an E suffix are rejected the same way.
        # The name rules are also checked directly so hosts that cannot create
        # such files still cover the decision.
        self.assertFalse(self.bm._valid_path('early/raw\udcff.c'))
        self.assertFalse(self.bm._displayable('early/raw\udcff.c', self.root))
        self.assertTrue(self.bm._valid_path('early/board v2.h'))
        for name in ('early/board v2.h', 'patches/补丁.patch',
                     'drivers/serial@0.c', 'dts/board+2.dtsi'):
            self.assertTrue(self.bm._valid_path(name), name)
            self.assertTrue(self.bm._displayable(name, self.root), name)
            self.assertTrue(self.bm._display_path(name, self.root), name)
        root, bm = self.fresh_records()
        raw_suffix = os.fsencode(str(root)) + b'/early/raw\xff.c'
        try:
            handle = os.open(raw_suffix, os.O_CREAT | os.O_WRONLY)
        except OSError:
            handle = None
        if handle is not None:
            os.write(handle, b'x')
            os.close(handle)
            exc = catch_stale(bm, ['out/virt/virt.bin'])
            self.assertEqual(str(exc), refusal_text(
                SPEC_RUN_HEADER, ['early: out/manifest/early.json invalid value inputs'],
                ['sh early/build.sh']))
            self.assertNotIn('raw', str(exc).replace('Stale build', '').replace(
                'Rebuild', ''))
            result = self.run_cli(root, 'begin', 'early')
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, '')
            self.assertEqual(result.stderr, refusal_text(
                SPEC_BUILD_HEADER, ['early: out/manifest/early.json invalid value inputs'],
                ['sh early/build.sh']) + '\n')
            self.assertNotIn('Traceback', result.stderr)
            self.assertNotIn(str(root), result.stderr)
        # Directory links stay rejected, including one with an invalid name.
        for name, fragment in (('early/dir\nlink', 'dir\nlink'), ('early/dirlink.txt', None)):
            with self.subTest(dirlink=name[:12]):
                root, bm = self.fresh_records()
                os.symlink(root / 'dts', root / name)
                exc = catch_stale(bm, ['out/virt/virt.bin'])
                expected = 'early: out/manifest/early.json invalid value inputs' \
                    if fragment else 'early: %s unreadable' % name
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER, [expected], ['sh early/build.sh']))
                if fragment:
                    self.assertNotIn(fragment, str(exc))
                self.assertNotIn(str(root), str(exc))
        # S follows B: every ordinary file is an input, so a path that is not a
        # canonical relative path is refused, while newline names are valid
        # inputs whose text is never shown.
        root, bm = self.fresh_records()
        self.touch_in(root, 'patches/back\\slash.txt', b'x')
        exc = catch_stale(bm, [SPEC_ADT])
        self.assertEqual(str(exc), refusal_text(
            SPEC_RUN_HEADER, ['sources: out/manifest/sources.json invalid value inputs'],
            ['python3 diagnostic_sources.py']))
        self.assertNotIn('back\\slash', str(exc))
        self.assertNotIn(str(root), str(exc))
        result = self.run_cli(root, 'begin', 'sources', '--entry')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, refusal_text(
            SPEC_BUILD_HEADER,
            ['sources: out/manifest/sources.json invalid value inputs'],
            ['python3 diagnostic_sources.py --entry']) + '\n')
        self.assertNotIn('back\\slash', result.stderr)
        self.assertNotIn(str(root), result.stderr)
        for rel in ('dts/line\nbreak.txt', 'patches/line\nbreak/inner.dts'):
            with self.subTest(sources_hidden=rel[:14]):
                root, bm = self.fresh_records()
                self.touch_in(root, rel, b'x')
                self.assertIn(rel, bm.source_files(root))
                exc = catch_stale(bm, [SPEC_ADT])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER,
                    ['sources: out/manifest/sources.json missing key inputs'],
                    ['python3 diagnostic_sources.py']))
                self.assertNotIn(rel, str(exc))
                self.assertNotIn(str(root), str(exc))
                raw = {'entry': True, 'source': 'vendored', 'xnu': False}
                bm.begin('sources', raw)
                with contextlib.redirect_stdout(io.StringIO()):
                    bm.finish('sources', spec_outputs(
                        'sources', spec_normalize('sources', raw, promote=True)))
                self.assertEqual(set(bm.require([SPEC_ADT])), {SPEC_ADT})
                (root / rel).write_bytes(b'changed')
                exc = catch_stale(bm, [SPEC_ADT])
                self.assertEqual(str(exc), refusal_text(
                    SPEC_RUN_HEADER,
                    ['sources: out/manifest/sources.json invalid value inputs'],
                    ['python3 diagnostic_sources.py']))
                self.assertNotIn(rel, str(exc))
                self.assertNotIn(str(root), str(exc))

    @staticmethod
    def touch_in(root, rel, data):
        target = Path(root) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target


BRK = (0xd4200000 | (0xc2 << 5)).to_bytes(4, 'little')


SPECIAL_DRIVER = '''
import contextlib, io, json
import build_manifest
action = json.loads(%r)
out, err = io.StringIO(), io.StringIO()
result = {'out': '', 'err': '', 'status': 'ok', 'text': ''}
try:
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        if action[0] == 'require':
            build_manifest.require(action[1])
        elif action[0] == 'begin':
            build_manifest.begin(action[1], action[2])
        else:
            build_manifest.finish(action[1], action[2])
except build_manifest.StaleBuild as exc:
    result['status'] = 'stale'
    result['text'] = str(exc)
except BaseException as exc:
    result['status'] = 'error'
    result['text'] = type(exc).__name__ + ': ' + str(exc)
result['out'] = out.getvalue()
result['err'] = err.getvalue()
print('RESULT_JSON:' + json.dumps(result))
'''


class ManifestSpecialFiles(ManifestTestCase):
    """Reads go through one regular-file entry that never blocks."""

    TIMEOUT = 30

    def make_special(self, kind, path):
        if kind == 'fifo':
            os.mkfifo(path)
        elif kind == 'directory':
            path.mkdir()
        elif kind == 'socket':
            server = socket.socket(socket.AF_UNIX)
            self.addCleanup(server.close)
            server.bind(str(path))
        else:
            raise AssertionError(kind)
        self.assertFalse(path.is_file())
        return path

    def replace_with_special(self, root, kind, rel):
        path = Path(root) / rel
        if path.is_dir():
            shutil.rmtree(path)
        elif path.exists() or path.is_symlink():
            path.unlink()
        return self.make_special(kind, path)

    def library(self, root, action):
        """Run one library call in a bounded subprocess and return its record."""
        env = dict(os.environ)
        env['PYTHONPATH'] = str(root)
        code = SPECIAL_DRIVER % json.dumps(list(action))
        try:
            result = subprocess.run([sys.executable, '-c', code], cwd=str(root), env=env,
                                    capture_output=True, text=True, timeout=self.TIMEOUT)
        except subprocess.TimeoutExpired:
            self.fail('library call blocked on a special file: %r' % (action[:2],))
        self.assertEqual(result.returncode, 0, result.stderr)
        for line in reversed(result.stdout.splitlines()):
            if line.startswith(RESULT_MARKER):
                return json.loads(line[len(RESULT_MARKER):])
        self.fail('driver printed no result: ' + result.stdout + result.stderr)

    def cli(self, root, *argv):
        """Run build_manifest.py directly in a bounded subprocess."""
        try:
            return self.run_cli(root, *argv, timeout=self.TIMEOUT)
        except subprocess.TimeoutExpired:
            self.fail('CLI blocked on a special file: %r' % (argv,))

    def short_fresh(self):
        """Fresh fixture in a short root so AF_UNIX socket names fit."""
        base = '/tmp' if os.path.isdir('/tmp') else None
        root = Path(tempfile.mkdtemp(prefix='bm-s-', dir=base)).resolve()
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copytree(records_template(), root, dirs_exist_ok=True)
        return root, load_manifest(root)

    def test_special_files_are_refused_at_every_entry(self):
        early_outputs = spec_outputs('early', {'mode': 'none'})
        for kind in ('fifo', 'directory', 'socket'):
            with self.subTest(kind=kind):
                make_root = self.short_fresh if kind == 'socket' else self.fresh_records
                # A product path.
                root, bm = make_root()
                self.replace_with_special(root, kind, 'out/virt/virt.bin')
                payload = self.library(root, ('require', ['out/virt/virt.bin']))
                self.assertEqual(payload, {
                    'out': '', 'err': '', 'status': 'stale',
                    'text': refusal_text(SPEC_RUN_HEADER,
                                         ['early: out/virt/virt.bin unreadable'],
                                         ['sh early/build.sh'])})
                self.assertEqual(set(bm.require([SPEC_EFI])), {SPEC_EFI})
                self.assertEqual(self.library(root, ('begin', 'early', {'mode': 'none'}))
                                 ['status'], 'ok')
                payload = self.library(root, ('finish', 'early', early_outputs))
                self.assertEqual(payload['status'], 'stale')
                self.assertEqual(payload['text'], refusal_text(
                    SPEC_BUILD_HEADER, ['early: out/virt/virt.bin unreadable'],
                    ['sh early/build.sh']))
                self.assertFalse((root / 'out/manifest/early.json').exists())
                self.assertFalse((root / 'out/manifest/early.pending.json').exists())
                result = self.cli(root, 'begin', 'early')
                self.assertEqual(result.returncode, 0, result.stderr)
                result = self.cli(root, 'finish', 'early', *early_outputs)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, refusal_text(
                    SPEC_BUILD_HEADER, ['early: out/virt/virt.bin unreadable'],
                    ['sh early/build.sh']) + '\n')
                self.assertNotIn('Traceback', result.stderr)
                self.assertNotIn(str(root), result.stderr)
                # A record path.
                root, bm = make_root()
                self.replace_with_special(root, kind, 'out/manifest/early.json')
                payload = self.library(root, ('require', ['out/virt/virt.bin']))
                self.assertEqual(payload['text'], refusal_text(
                    SPEC_RUN_HEADER, ['early: out/manifest/early.json unreadable'],
                    ['sh early/build.sh']))
                # A staged path.
                root, bm = make_root()
                self.assertEqual(self.library(root, ('begin', 'early', {'mode': 'none'}))
                                 ['status'], 'ok')
                pending = root / 'out/manifest/early.pending.json'
                pending.unlink()
                self.make_special(kind, pending)
                payload = self.library(root, ('finish', 'early', early_outputs))
                self.assertEqual(payload['text'], refusal_text(
                    SPEC_BUILD_HEADER, ['early: out/manifest/early.json unreadable'],
                    ['sh early/build.sh']))
                self.assertFalse((root / 'out/manifest/early.json').exists())
                root, bm = make_root()
                result = self.cli(root, 'begin', 'early')
                self.assertEqual(result.returncode, 0, result.stderr)
                pending = root / 'out/manifest/early.pending.json'
                pending.unlink()
                self.make_special(kind, pending)
                result = self.cli(root, 'finish', 'early', *early_outputs)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, refusal_text(
                    SPEC_BUILD_HEADER, ['early: out/manifest/early.json unreadable'],
                    ['sh early/build.sh']) + '\n')
                self.assertNotIn('Traceback', result.stderr)
                self.assertNotIn(str(root), result.stderr)
                # A fixed dependency: ADT for consumers and probe.zig for EFI.
                root, bm = make_root()
                self.replace_with_special(root, kind, 'out/integration/mock.adt')
                payload = self.library(root, ('require', [SPEC_ADT]))
                self.assertEqual(payload['text'], refusal_text(
                    SPEC_RUN_HEADER, ['sources: out/integration/mock.adt unreadable'],
                    ['python3 diagnostic_sources.py']))
                self.assertEqual(set(bm.require(['out/virt/virt.bin'])),
                                 {'out/virt/virt.bin'})
                payload = self.library(root, ('begin', 'early', {'mode': 'upstream'}))
                self.assertEqual(payload['text'], refusal_text(
                    SPEC_BUILD_HEADER,
                    ['sources: out/integration/mock.adt unreadable',
                     'early: out/integration/mock.adt depends on stale sources',
                     'early: out/integration/mock.adt unreadable'],
                    ['python3 diagnostic_sources.py', 'sh early/build.sh --upstream']))
                self.assertFalse((root / 'out/manifest/early.pending.json').exists())
                result = self.cli(root, 'begin', 'early', '--upstream')
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertEqual(result.stderr, refusal_text(
                    SPEC_BUILD_HEADER,
                    ['sources: out/integration/mock.adt unreadable',
                     'early: out/integration/mock.adt depends on stale sources',
                     'early: out/integration/mock.adt unreadable'],
                    ['python3 diagnostic_sources.py', 'sh early/build.sh --upstream']) + '\n')
                self.assertNotIn('Traceback', result.stderr)
                self.assertNotIn(str(root), result.stderr)
                root, bm = make_root()
                self.replace_with_special(root, kind, 'probe.zig')
                payload = self.library(root, ('begin', 'efi', {}))
                self.assertEqual(payload['text'], refusal_text(
                    SPEC_BUILD_HEADER, ['efi: probe.zig unreadable'], ['sh build.sh']))
                self.assertFalse((root / 'out/manifest/efi.pending.json').exists())
                result = self.cli(root, 'begin', 'efi')
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, refusal_text(
                    SPEC_BUILD_HEADER, ['efi: probe.zig unreadable'],
                    ['sh build.sh']) + '\n')
                self.assertNotIn('Traceback', result.stderr)
                self.assertNotIn(str(root), result.stderr)

    def test_links_to_regular_files_stay_usable(self):
        root, bm = self.fresh_records()
        real = root / 'out/virt/virt-real.bin'
        real.write_bytes((root / 'out/virt/virt.bin').read_bytes())
        (root / 'out/virt/virt.bin').unlink()
        os.symlink(real, root / 'out/virt/virt.bin')
        self.assertEqual(len(bm.require(spec_complete_targets())), 191)
        payload = self.library(root, ('require', ['out/virt/virt.bin']))
        self.assertEqual(payload['status'], 'ok')
        # A dangling link keeps the missing reason; a link to a directory is
        # refused as unreadable.
        (root / 'out/c2q.efi').unlink()
        os.symlink('missing-target', root / 'out/c2q.efi')
        exc = catch_stale(bm, [SPEC_EFI])
        self.assertEqual(str(exc), refusal_text(
            SPEC_RUN_HEADER, ['efi: out/c2q.efi missing'], ['sh build.sh']))
        (root / 'out/c2q.efi').unlink()
        os.symlink(root / 'out/virt', root / 'out/c2q.efi')
        exc = catch_stale(bm, [SPEC_EFI])
        self.assertEqual(str(exc), refusal_text(
            SPEC_RUN_HEADER, ['efi: out/c2q.efi unreadable'], ['sh build.sh']))

    @staticmethod
    def touch_in(root, rel, data):
        target = Path(root) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target


def fake_content(rel):
    if rel == 'out/virt/trap.bin':
        return b'\0' * 0x10 + BRK + b'\0' * 0x20
    return ('manifest fixture %s\n' % rel).encode()


def copy_repository(destination):
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    for path in REPO.iterdir():
        if path.is_file():
            if path.name.startswith('test_') or path.name.startswith('.'):
                continue
            shutil.copyfile(path, destination / path.name)
    for folder in ('early', 'configs', 'dts', 'patches'):
        shutil.copytree(REPO / folder, destination / folder, dirs_exist_ok=True)


def make_records(root, sources=None, cold=None, early=None):
    root = Path(root)
    bm = load_manifest(root)
    defaults = {
        'sources': sources or {'entry': True, 'source': 'vendored', 'xnu': False},
        'cold': cold or {'context': True},
        'smp': {},
        'arminit': {},
        'early': early or {'mode': 'xnu'},
        'efi': {},
    }
    built = {}
    for stage in SPEC_STAGES:
        bm.begin(stage, defaults[stage])
        options = spec_normalize(stage, defaults[stage], promote=True)
        outputs = spec_outputs(stage, options)
        for rel in outputs:
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(fake_content(rel))
        with contextlib.redirect_stdout(io.StringIO()):
            bm.finish(stage, outputs)
        built[stage] = (options, outputs)
    return bm, built


def complete_targets(bm=None):
    return spec_complete_targets()


def check_real_records(bm, environ):
    """Require five complete, verified build records; strict in GitHub Actions."""
    targets = complete_targets(bm)
    problems = set()
    try:
        bm.require(targets)
    except bm.StaleBuild as exc:
        problems.update(item[0] for item in exc.problems)
    for stage in SPEC_STAGES:
        try:
            record = json.loads((bm.ROOT / 'out/manifest' / (stage + '.json')).read_text())
        except (OSError, ValueError, RecursionError):
            problems.add(stage)
            continue
        if not isinstance(record, dict) or record.get('options') != SPEC_REAL_OPTIONS[stage]:
            problems.add(stage)
    if problems:
        ordered = [stage for stage in SPEC_STAGES if stage in problems]
        label = ', '.join(ordered) if ordered else 'unknown'
        if environ.get('GITHUB_ACTIONS') == 'true':
            raise AssertionError('complete build records required: ' + label)
        raise unittest.SkipTest('complete build records required: ' + label)
    return targets


def catch_stale(module, targets):
    try:
        module.require(targets)
    except module.StaleBuild as exc:
        return exc
    raise AssertionError('StaleBuild not raised')


def hash_tree(root, files):
    return {rel: file_digest(Path(root) / rel) for rel in files}


def record_files(bm, root):
    files = set()
    for stage in SPEC_STAGES:
        record = json.loads((Path(root) / 'out/manifest' / (stage + '.json')).read_text())
        files.update(record['inputs'])
        files.update(record['outputs'])
    return sorted(files)


def rebuild_commands(bm, commands, source_option, produce=False):
    """Republish stages following the rebuild commands printed in a refusal.

    With produce=True the simulated build also regenerates outputs that are
    missing on disk, so recovery tests keep the original fault instead of
    restoring deleted products beforehand.
    """
    printed = []
    for command in commands:
        if command.startswith('python3 diagnostic_sources.py'):
            raw = {'entry': '--entry' in command, 'source': source_option,
                   'xnu': '--xnu' in command}
            stage = 'sources'
        elif command.startswith('python3 xnu_cold.py'):
            raw = {name: ('--' + name) in command for name in SPEC_OPTION_KEYS['cold']}
            stage = 'cold'
        elif command == 'python3 -c "import xnu_smp; xnu_smp.build()"':
            raw, stage = {}, 'smp'
        elif command == 'python3 -c "import xnu_arminit; xnu_arminit.build()"':
            raw, stage = {}, 'arminit'
        elif command.startswith('sh early/build.sh'):
            mode = 'xnu' if '--xnu' in command else 'upstream' if '--upstream' in command else 'none'
            raw, stage = {'mode': mode}, 'early'
        elif command == 'sh build.sh':
            raw, stage = {}, 'efi'
        else:
            raise AssertionError('unexpected rebuild command: ' + command)
        bm.begin(stage, raw)
        options = spec_normalize(stage, raw, promote=True)
        outputs = spec_outputs(stage, options)
        if produce:
            for rel in outputs:
                path = bm.ROOT / rel
                if not path.is_file():
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(fake_content(rel))
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            if stage == 'cold' and options['context']:
                bm.begin('smp', {})
                smp_outputs = spec_outputs('smp', {})
                if produce:
                    for rel in smp_outputs:
                        path = bm.ROOT / rel
                        if not path.is_file():
                            path.parent.mkdir(parents=True, exist_ok=True)
                            path.write_bytes(fake_content(rel))
                bm.finish('smp', smp_outputs)
            bm.finish(stage, outputs)
        printed.extend(buffer.getvalue().splitlines())
    return printed


def run_copy_suite(case, root, bm):
    """Run N1-N4 negatives and P2 recoveries on isolated copies of real files."""
    root = Path(root).resolve()
    targets = complete_targets(bm)
    files = record_files(bm, root)
    original = hash_tree(root, files)
    originals_text = {stage: (root / 'out/manifest' / (stage + '.json')).read_text()
                      for stage in SPEC_STAGES}
    source_option = json.loads(originals_text['sources'])['options']['source']
    smp_command = 'python3 -c "import xnu_smp; xnu_smp.build()"'

    def fresh():
        copy_root = Path(tempfile.mkdtemp(prefix='bm-real-')).resolve()
        case.addCleanup(shutil.rmtree, copy_root, True)
        for rel in files:
            source = root / rel
            target = copy_root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        shutil.copyfile(MANIFEST_SOURCE, copy_root / 'build_manifest.py')
        (copy_root / 'out/manifest').mkdir(parents=True, exist_ok=True)
        for stage, text in originals_text.items():
            (copy_root / 'out/manifest' / (stage + '.json')).write_text(text)
        return copy_root, load_manifest(copy_root)

    def refusal(copy_bm, selection):
        exc = catch_stale(copy_bm, selection)
        case.assertTrue(str(exc).startswith(SPEC_RUN_HEADER), str(exc))
        return problem_lines(exc), command_lines(exc), str(exc)

    def verify(copy_bm, commands, selection, expected_lines):
        printed = rebuild_commands(copy_bm, commands, source_option)
        case.assertTrue(all(line.startswith('manifest ') for line in printed), printed[:3])
        case.assertEqual(set(copy_bm.require(selection)), set(selection))
        return printed

    # N1: ADT replaced or deleted, and a valid new sources record with old consumers.
    copy_root, cb = fresh()
    adt = copy_root / 'out/integration/mock.adt'
    saved_adt = adt.read_bytes()
    old_adt = digest(saved_adt)[:12]
    adt.write_bytes(b'replaced adt')
    new_adt = digest(b'replaced adt')[:12]
    lines, commands, _ = refusal(cb, targets)
    case.assertEqual(lines, [
        'sources: out/integration/mock.adt changed (recorded %s, found %s)' % (old_adt, new_adt),
        'cold: out/integration/mock.adt changed (recorded %s, found %s)' % (old_adt, new_adt),
        'arminit: out/integration/mock.adt changed (recorded %s, found %s)' % (old_adt, new_adt),
        'early: out/integration/mock.adt changed (recorded %s, found %s)' % (old_adt, new_adt)])
    case.assertEqual(commands, ['python3 diagnostic_sources.py --entry',
                                'python3 xnu_cold.py --context', SPEC_ARMINIT_COMMAND,
                                'sh early/build.sh --xnu'])
    case.assertEqual(set(cb.require(['out/virt/smp2.elf'])), {'out/virt/smp2.elf'})
    case.assertEqual(len(cb.require(list(SPEC_EARLY_BINS))), 8)
    case.assertEqual(set(cb.require([SPEC_EFI])), {SPEC_EFI})
    adt.write_bytes(saved_adt)
    printed = verify(cb, commands, targets, lines)
    case.assertEqual(len(printed), 50 + 27 + 98 + 5 + 10)

    copy_root, cb = fresh()
    adt = copy_root / 'out/integration/mock.adt'
    saved_adt = adt.read_bytes()
    adt.unlink()
    lines, commands, _ = refusal(cb, targets)
    case.assertEqual(lines, ['sources: out/integration/mock.adt missing',
                             'cold: out/integration/mock.adt missing',
                             'arminit: out/integration/mock.adt missing',
                             'early: out/integration/mock.adt missing'])
    case.assertEqual(commands, ['python3 diagnostic_sources.py --entry',
                                'python3 xnu_cold.py --context', SPEC_ARMINIT_COMMAND,
                                'sh early/build.sh --xnu'])
    case.assertEqual(set(cb.require(['out/virt/smp2.elf'])), {'out/virt/smp2.elf'})
    case.assertEqual(set(cb.require([SPEC_EFI])), {SPEC_EFI})
    adt.write_bytes(saved_adt)
    verify(cb, commands, targets, lines)

    copy_root, cb = fresh()
    adt = copy_root / 'out/integration/mock.adt'
    adt.write_bytes(b'fresh adt bytes')
    fresh_adt = digest(b'fresh adt bytes')[:12]
    record = json.loads(originals_text['sources'])
    record['outputs']['out/integration/mock.adt'] = digest(b'fresh adt bytes')
    (copy_root / 'out/manifest/sources.json').write_text(
        json.dumps(record, indent=2, sort_keys=True) + '\n')
    lines, commands, _ = refusal(cb, targets)
    cold_old = json.loads(originals_text['cold'])['inputs']['out/integration/mock.adt'][:12]
    case.assertEqual(lines, [
        'cold: out/integration/mock.adt changed (recorded %s, found %s)' % (cold_old, fresh_adt),
        'arminit: out/integration/mock.adt changed (recorded %s, found %s)' % (cold_old, fresh_adt),
        'early: out/integration/mock.adt changed (recorded %s, found %s)' % (cold_old, fresh_adt)])
    case.assertEqual(commands, ['python3 xnu_cold.py --context', SPEC_ARMINIT_COMMAND,
                                'sh early/build.sh --xnu'])
    case.assertEqual(set(cb.require(['out/virt/smp2.elf'])), {'out/virt/smp2.elf'})
    case.assertEqual(set(cb.require([SPEC_EFI])), {SPEC_EFI})
    verify(cb, commands, targets, lines)

    # N2: deleted selected cold and SMP ELFs; unselected missing files stay tolerated.
    copy_root, cb = fresh()
    cold_elf = 'out/virt/ctxrcvearly.elf'
    saved_cold = (copy_root / cold_elf).read_bytes()
    unselected = 'out/virt/ctxurgentirq.elf'
    unselected_bytes = (copy_root / unselected).read_bytes()
    (copy_root / cold_elf).unlink()
    (copy_root / unselected).unlink()
    case.assertEqual(set(cb.require(['out/virt/cold.elf'])), {'out/virt/cold.elf'})
    lines, commands, _ = refusal(cb, [cold_elf])
    case.assertEqual(lines, ['cold: %s missing' % cold_elf])
    case.assertEqual(commands, ['python3 xnu_cold.py --context'])
    (copy_root / cold_elf).write_bytes(saved_cold)
    (copy_root / unselected).write_bytes(unselected_bytes)
    verify(cb, commands, [cold_elf], lines)

    copy_root, cb = fresh()
    smp_elf = 'out/virt/smp4.elf'
    saved_smp = (copy_root / smp_elf).read_bytes()
    (copy_root / smp_elf).unlink()
    selection = ['out/virt/ctxpair.elf', smp_elf, 'out/virt/virt.bin', SPEC_EFI]
    lines, commands, _ = refusal(cb, selection)
    case.assertEqual(lines, ['smp: %s missing' % smp_elf])
    case.assertEqual(commands, [smp_command])
    (copy_root / smp_elf).write_bytes(saved_smp)
    verify(cb, commands, selection, lines)

    # N3: independent A/B configuration fixtures, cross-copied objects and consumers.
    b_root = Path(tempfile.mkdtemp(prefix='bm-config-b-')).resolve()
    case.addCleanup(shutil.rmtree, b_root, True)
    for rel in files:
        source = root / rel
        target = b_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    shutil.copyfile(MANIFEST_SOURCE, b_root / 'build_manifest.py')
    b_bm = load_manifest(b_root)
    b_config = b_root / 'configs/c2q_diag_defconfig'
    b_config.write_bytes(b_config.read_bytes() + b'\n# configuration B\n')
    for rel in SPEC_O2:
        path = b_root / rel
        path.write_bytes(path.read_bytes() + b'# configuration B object\n')
    for stage in ('cold', 'smp', 'arminit', 'early', 'efi'):
        options = spec_normalize(stage, json.loads(originals_text[stage])['options'],
                                 promote=True)
        for rel in spec_outputs(stage, options):
            path = b_root / rel
            path.write_bytes(path.read_bytes() + b'# configuration B output\n')
    with contextlib.redirect_stdout(io.StringIO()):
        for stage in SPEC_STAGES:
            raw = json.loads(originals_text[stage])['options']
            b_bm.begin(stage, raw)
            options = spec_normalize(stage, raw, promote=True)
            b_bm.finish(stage, spec_outputs(stage, options))
    b_targets = complete_targets(b_bm)
    case.assertEqual(set(b_bm.require(b_targets)), set(b_targets))

    # Cross-copy only the objects of B into A: sources, cold, IPC, SMP and xnu reject.
    copy_root, cb = fresh()
    selection = ['out/virt/cold.elf', 'out/virt/ctxrcvearly.elf', 'out/virt/smp2.elf',
                 'out/virt/arminit.elf', 'out/virt/xnu.bin', 'out/virt/virt.bin', SPEC_EFI]
    for rel in SPEC_O2:
        shutil.copyfile(b_root / rel, copy_root / rel)
    expected = spec_expected_refusal(copy_root, selection)
    lines, commands, text = refusal(cb, selection)
    case.assertEqual(text, expected)
    case.assertIn('sources: out/xnu-objects/start.o changed (', text)
    case.assertIn('cold: out/xnu-objects/start.o changed (', text)
    case.assertIn('smp: out/xnu-objects/start.o changed (', text)
    case.assertIn('arminit: out/xnu-objects/start.o changed (', text)
    case.assertIn('early: out/xnu-objects/bcopy.o changed (', text)
    case.assertEqual(len(cb.require(list(SPEC_EARLY_BINS))), 8)
    case.assertEqual(set(cb.require([SPEC_EARLY_UPSTREAM])), {SPEC_EARLY_UPSTREAM})
    case.assertEqual(set(cb.require([SPEC_EFI])), {SPEC_EFI})
    for target in selection[:4]:
        with case.subTest(cross_object=target):
            case.assertTrue(catch_stale(cb, [target]))
    for rel in SPEC_O2:
        shutil.copyfile(root / rel, copy_root / rel)
    printed = verify(cb, commands, selection, lines)
    case.assertTrue(printed)

    # Swap B's valid sources record, configuration and objects into A: only old
    # consumers are stale; the rebuild commands omit the sources stage.
    copy_root, cb = fresh()
    shutil.copyfile(b_root / 'configs/c2q_diag_defconfig',
                    copy_root / 'configs/c2q_diag_defconfig')
    for rel in SPEC_O2:
        shutil.copyfile(b_root / rel, copy_root / rel)
    shutil.copyfile(b_root / 'out/manifest/sources.json',
                    copy_root / 'out/manifest/sources.json')
    case.assertEqual(set(cb.require([SPEC_ADT, 'out/xnu-objects/start.o'])),
                     {SPEC_ADT, 'out/xnu-objects/start.o'})
    expected = spec_expected_refusal(copy_root, selection)
    lines, commands, text = refusal(cb, selection)
    case.assertEqual(text, expected)
    case.assertNotIn('python3 diagnostic_sources.py', commands)
    case.assertEqual(len(cb.require(list(SPEC_EARLY_BINS))), 8)
    case.assertEqual(set(cb.require([SPEC_EFI])), {SPEC_EFI})
    printed = rebuild_commands(cb, commands, source_option)
    case.assertTrue(all(line.startswith('manifest ') for line in printed))
    case.assertEqual(set(cb.require(selection)), set(selection))

    copy_root, cb = fresh()
    rebuild_commands(cb, ['python3 diagnostic_sources.py --xnu'], source_option)
    case.assertEqual(set(cb.require([SPEC_EARLY_XNU])), {SPEC_EARLY_XNU})
    case.assertEqual(set(cb.require([SPEC_EARLY_UPSTREAM])), {SPEC_EARLY_UPSTREAM})
    case.assertEqual(len(cb.require(list(SPEC_EARLY_BINS))), 8)
    case.assertEqual(set(cb.require([SPEC_EFI])), {SPEC_EFI})
    lines, commands, _ = refusal(cb, ['out/virt/cold.elf'])
    case.assertEqual(lines, ['cold: out/virt/cold.elf requires --entry (found --xnu)'])
    case.assertEqual(commands, ['python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py'])
    verify(cb, commands, ['out/virt/cold.elf'], lines)

    copy_root, cb = fresh()
    bcopy = 'out/xnu-objects/bcopy.o'
    saved_bcopy = (copy_root / bcopy).read_bytes()
    other_bcopy = (b_root / bcopy).read_bytes()
    (copy_root / bcopy).write_bytes(other_bcopy)
    old_bcopy = digest(saved_bcopy)[:12]
    new_bcopy = digest(other_bcopy)[:12]
    lines, commands, _ = refusal(cb, [SPEC_EARLY_XNU])
    case.assertEqual(lines, [
        'sources: %s changed (recorded %s, found %s)' % (bcopy, old_bcopy, new_bcopy),
        'early: %s changed (recorded %s, found %s)' % (bcopy, old_bcopy, new_bcopy)])
    case.assertEqual(commands, ['python3 diagnostic_sources.py --xnu',
                                'sh early/build.sh --xnu'])
    case.assertEqual(set(cb.require([SPEC_EARLY_UPSTREAM])), {SPEC_EARLY_UPSTREAM})
    case.assertEqual(len(cb.require(list(SPEC_EARLY_BINS))), 8)
    case.assertEqual(set(cb.require([SPEC_EFI])), {SPEC_EFI})
    (copy_root / bcopy).write_bytes(saved_bcopy)
    verify(cb, commands, [SPEC_EARLY_XNU], lines)

    copy_root, cb = fresh()
    defconfig = 'configs/c2q_diag_defconfig'
    saved_defconfig = (copy_root / defconfig).read_bytes()
    changed = saved_defconfig + b'\n# changed\n'
    (copy_root / defconfig).write_bytes(changed)
    lines, commands, _ = refusal(cb, targets)
    case.assertIn('sources: %s changed (recorded %s, found %s)' % (
        defconfig, digest(saved_defconfig)[:12], digest(changed)[:12]), lines)
    stages = {line.split(':', 1)[0] for line in lines}
    case.assertEqual(stages, {'sources', 'cold', 'smp', 'arminit', 'early'})
    case.assertEqual(commands, ['python3 diagnostic_sources.py --entry',
                                'python3 xnu_cold.py --context', SPEC_ARMINIT_COMMAND,
                                'sh early/build.sh --xnu'])
    case.assertEqual(len(cb.require(list(SPEC_EARLY_BINS))), 8)
    case.assertEqual(set(cb.require([SPEC_EFI])), {SPEC_EFI})
    smp_lines, smp_commands, _ = refusal(cb, ['out/virt/smp2.elf'])
    case.assertTrue(any(line.startswith('sources: %s changed (' % defconfig)
                        for line in smp_lines), smp_lines)
    case.assertEqual(smp_commands, ['python3 diagnostic_sources.py --entry', smp_command])
    (copy_root / defconfig).write_bytes(saved_defconfig)
    printed = verify(cb, commands, targets, lines)
    case.assertEqual(len(printed), 50 + 27 + 98 + 5 + 10)

    # N4: both specification sha256 values and selected record input digests.
    for spec_rel in ('diagnostic-sources.json', 'xnu-source.json'):
        with case.subTest(spec=spec_rel):
            copy_root, cb = fresh()
            saved_spec = (copy_root / spec_rel).read_bytes()
            data = json.loads(saved_spec)
            if isinstance(data, list):
                data[0]['sha256'] = '0' * 64
            else:
                data['sha256'] = '0' * 64
            changed = (json.dumps(data, indent=2, sort_keys=True) + '\n').encode()
            (copy_root / spec_rel).write_bytes(changed)
            lines, commands, text = refusal(cb, targets)
            case.assertIn('sources: %s changed (recorded %s, found %s)' % (
                spec_rel, digest(saved_spec)[:12], digest(changed)[:12]), lines)
            case.assertEqual({line.split(':', 1)[0] for line in lines},
                             {'sources', 'cold', 'smp', 'arminit', 'early'})
            case.assertEqual(commands, ['python3 diagnostic_sources.py --entry',
                                        'python3 xnu_cold.py --context',
                                        SPEC_ARMINIT_COMMAND,
                                        'sh early/build.sh --xnu'])
            case.assertEqual(len(cb.require(list(SPEC_EARLY_BINS))), 8)
            case.assertEqual(set(cb.require([SPEC_EFI])), {SPEC_EFI})
            with case.assertRaises(cb.StaleBuild) as caught:
                cb.begin('cold', {'context': True})
            case.assertTrue(str(caught.exception).startswith(SPEC_BUILD_HEADER))
            case.assertIn('sources: %s changed' % spec_rel, str(caught.exception))
            case.assertIn('cold: out/integration/mock.adt depends on stale sources',
                          str(caught.exception))
            (copy_root / spec_rel).write_bytes(saved_spec)
            verify(cb, commands, targets, lines)

    record_cases = [
        ('sources', 'board.toml', '0' * 64, [SPEC_ADT], ['python3 diagnostic_sources.py']),
        ('cold', 'out/integration/mock.adt', 'b' * 64, ['out/virt/cold.elf'],
         ['python3 xnu_cold.py']),
        ('early', 'early/virt.c', 'c' * 64, ['out/virt/virt.bin'], ['sh early/build.sh']),
        ('arminit', 'xnu_arminit.py', 'f' * 64, ['out/virt/arminit.elf'],
         [SPEC_ARMINIT_COMMAND]),
        ('efi', 'probe.zig', 'd' * 64, [SPEC_EFI], ['sh build.sh']),
    ]
    for stage, key, fake, selection, expected_commands in record_cases:
        with case.subTest(stage=stage, key=key):
            copy_root, cb = fresh()
            record = json.loads(originals_text[stage])
            actual = record['inputs'][key]
            record['inputs'][key] = fake
            (copy_root / 'out/manifest' / (stage + '.json')).write_text(
                json.dumps(record, indent=2, sort_keys=True) + '\n')
            lines, commands, _ = refusal(cb, selection)
            case.assertEqual(lines, ['%s: %s changed (recorded %s, found %s)' % (
                stage, key, fake[:12], actual[:12])])
            case.assertEqual(commands, expected_commands)
            verify(cb, commands, selection, lines)

    # Consumer snapshot differs from the producer record output.
    copy_root, cb = fresh()
    record = json.loads(originals_text['cold'])
    actual_obj = record['inputs']['out/xnu-objects/start.o']
    record['inputs']['out/xnu-objects/start.o'] = 'e' * 64
    (copy_root / 'out/manifest/cold.json').write_text(
        json.dumps(record, indent=2, sort_keys=True) + '\n')
    lines, commands, _ = refusal(cb, ['out/virt/cold.elf'])
    case.assertEqual(lines, ['cold: out/xnu-objects/start.o changed (recorded %s, found %s)' % (
        'e' * 12, actual_obj[:12])])
    case.assertEqual(commands, ['python3 xnu_cold.py'])
    verify(cb, commands, ['out/virt/cold.elf'], lines)

    case.assertEqual(set(bm.require(targets)), set(targets))
    case.assertEqual(hash_tree(root, files), original)
    for stage, text in originals_text.items():
        case.assertEqual((root / 'out/manifest' / (stage + '.json')).read_text(), text)


_FIXTURE_TEMPLATES = {}


def cached_template(key, builder):
    if key not in _FIXTURE_TEMPLATES:
        root = builder()
        atexit.register(shutil.rmtree, root, True)
        _FIXTURE_TEMPLATES[key] = root
    return _FIXTURE_TEMPLATES[key]


def repo_template():
    """Read-only copy of the repository layout used by entry-level fixtures."""
    def build():
        root = Path(tempfile.mkdtemp(prefix='bm-repo-')).resolve()
        copy_repository(root)
        return root
    return cached_template('repo', build)


def records_template():
    """Read-only five-stage fixture shared by tests that copy per case."""
    def build():
        root = Path(tempfile.mkdtemp(prefix='bm-records-')).resolve()
        shutil.copytree(repo_template(), root, dirs_exist_ok=True)
        make_records(root)
        return root
    return cached_template('records', build)


def alt_fixture_template():
    """Read-only second configuration fixture with self-consistent records."""
    def build():
        root = Path(tempfile.mkdtemp(prefix='bm-alt-')).resolve()
        shutil.copytree(records_template(), root, dirs_exist_ok=True)
        bm = load_manifest(root)
        originals = {}
        for stage in SPEC_STAGES:
            record = json.loads((root / 'out/manifest' / (stage + '.json')).read_text())
            originals[stage] = record['options']
        config = root / 'configs/c2q_diag_defconfig'
        config.write_bytes(config.read_bytes() + b'\n# configuration B\n')
        for rel in SPEC_O2:
            path = root / rel
            path.write_bytes(path.read_bytes() + b'\n# configuration B object\n')
        for stage in ('cold', 'smp', 'early', 'efi'):
            options = spec_normalize(stage, originals[stage], promote=True)
            for rel in spec_outputs(stage, options):
                path = root / rel
                path.write_bytes(path.read_bytes() + b'\n# configuration B output\n')
        with contextlib.redirect_stdout(io.StringIO()):
            for stage in SPEC_STAGES:
                raw = originals[stage]
                bm.begin(stage, raw)
                options = spec_normalize(stage, raw, promote=True)
                bm.finish(stage, spec_outputs(stage, options))
        targets = complete_targets(bm)
        assert set(bm.require(targets)) == set(targets)
        return root
    return cached_template('alt', build)


def refusal_text(header, lines, commands):
    """Complete diagnostic text as printed by str(StaleBuild)."""
    return '\n'.join([header] + ['  ' + line for line in lines] +
                     [SPEC_REBUILD_HEADER] + ['  ' + command for command in commands])


def make_deep_tree(base, depth, leaf=None):
    """Create depth single-letter directories below base without long paths."""
    base.mkdir(parents=True, exist_ok=True)
    previous = os.getcwd()
    try:
        os.chdir(base)
        for _ in range(depth):
            try:
                os.mkdir('a')
            except FileExistsError:
                pass
            os.chdir('a')
        if leaf:
            Path(leaf).write_bytes(b'deep leaf\n')
    finally:
        os.chdir(previous)


def remove_deep_tree(base, depth):
    """Remove a deep directory chain from the bottom up without recursion."""
    if not base.exists():
        return
    previous = os.getcwd()
    try:
        os.chdir(base)
        reached = 0
        for _ in range(depth):
            try:
                os.chdir('a')
            except OSError:
                break
            reached += 1
        for entry in os.scandir('.'):
            try:
                os.unlink(entry.name)
            except OSError:
                pass
        for _ in range(reached):
            os.chdir('..')
            try:
                os.rmdir('a')
            except OSError:
                pass
    finally:
        os.chdir(previous)


class ManifestRealRecords(ManifestTestCase):
    def test_environment_branch_rejects_incomplete_and_skips_elsewhere(self):
        with self.assertRaises(AssertionError) as caught:
            check_real_records(self.bm, {'GITHUB_ACTIONS': 'true'})
        message = str(caught.exception)
        self.assertTrue(message.startswith('complete build records required: '))
        for stage in SPEC_STAGES:
            self.assertIn(stage, message)
        for environ in ({}, {'GITHUB_ACTIONS': 'True'}, {'GITHUB_ACTIONS': '1'},
                        {'GITHUB_ACTIONS': 'false'}, {'GITHUB_ACTIONS': 'true '}):
            with self.subTest(environ=environ):
                with self.assertRaises(unittest.SkipTest) as skipped:
                    check_real_records(self.bm, environ)
                for stage in SPEC_STAGES:
                    self.assertIn(stage, str(skipped.exception))

    def test_environment_branch_requires_archive_and_full_options(self):
        bm, built = make_records(self.root, sources={
            'entry': True, 'source': 'archive', 'xnu': False})
        for stage in SPEC_STAGES:
            record = json.loads((self.root / 'out/manifest' / (stage + '.json')).read_text())
            self.assertEqual(record['options'], SPEC_REAL_OPTIONS[stage])
        self.assertEqual(len(check_real_records(bm, {})), 191)
        self.assertEqual(len(check_real_records(bm, {'GITHUB_ACTIONS': 'true'})), 191)
        # A complete vendored fixture must not pass as verified records.
        vendored = self.make_copy_with(source='vendored')
        with self.assertRaises(AssertionError) as caught:
            check_real_records(vendored, {'GITHUB_ACTIONS': 'true'})
        self.assertIn('sources', str(caught.exception))
        with self.assertRaises(unittest.SkipTest) as skipped:
            check_real_records(vendored, {})
        self.assertIn('sources', str(skipped.exception))
        # Narrow sources keep old files but lose qualification for consumers.
        bm.begin('sources', {'entry': False, 'source': 'archive', 'xnu': True})
        options = spec_normalize('sources', {'entry': False, 'source': 'archive', 'xnu': True},
                                 promote=True)
        with contextlib.redirect_stdout(io.StringIO()):
            bm.finish('sources', spec_outputs('sources', options))
        with self.assertRaises(AssertionError) as caught:
            check_real_records(bm, {'GITHUB_ACTIONS': 'true'})
        message = str(caught.exception)
        for stage in ('sources', 'cold', 'smp', 'arminit'):
            self.assertIn(stage, message)
        self.assertNotIn('early', message)
        self.assertNotIn('efi', message)
        with self.assertRaises(unittest.SkipTest) as skipped:
            check_real_records(bm, {})
        for stage in ('sources', 'cold', 'smp', 'arminit'):
            self.assertIn(stage, str(skipped.exception))

    def test_environment_branch_narrow_cold_and_early(self):
        bm, built = make_records(self.root, sources={
            'entry': True, 'source': 'archive', 'xnu': False})
        bm.begin('cold', {})
        with contextlib.redirect_stdout(io.StringIO()):
            bm.finish('cold', spec_outputs('cold', spec_normalize('cold', {}, promote=True)))
        with self.assertRaises(AssertionError) as caught:
            check_real_records(bm, {'GITHUB_ACTIONS': 'true'})
        self.assertIn('cold', str(caught.exception))
        self.assertNotIn('early', str(caught.exception))
        self.assertNotIn('efi', str(caught.exception))
        fresh = self.make_copy_with(source='archive')
        fresh.begin('early', {'mode': 'upstream'})
        with contextlib.redirect_stdout(io.StringIO()):
            fresh.finish('early', spec_outputs(
                'early', spec_normalize('early', {'mode': 'upstream'}, promote=True)))
        with self.assertRaises(AssertionError) as caught:
            check_real_records(fresh, {'GITHUB_ACTIONS': 'true'})
        self.assertIn('early', str(caught.exception))
        self.assertNotIn('efi', str(caught.exception))

    def test_environment_branch_stale_records(self):
        bm, built = make_records(self.root, sources={
            'entry': True, 'source': 'archive', 'xnu': False})
        (self.root / 'out/integration/mock.adt').write_bytes(b'corrupted adt')
        with self.assertRaises(AssertionError) as caught:
            check_real_records(bm, {'GITHUB_ACTIONS': 'true'})
        for stage in ('sources', 'cold', 'arminit', 'early'):
            self.assertIn(stage, str(caught.exception))
        for environ in ({}, {'GITHUB_ACTIONS': 'True'}, {'GITHUB_ACTIONS': '1'}):
            with self.assertRaises(unittest.SkipTest) as skipped:
                check_real_records(bm, environ)
            for stage in ('sources', 'cold', 'arminit', 'early'):
                self.assertIn(stage, str(skipped.exception))

    def test_environment_branch_lists_source_options_with_stale_consumers(self):
        make_records(self.root, sources={'entry': True, 'source': 'vendored', 'xnu': False})
        other = Path(tempfile.mkdtemp(prefix='bm-other-')).resolve()
        self.addCleanup(shutil.rmtree, other, True)
        shutil.copytree(template(), other, dirs_exist_ok=True)
        make_records(other, sources={'entry': True, 'source': 'vendored', 'xnu': False})
        other_bm = load_manifest(other)
        config = other / 'configs/c2q_diag_defconfig'
        config.write_bytes(config.read_bytes() + b'\n# second configuration\n')
        obj = other / 'out/xnu-objects/start.o'
        obj.write_bytes(obj.read_bytes() + b'# second configuration object\n')
        other_bm.begin('sources', {'entry': True, 'source': 'vendored', 'xnu': False})
        options = spec_normalize('sources', {'entry': True, 'source': 'vendored', 'xnu': False},
                                 promote=True)
        with contextlib.redirect_stdout(io.StringIO()):
            other_bm.finish('sources', spec_outputs('sources', options))
        self.assertEqual(set(other_bm.require([SPEC_ADT, obj.relative_to(other).as_posix()])),
                         {SPEC_ADT, 'out/xnu-objects/start.o'})
        (self.root / 'configs/c2q_diag_defconfig').write_bytes(config.read_bytes())
        (self.root / 'out/xnu-objects/start.o').write_bytes(obj.read_bytes())
        (self.root / 'out/manifest/sources.json').write_text(
            (other / 'out/manifest/sources.json').read_text())
        expected = 'complete build records required: sources, cold, smp, arminit'
        with self.assertRaises(AssertionError) as caught:
            check_real_records(self.bm, {'GITHUB_ACTIONS': 'true'})
        self.assertEqual(str(caught.exception), expected)
        for environ in ({}, {'GITHUB_ACTIONS': 'True'}, {'GITHUB_ACTIONS': '1'}):
            with self.subTest(environ=environ):
                with self.assertRaises(unittest.SkipTest) as skipped:
                    check_real_records(self.bm, environ)
                self.assertEqual(str(skipped.exception), expected)

    def make_copy_with(self, source):
        root = Path(tempfile.mkdtemp(prefix='bm-real-')).resolve()
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copytree(template(), root, dirs_exist_ok=True)
        make_records(root, sources={'entry': True, 'source': source, 'xnu': False})
        return load_manifest(root)

    def test_copy_suite_on_fixture_records(self):
        bm, built = make_records(self.root)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            run_copy_suite(self, self.root, bm)
        self.assertEqual(output.getvalue(), '')

    def test_real_repository_records(self):
        bm = load_manifest(REPO)
        check_real_records(bm, os.environ)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            run_copy_suite(self, REPO, bm)
        self.assertEqual(output.getvalue(), '')


NEEDS_BUILD = unittest.skipUnless(sys.version_info >= (3, 12),
                                 'build stages need the Python 3.12 modules')
RESULT_MARKER = 'RESULT_JSON:'


def make_fixture_archive():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as bundle:
        info = tarfile.TarInfo('xnu/README')
        data = b'fixture xnu source\n'
        info.size = len(data)
        bundle.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def make_tree_archive(folder):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as bundle:
        base = Path(folder)
        for path in sorted(base.rglob('*')):
            if not path.is_file():
                continue
            data = path.read_bytes()
            info = tarfile.TarInfo('fixture-ref/' + path.relative_to(base).as_posix())
            info.size = len(data)
            bundle.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def run_driver(case, root, code, cwd=None, env=None):
    merged = dict(os.environ)
    merged.pop('PYTHONPATH', None)
    merged['PYTHONPATH'] = str(root)
    if env:
        merged.update(env)
    result = subprocess.run([sys.executable, '-c', code], cwd=str(cwd or root), env=merged,
                            capture_output=True, text=True)
    case.assertEqual(result.returncode, 0, result.stderr)
    for line in reversed(result.stdout.splitlines()):
        if line.startswith(RESULT_MARKER):
            return json.loads(line[len(RESULT_MARKER):])
    case.fail('driver printed no result: ' + result.stdout + result.stderr)


ENTRY_MATRIX_DRIVER = """
import contextlib, io, json, shutil, subprocess
import build_manifest, qemu_check, xnu_smp, trace_ipc, xnu_arminit
class Found(Exception):
    pass
calls = []
requires = []
message = ['']
def stub_process(*args, **kwargs):
    calls.append('process')
    raise Found()
def stub_popen(*args, **kwargs):
    calls.append('process')
    raise Found()
subprocess.run = stub_process
subprocess.check_output = stub_process
subprocess.Popen = stub_popen
shutil.which = lambda name: 'nm'
real_require = build_manifest.require
def require(targets):
    requires.append(list(targets))
    return real_require(targets)
build_manifest.require = require
FLAGS = ('upstream', 'xnu', 'cold', 'platform', 'identify', 'timer', 'queue', 'context',
         'arminit')
BATCH = ['--' + name for name in FLAGS]
ENTRIES = [
    ('qemu_batch', 'qemu_check.run(qemu_check.build_parser().parse_args(BATCH))'),
    ('qemu_boot_cold', "qemu_check.boot(512, cold='irq', timer_hz=19200000)"),
    ('qemu_boot_virt', 'qemu_check.boot(512)'),
    ('qemu_boot_efi', "qemu_check.boot(512, efi='/usr/share/fw.fd')"),
    ('qemu_boot_upstream', 'qemu_check.boot(512, upstream=True)'),
    ('qemu_boot_xnu', 'qemu_check.boot(512, xnu=True)'),
    ('smp_run', 'xnu_smp.run()'),
    ('smp_boot', "xnu_smp.boot(2, 'hvc')"),
    ('ipc_run', 'trace_ipc.run()'),
    ('ipc_check', "trace_ipc.check_trace('ctxrcvearly', 19200000)"),
]
results = {}
for name, code in ENTRIES:
    calls[:] = []
    requires[:] = []
    message[0] = ''
    out, err = io.StringIO(), io.StringIO()
    status = 'error'
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            exec(code, globals())
        status = 'finished'
    except Found:
        status = 'launched'
    except build_manifest.StaleBuild as exc:
        status = 'stale'
        message[0] = str(exc)
    except BaseException as exc:
        status = 'unexpected:' + type(exc).__name__ + ':' + str(exc)
    results[name] = {'status': status, 'calls': list(calls), 'requires': requires[:],
                     'stdout': out.getvalue(), 'stderr': err.getvalue(), 'message': message[0]}
print('RESULT_JSON:' + json.dumps({'results': results}))
"""

DENY_PROCESS = '''
calls = []
def deny(*args, **kwargs):
    calls.append(repr(args[:1]))
    raise AssertionError('external process started')
subprocess.run = deny
subprocess.check_output = deny
subprocess.Popen = deny
'''


TRAP_SERIAL = (b'FAULT slot=0004 esr=00000000f20000c2 offset=0000000000000010 '
               b'far_raw=0000000000000000\nFAULT END\n')

FAKE_CHILD_SOURCE = """
commands = []
SERIAL_DATA = b''
class FakeChild:
    def __init__(self, cmd, **kwargs):
        commands.append([str(part) for part in cmd])
        r, w = os.pipe()
        os.write(w, SERIAL_DATA)
        os.close(w)
        self.stdout = os.fdopen(r, 'rb', buffering=0)
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        self.stdout.close()
    def poll(self):
        return 0
    def terminate(self):
        pass
    def wait(self, timeout=None):
        return 0
    def kill(self):
        pass
subprocess.Popen = FakeChild
"""


def library_driver(body, call):
    indented = '\n'.join('        ' + line for line in call.splitlines())
    return ('import contextlib, io, json, os, runpy, subprocess, sys\n' + DENY_PROCESS + body + '''
out, err = io.StringIO(), io.StringIO()
result = {}
try:
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
''' + indented + '''
    result['exit'] = 0
except SystemExit as exc:
    result['exit'] = exc.code
except Exception as exc:
    result['error'] = type(exc).__name__ + ': ' + str(exc)
result['stdout'] = out.getvalue()
result['stderr'] = err.getvalue()
result['calls'] = calls
print('RESULT_JSON:' + json.dumps(result))
''')


@NEEDS_BUILD
class BuildStageTests(unittest.TestCase):
    def make_copy(self):
        root = Path(tempfile.mkdtemp(prefix='bm-stage-')).resolve()
        self.addCleanup(shutil.rmtree, root, True)
        copy_repository(root)
        return root

    def test_cold_and_smp_begin_reject_before_external_calls(self):
        cases = [
            ('cold', 'out/integration/mock.adt', 'import xnu_cold\nxnu_cold.build(context=True)',
             ['sources: out/integration/mock.adt changed',
              'cold: out/integration/mock.adt depends on stale sources'],
             ['python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py --context']),
            ('cold', 'out/xnu-objects/start.o', 'import xnu_cold\nxnu_cold.build(context=True)',
             ['sources: out/xnu-objects/start.o changed',
              'cold: out/xnu-objects/start.o depends on stale sources'],
             ['python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py --context']),
            ('smp', 'out/xnu-objects/start.o', 'import xnu_smp\nxnu_smp.build()',
             ['sources: out/xnu-objects/start.o changed',
              'smp: out/xnu-objects/start.o depends on stale sources'],
             ['python3 diagnostic_sources.py --entry',
              'python3 -c "import xnu_smp; xnu_smp.build()"']),
        ]
        for stage, corrupt, call, lines, commands in cases:
            with self.subTest(stage=stage, corrupt=corrupt):
                root = self.make_copy()
                make_records(root)
                path = root / corrupt
                path.write_bytes(path.read_bytes() + b'corrupted')
                payload = run_driver(self, root, library_driver('', call))
                self.assertEqual(payload['calls'], [])
                self.assertEqual(payload['stdout'], '')
                self.assertEqual(payload['stderr'], '')
                error = payload['error']
                self.assertTrue(error.startswith('StaleBuild: '), error)
                message = error.split(': ', 1)[1]
                self.assertTrue(message.startswith(
                    'Stale build products. Build stopped.'), message)
                for line in lines:
                    self.assertIn('  ' + line, message)
                for command in commands:
                    self.assertIn('  ' + command, message)
                self.assertFalse((root / 'out/manifest' / (stage + '.json')).exists())

    def test_prepare_rejects_wrong_cached_archive(self):
        root = self.make_copy()
        code = '''
import json, urllib.request
from pathlib import Path
import diagnostic_sources
root = Path('.').resolve()
cache = root/'cache'
cache.mkdir(exist_ok=True)
(cache/'x.tgz').write_bytes(b'wrong archive bytes')
def deny(*args, **kwargs):
    raise AssertionError('download attempted')
urllib.request.urlopen = deny
spec = {'repo': 'fixture/x', 'ref': 'r', 'folder': 'x', 'sha256': '0'*64}
result = {}
try:
    diagnostic_sources.prepare(spec, cache, root/'dest')
except ValueError as exc:
    result['error'] = str(exc)
print('RESULT_JSON:' + json.dumps(result))
'''
        payload = run_driver(self, root, code)
        self.assertIn('Wrong cached revision', payload['error'])

    def test_generated_objects_report_expected_outputs(self):
        root = self.make_copy()
        make_records(root)
        record = json.loads((root / 'out/manifest/sources.json').read_text())
        self.assertEqual(len(record['outputs']), 50)
        self.assertEqual(set(record['outputs']), set(complete_targets(load_manifest(root))[:50]))
        parser = ast.parse((REPO / 'xnu_objects.py').read_text())
        build = next(node for node in parser.body if isinstance(node, ast.FunctionDef)
                     and node.name == 'build')
        returns = [node for node in ast.walk(build) if isinstance(node, ast.Return)]
        self.assertTrue(returns)
        assigns = {target.id for node in ast.walk(build) if isinstance(node, ast.Assign)
                   for target in node.targets if isinstance(target, ast.Name)}
        self.assertIn('written', assigns)

    def _l1_fixture(self, component_archives=True):
        root = Path(tempfile.mkdtemp(prefix='bm-l1-')).resolve()
        self.addCleanup(shutil.rmtree, root, True)
        (root / 'out/upstream').mkdir(parents=True)
        shutil.copyfile(MANIFEST_SOURCE, root / 'build_manifest.py')
        shutil.copyfile(REPO / 'upstream_check.py', root / 'upstream_check.py')
        shutil.copyfile(REPO / 'diagnostic_sources.py', root / 'diagnostic_sources.py')
        tree = root / 'fixture-tree'
        package = tree / 'UniXNU/scripts/unixnu'
        package.mkdir(parents=True)
        (package / '__init__.py').write_text('')
        (package / 'util.py').write_text('class Error(Exception):\n    pass\n')
        (package / 'cli.py').write_text(
            'class Parser:\n    def parse_args(self, args):\n        return args\n\n'
            'def parser():\n    return Parser()\n')
        (package / 'config.py').write_text(
            'class Context:\n'
            '    def __init__(self, ns):\n'
            '        self.example = True\n'
            '        self.name = "c2q"\n'
            '        self.config = {"XNU_SHENG_PMGR": False}\n'
            '        self.board = object()\n\n'
            'def active_page_size(ctx):\n'
            '    return 4096\n')
        (package / 'devicetree.py').write_text(
            'from pathlib import Path\n'
            'from .util import Error\n\n'
            'class Image:\n'
            '    def read_bytes(self):\n'
            '        return b"hardware image"\n\n'
            'def compile_hardware(ctx):\n'
            '    return Image()\n\n'
            'def generate(image, board):\n'
            '    if isinstance(image, Path):\n'
            '        return bytes(5000)\n'
            '    raise Error("DRAM must map as one contiguous DRAM range")\n')
        sm850 = tree / 'UniXNU-sm8250-common/dts/sm8250.dtsi'
        sm850.parent.mkdir(parents=True)
        sm850.write_bytes(b'fixture sm8250')
        armcpu = tree / 'UniXNU/drivers/ArmCpu/ArmCpu.cpp'
        armcpu.parent.mkdir(parents=True)
        armcpu.write_text('// fixture ArmCpu\n')
        script = tree / 'UniXNU/unixnu'
        script.write_text(
            'import json, os, sys\n'
            'from pathlib import Path\n'
            'tamper = os.environ.get("L1_TAMPER")\n'
            'if tamper:\n'
            '    path = Path(tamper)\n'
            '    path.write_bytes(path.read_bytes() + b"\\n# changed during build\\n")\n'
            'if "status" in sys.argv:\n'
            '    order = ["p%d.patch" % i for i in range(58)] + [\n'
            '        "c2q-bootstrap-capacity.patch", "sheng-platform-power.patch",\n'
            '        "zzz-boot-progress.patch", "tail-a.patch", "tail-b.patch"]\n'
            '    components = [{"id": name} for name in\n'
            '                  ("ArmCpu", "ArmDTPlatform", "SoftwareAES", "XnuPrelink")]\n'
            '    print(json.dumps({"configured": True, "components": components,\n'
            '                      "patch_order": order}))\n')
        script.chmod(0o755)
        (root / 'build_board.py').write_text(
            'import hashlib\n'
            'SHA = hashlib.sha256(b"fixture sm8250").hexdigest()\n'
            'def verify(image, facts):\n    return None\n')
        (root / 'adt_check.py').write_text('def verify_adt(adt, core):\n    return 20\n')
        (root / 'xnu_timer.py').write_text('def check_board(core, text):\n    return None\n')
        (root / 'xnu_objects.py').write_text(
            'import build_manifest\n'
            'from pathlib import Path\n'
            'ROOT = Path(__file__).resolve().parent\n'
            'def build(source, status, ctx, entry_upstream=None):\n'
            '    raw = {"entry": entry_upstream is not None, "source": "vendored", "xnu": True}\n'
            '    options = build_manifest.normalize_options("sources", raw)\n'
            '    outputs = [rel for rel in build_manifest.expected_outputs("sources", options)\n'
            '               if rel != build_manifest.ADT]\n'
            '    for rel in outputs:\n'
            '        target = ROOT/rel\n'
            '        target.parent.mkdir(parents=True, exist_ok=True)\n'
            '        target.write_bytes(b"object file")\n'
            '    return outputs\n')
        overridden = {'upstream_check', 'diagnostic_sources', 'build_board', 'adt_check',
                      'xnu_timer', 'xnu_objects'}
        for name in Q_MODULES:
            if name in overridden:
                continue
            (root / (name + '.py')).write_text('# placeholder\n')
        for rel in ('board.toml', 'rev07c-candidate.json', 'rev07c-core.json',
                    'configs/c2q_diag_defconfig', 'dts/c2q.dts',
                    'patches/xnu/before-os.series',
                    'patches/xnu/c2q-bootstrap-capacity.patch'):
            source = REPO / rel
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        shutil.copytree(REPO / 'early', root / 'early')
        specs = []
        for repo, folder in (('fixture/UniXNU', 'UniXNU'),
                             ('fixture/soc', 'UniXNU-sm8250-common')):
            data = make_tree_archive(tree / folder)
            if component_archives:
                (root / 'out/upstream' / (repo.split('/')[-1] + '.tgz')).write_bytes(data)
            specs.append({'repo': repo, 'ref': 'fixture-ref', 'folder': folder,
                          'sha256': digest(data)})
        (root / 'diagnostic-sources.json').write_text(json.dumps(specs))
        tar_bytes = make_fixture_archive()
        (root / 'out/upstream/xnu.tgz').write_bytes(tar_bytes)
        spec = {'repo': 'fixture/xnu', 'ref': 'fixture-ref', 'folder': 'xnu',
                'sha256': digest(tar_bytes)}
        (root / 'xnu-source.json').write_text(json.dumps(spec))
        bindir = root / 'bin'
        bindir.mkdir()
        dtc = bindir / 'dtc'
        dtc.write_text(
            '#!/bin/sh\n'
            'out=""\n'
            'prev=""\n'
            'for arg in "$@"; do\n'
            '  if [ "$prev" = "-o" ]; then out="$arg"; fi\n'
            '  prev="$arg"\n'
            'done\n'
            'printf dtb > "$out"\n')
        dtc.chmod(0o755)
        shims = root / 'shims'
        shims.mkdir()
        (shims / 'sitecustomize.py').write_text(
            'import os, shutil, tempfile\n'
            'from pathlib import Path\n'
            '_real = tempfile.TemporaryDirectory\n'
            '_cache = (Path(os.environ["L1_ROOT"])/"out/upstream").resolve()\n'
            '_tree = Path(os.environ["L1_TREE"]).resolve()\n'
            'class _Wrapped:\n'
            '    def __init__(self, *args, **kwargs):\n'
            '        dirarg = kwargs.get("dir")\n'
            '        if dirarg is None and args:\n'
            '            dirarg = args[0]\n'
            '        self._inner = _real(*args, **kwargs)\n'
            '        self.name = self._inner.name\n'
            '        if dirarg is not None and Path(dirarg).resolve() == _cache:\n'
            '            for item in ("UniXNU", "UniXNU-sm8250-common"):\n'
            '                shutil.copytree(_tree/item, Path(self.name)/item)\n'
            '    def __enter__(self):\n'
            '        return self._inner.__enter__()\n'
            '    def __exit__(self, *exc):\n'
            '        return self._inner.__exit__(*exc)\n'
            '    def cleanup(self):\n'
            '        return self._inner.cleanup()\n'
            'tempfile.TemporaryDirectory = _Wrapped\n')
        return root

    def _run_l1(self, mode, tamper=False, archives=True, manual=False, extra=None,
                break_archive=False):
        root = self._l1_fixture(component_archives=archives)
        env = dict(os.environ)
        env['PATH'] = str(root / 'bin') + os.pathsep + env.get('PATH', '')
        env['PYTHONPATH'] = str(root / 'shims')
        env['L1_ROOT'] = str(root)
        env['L1_TREE'] = str(root / 'fixture-tree')
        if tamper:
            env['L1_TAMPER'] = str(root / 'board.toml')
        if break_archive:
            archive = root / 'out/upstream/UniXNU.tgz'
            archive.write_bytes(archive.read_bytes() + b'x')
        if mode == 'direct':
            base = root / 'out/upstream/manual' if manual else root / 'out/upstream'
            if manual:
                base.mkdir(exist_ok=True)
            shutil.copytree(root / 'fixture-tree/UniXNU', base / 'UniXNU')
            shutil.copytree(root / 'fixture-tree/UniXNU-sm8250-common',
                            base / 'UniXNU-sm8250-common')
            if extra:
                (base / 'UniXNU' / extra).write_text('extra file\n')
            command = [sys.executable, 'upstream_check.py', '--upstream',
                       (base / 'UniXNU').relative_to(root).as_posix(),
                       '--soc', (base / 'UniXNU-sm8250-common').relative_to(root).as_posix(),
                       '--entry']
        else:
            command = [sys.executable, 'diagnostic_sources.py', '--entry']
        result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True)
        record = root / 'out/manifest/sources.json'
        text = record.read_text() if record.exists() else None
        return root, result, text

    def test_sources_wrapper_and_direct_runs_report_changed_input(self):
        for mode in ('direct', 'wrapper'):
            with self.subTest(mode=mode, case='tampered'):
                root, result, text = self._run_l1(
                    mode, tamper=True, archives=(mode == 'wrapper'))
                self.assertNotEqual(result.returncode, 0)
                stderr = result.stderr
                self.assertEqual(stderr.count('Stale build products. Build stopped.'), 1)
                self.assertNotIn('manifest ', result.stdout + stderr)
                self.assertIsNone(text)
                pattern = (r'sources: board\.toml changed during build '
                           r'\(recorded ([0-9a-f]{12}), found ([0-9a-f]{12})\)')
                found = re.search(pattern, stderr)
                self.assertIsNotNone(found, stderr)
                self.assertNotEqual(found.group(1), found.group(2))
                self.assertIn('  python3 diagnostic_sources.py --entry', stderr)
                if mode == 'direct':
                    self.assertNotIn('Traceback', stderr)
                    self.assertNotIn(str(root), stderr)
                else:
                    self.assertIn('CalledProcessError', stderr)
                    self.assertIn('exit status 1', stderr)
                    start = stderr.index('Stale build products. Build stopped.')
                    block = []
                    for line in stderr[start:].splitlines():
                        if line.startswith('Traceback'):
                            break
                        block.append(line)
                    for line in block:
                        self.assertNotIn(str(root), line)
                    self.assertIn('  python3 diagnostic_sources.py --entry', block)
                self.assertEqual((root / 'diagnostic_sources.py').read_bytes(),
                                 (REPO / 'diagnostic_sources.py').read_bytes())
                self.assertEqual((root / 'upstream_check.py').read_bytes(),
                                 (REPO / 'upstream_check.py').read_bytes())
            with self.subTest(mode=mode, case='clean'):
                root, result, text = self._run_l1(
                    mode, tamper=False, archives=(mode == 'wrapper'))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIsNotNone(text)
                record = json.loads(text)
                self.assertEqual(record['options']['source'],
                                 'vendored' if mode == 'direct' else 'archive')
                self.assertTrue(record['options']['entry'])
                manifest_lines = [line for line in result.stdout.splitlines()
                                  if line.startswith('manifest ')]
                self.assertEqual(len(manifest_lines), 50)
                self.assertNotIn(str(root), result.stdout)
                module = load_manifest(root)
                self.assertEqual(set(module.require([module.ADT])), {module.ADT})

    def test_source_kind_requires_archive_evidence(self):
        cases = [
            ('manual', dict(mode='direct', manual=True, archives=False), 'vendored'),
            ('altered', dict(mode='direct', extra='extra.txt'), 'vendored'),
            ('archive_broken', dict(mode='direct', break_archive=True), 'vendored'),
            ('archive_match', dict(mode='direct'), 'archive'),
            ('wrapper', dict(mode='wrapper'), 'archive'),
        ]
        for name, kwargs, expected in cases:
            with self.subTest(case=name):
                root, result, text = self._run_l1(**kwargs)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn('Traceback', result.stderr)
                self.assertIsNotNone(text)
                record = json.loads(text)
                self.assertEqual(record['options']['source'], expected)
                self.assertTrue(record['options']['entry'])
                self.assertEqual((root / 'diagnostic_sources.py').read_bytes(),
                                 (REPO / 'diagnostic_sources.py').read_bytes())

    def test_source_kind_rejects_tree_links_and_special_items(self):
        root = self._l1_fixture(component_archives=True)
        variants_root = root / 'variants'
        variants_root.mkdir()
        original = root / 'fixture-tree'
        external_dir = root / 'external-dir'
        external_dir.mkdir()
        (external_dir / 'extra.txt').write_text('outside tree\n')
        empty_dir = root / 'external-empty'
        empty_dir.mkdir()
        external_file = root / 'external-file'
        original_util = original / 'UniXNU/scripts/unixnu/util.py'
        external_file.write_bytes(original_util.read_bytes())

        def variant(name):
            target = variants_root / name
            shutil.copytree(original, target)
            return target

        clean = variant('clean')
        expected_cases = [('clean', clean, 'archive')]
        link_dir = variant('dir_link')
        os.symlink(external_dir, link_dir / 'UniXNU' / 'extra')
        expected_cases.append(('dir_link', link_dir, 'vendored'))
        link_empty = variant('empty_dir_link')
        os.symlink(empty_dir, link_empty / 'UniXNU' / 'extra')
        expected_cases.append(('empty_dir_link', link_empty, 'vendored'))
        link_file = variant('file_link')
        link_path = link_file / 'UniXNU/scripts/unixnu/util.py'
        link_path.unlink()
        os.symlink(external_file, link_path)
        expected_cases.append(('file_link', link_file, 'vendored'))
        broken = variant('broken_link')
        os.symlink(root / 'missing-target', broken / 'UniXNU' / 'broken')
        expected_cases.append(('broken_link', broken, 'vendored'))
        fifo = variant('fifo')
        os.mkfifo(fifo / 'UniXNU' / 'pipe')
        expected_cases.append(('fifo', fifo, 'vendored'))
        deep = variant('deep_tree')
        make_deep_tree(deep / 'UniXNU' / 'deep', 1010, 'leaf.txt')
        self.addCleanup(remove_deep_tree, deep / 'UniXNU' / 'deep', 1010)
        expected_cases.append(('deep_tree', deep, 'vendored'))
        if hasattr(os, 'geteuid') and os.geteuid() != 0:
            locked = variant('locked_dir')
            locked_dir = locked / 'UniXNU' / 'locked'
            locked_dir.mkdir()
            (locked_dir / 'inside.txt').write_text('locked\n')
            locked_dir.chmod(0)
            self.addCleanup(locked_dir.chmod, 0o700)
            expected_cases.append(('locked_dir', locked, 'vendored'))
        cases = [[name, (path / 'UniXNU').relative_to(root).as_posix(),
                  (path / 'UniXNU-sm8250-common').relative_to(root).as_posix()]
                 for name, path, _ in expected_cases]
        driver = '''
import json, os
from pathlib import Path
import upstream_check
results = {}
for name, upstream, soc in json.loads(os.environ['VARIANTS']):
    try:
        results[name] = upstream_check.source_kind(Path(upstream), Path(soc))
    except BaseException as exc:
        results[name] = 'error:' + type(exc).__name__
print('RESULT_JSON:' + json.dumps(results))
'''
        payload = run_driver(self, root, driver, env={'VARIANTS': json.dumps(cases)})
        for name, _path, expected in expected_cases:
            with self.subTest(case=name):
                self.assertEqual(payload[name], expected)

    def test_source_kind_handles_malformed_specs_and_archives(self):
        root = self._l1_fixture(component_archives=True)
        specs_path = root / 'diagnostic-sources.json'
        original = json.loads(specs_path.read_text())
        archive = root / 'out/upstream/UniXNU.tgz'
        archive_digest = digest(archive.read_bytes())
        garbage = b'not a gzip archive'
        (root / 'out/upstream/garbage.tgz').write_bytes(garbage)
        truncated = archive.read_bytes()[:len(archive.read_bytes()) // 2]
        (root / 'out/upstream/truncated.tgz').write_bytes(truncated)
        malformed = {
            'repo_null': original + [{'repo': None, 'ref': 'r', 'folder': 'x',
                                      'sha256': '0' * 64}],
            'repo_int': original + [{'repo': 7, 'ref': 'r', 'folder': 'x',
                                     'sha256': '0' * 64}],
            'folder_null': original + [{'repo': 'fixture/UniXNU', 'ref': 'r', 'folder': None,
                                        'sha256': archive_digest}],
            'folder_int': original + [{'repo': 'fixture/UniXNU', 'ref': 'r', 'folder': 7,
                                       'sha256': archive_digest}],
            'sha_int': original + [{'repo': 'fixture/UniXNU', 'ref': 'r', 'folder': 'UniXNU',
                                    'sha256': 7}],
            'item_null': original + [None],
            'item_list': original + [['repo']],
            'item_string': original + ['repo'],
            'missing_keys': [{'repo': 'fixture/x'}],
            'specs_object': {'repo': 'fixture/x'},
            'specs_string': 'fixture',
            'specs_empty': [],
            'deep_nested': '[' * 11000 + ']' * 11000,
            'bad_json': '{',
            'garbage_archive': [dict(original[0], repo='fixture/garbage',
                                     folder='UniXNU', sha256=digest(garbage))] + original[1:],
            'truncated_archive': [dict(original[0], repo='fixture/truncated',
                                       folder='UniXNU', sha256=digest(truncated))] + original[1:],
            'missing_archive': [dict(original[0], repo='fixture/absent',
                                     folder='UniXNU')] + original[1:],
        }
        driver = '''
import json
from pathlib import Path
import upstream_check
try:
    results = {'kind': upstream_check.source_kind(
        Path('fixture-tree/UniXNU'), Path('fixture-tree/UniXNU-sm8250-common'))}
except BaseException as exc:
    results = {'error': type(exc).__name__}
print('RESULT_JSON:' + json.dumps(results))
'''
        saved = specs_path.read_text()
        for name, value in malformed.items():
            with self.subTest(case=name):
                if isinstance(value, str):
                    specs_path.write_text(value)
                else:
                    specs_path.write_text(json.dumps(value))
                payload = run_driver(self, root, driver)
                self.assertNotIn('error', payload)
                self.assertEqual(payload['kind'], 'vendored')
                specs_path.write_text(saved)

    def test_source_probe_failure_still_invalidates_old_sources_record(self):
        root, result, text = self._run_l1('direct', archives=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsNotNone(text)
        specs_path = root / 'diagnostic-sources.json'
        specs = json.loads(specs_path.read_text())
        specs.append({'repo': None, 'ref': 'r', 'folder': 'x', 'sha256': '0' * 64})
        specs_path.write_text(json.dumps(specs))
        (root / 'board.toml').unlink()
        command = [sys.executable, 'upstream_check.py', '--upstream', 'out/upstream/UniXNU',
                   '--soc', 'out/upstream/UniXNU-sm8250-common', '--entry']
        result = subprocess.run(command, cwd=root, env=dict(os.environ),
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count('Stale build products. Build stopped.'), 1)
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(root), result.stderr)
        self.assertIn('sources: board.toml missing', result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertFalse((root / 'out/manifest/sources.json').exists())
        self.assertFalse((root / 'out/manifest/sources.pending.json').exists())

    def test_cli_require_rejects_unlistable_early_directory(self):
        root = Path(tempfile.mkdtemp(prefix='bm-req-')).resolve()
        self.addCleanup(shutil.rmtree, root, True)
        shutil.copytree(records_template(), root, dirs_exist_ok=True)
        hidden = root / 'early/hidden'
        hidden.mkdir()
        (hidden / 'new.c').write_bytes(b'hidden early source\n')
        make_records(root)
        bm = load_manifest(root)
        expected_lines = (['sources: early/hidden unreadable',
                           'smp: early/hidden unreadable'] +
                          ['smp: %s depends on stale sources' % path
                           for path in sorted(SPEC_O2)])
        expected_start = refusal_text(SPEC_BUILD_HEADER, expected_lines,
                                      ['python3 diagnostic_sources.py --entry',
                                       SPEC_SMP_COMMAND])
        expected_run = refusal_text(SPEC_RUN_HEADER, expected_lines,
                                    ['python3 diagnostic_sources.py --entry',
                                     SPEC_SMP_COMMAND])
        shim = Path(tempfile.mkdtemp(prefix='bm-req-shim-')).resolve()
        self.addCleanup(shutil.rmtree, shim, True)
        (shim / 'sitecustomize.py').write_text(ManifestDirectoryScan.sim_shim())
        env = dict(os.environ)
        env['PYTHONPATH'] = str(shim)
        env['SHIM_BLOCK'] = json.dumps([str(hidden)])
        if not IS_ROOT:
            hidden.chmod(0o111)
            self.addCleanup(hidden.chmod, 0o755)
            exc = catch_stale(bm, ['out/virt/smp2.elf'])
            self.assertEqual(str(exc), expected_run)
            self.assertNotIn(str(root), str(exc))
            result = subprocess.run([sys.executable, 'xnu_smp.py', '--build'], cwd=root,
                                    env=dict(os.environ), capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, '')
            self.assertEqual(result.stderr, expected_start + '\n')
            self.assertNotIn('Traceback', result.stderr)
            self.assertNotIn(str(root), result.stderr)
            hidden.chmod(0o755)
        result = subprocess.run([sys.executable, 'xnu_smp.py', '--build'], cwd=root,
                                env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.assertEqual(result.stderr, expected_start + '\n')
        self.assertNotIn('Traceback', result.stderr)
        self.assertNotIn(str(root), result.stderr)

    def test_build_sh_order_efi_record_and_unittest(self):
        def run_build(zig='ok', test='pass', remove=None):
            root = self.make_copy()
            log = root.parent / (root.name + '.log')
            self.addCleanup(lambda: log.unlink() if log.exists() else None)
            if remove:
                (root / remove).unlink()
            bindir = root.parent / (root.name + '.bin')
            bindir.mkdir()
            self.addCleanup(shutil.rmtree, bindir, True)
            shim = bindir / 'python3'
            shim.write_text(
                '#!/bin/sh\n'
                'echo "$*" >> "$SHIM_LOG"\n'
                'if [ "$1" = "-m" ] && [ "$2" = "ziglang" ]; then\n'
                '  case "$SHIM_ZIG" in\n'
                '    fail) echo "compile failed" >&2; exit 1 ;;\n'
                '    mutate) printf "\\n/* changed */\\n" >> early/fdt.c; mkdir -p out; '
                'printf efi > out/c2q.efi; exit 0 ;;\n'
                '    *) mkdir -p out; printf efi > out/c2q.efi; exit 0 ;;\n'
                '  esac\n'
                'fi\n'
                'if [ "$1" = "-m" ] && [ "$2" = "unittest" ]; then\n'
                '  if [ "$SHIM_TEST" = "fail" ]; then echo "tests failed" >&2; exit 1; fi\n'
                '  exit 0\n'
                'fi\n'
                'exec "$REAL_PY" "$@"\n')
            shim.chmod(0o755)
            env = dict(os.environ)
            env.update({'PATH': str(bindir) + os.pathsep + env.get('PATH', ''),
                        'SHIM_LOG': str(log), 'SHIM_ZIG': zig, 'SHIM_TEST': test,
                        'REAL_PY': sys.executable})
            result = subprocess.run(['sh', 'build.sh'], cwd=root, env=env,
                                    capture_output=True, text=True)
            lines = log.read_text().splitlines() if log.exists() else []
            kinds = []
            for line in lines:
                if line.startswith('build_manifest.py begin'):
                    kinds.append('begin')
                elif line.startswith('-m ziglang'):
                    kinds.append('compile')
                elif line.startswith('build_manifest.py finish'):
                    kinds.append('finish')
                elif line.startswith('-m unittest'):
                    kinds.append('unittest')
                else:
                    kinds.append('other:' + line)
            return root, result, kinds

        root, result, kinds = run_build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(kinds, ['begin', 'compile', 'finish', 'unittest'])
        self.assertEqual(len([line for line in result.stdout.splitlines()
                              if line.startswith('manifest ')]), 1)
        self.assertTrue((root / 'out/manifest/efi.json').exists())

        root, result, kinds = run_build(remove='probe.zig')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(kinds, ['begin'])
        self.assertIn('efi: probe.zig missing', result.stderr)
        self.assertEqual(result.stderr.count('Stale build products. Build stopped.'), 1)
        self.assertNotIn('manifest ', result.stdout)
        self.assertFalse((root / 'out/manifest/efi.json').exists())

        root, result, kinds = run_build(zig='mutate')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(kinds, ['begin', 'compile', 'finish'])
        self.assertIn('efi: early/fdt.c changed during build', result.stderr)
        self.assertNotIn('manifest ', result.stdout)
        self.assertFalse((root / 'out/manifest/efi.json').exists())

        root, result, kinds = run_build(zig='fail')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(kinds, ['begin', 'compile'])
        self.assertNotIn('Stale build products', result.stderr)
        self.assertFalse((root / 'out/manifest/efi.json').exists())

        root, result, kinds = run_build(test='fail')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(kinds, ['begin', 'compile', 'finish', 'unittest'])
        self.assertTrue((root / 'out/manifest/efi.json').exists())
        self.assertEqual(len([line for line in result.stdout.splitlines()
                              if line.startswith('manifest ')]), 1)

    def _early_script(self, args=(), records=True, tamper=False, missing=None,
                      corrupt_sources=False):
        root = self.make_copy()
        if records:
            make_records(root)
        if missing:
            (root / missing).unlink()
        if corrupt_sources:
            (root / 'out/manifest/sources.json').write_text('{broken')
        log = root.parent / (root.name + '.log')
        marker = root.parent / (root.name + '.mark')
        self.addCleanup(lambda: log.unlink() if log.exists() else None)
        self.addCleanup(lambda: marker.unlink() if marker.exists() else None)
        bindir = root.parent / (root.name + '.bin')
        bindir.mkdir()
        self.addCleanup(shutil.rmtree, bindir, True)
        shim = bindir / 'python3'
        shim.write_text(
            '#!/bin/sh\n'
            'echo "$*" >> "$SHIM_LOG"\n'
            'case "$*" in\n'
            '  "build_manifest.py begin early"*|"build_manifest.py finish early"*) '
            'exec "$REAL_PY" "$@" ;;\n'
            '  *pack_fixture.py*--check*)\n'
            '    out=$(echo "$*" | sed "s/.*--check //")\n'
            '    mkdir -p "$(dirname "$out")"\n'
            '    [ -e "$out" ] || printf "bin" > "$out"\n'
            '    exit 0 ;;\n'
            '  *pack_fixture.py*) mkdir -p out/virt; : > out/virt/embed.S; exit 0 ;;\n'
            '  xnu_objects.py*) mkdir -p out/virt; : > out/virt/xnu_move.S; exit 0 ;;\n'
            '  "-m ziglang"*)\n'
            '    if [ "$SHIM_TAMPER" = "1" ] && [ ! -e "$SHIM_MARK" ]; then\n'
            '      : > "$SHIM_MARK"\n'
            '      printf "\\n# changed\\n" >> early/cold.S\n'
            '    fi\n'
            '    exit 0 ;;\n'
            'esac\n'
            'exec "$REAL_PY" "$@"\n')
        shim.chmod(0o755)
        env = dict(os.environ)
        env.update({'PATH': str(bindir) + os.pathsep + env.get('PATH', ''),
                    'SHIM_LOG': str(log), 'SHIM_MARK': str(marker),
                    'SHIM_TAMPER': '1' if tamper else '0', 'REAL_PY': sys.executable})
        result = subprocess.run(['sh', 'early/build.sh', *args], cwd=root, env=env,
                                capture_output=True, text=True)
        lines = log.read_text().splitlines() if log.exists() else []
        return root, result, lines

    def test_early_script_begin_and_finish_rejections(self):
        root, result, lines = self._early_script(args=('--upstream',), corrupt_sources=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith('build_manifest.py begin early --upstream'))
        self.assertEqual(result.stderr.count('Stale build products. Build stopped.'), 1)
        self.assertIn('sources: out/manifest/sources.json invalid manifest', result.stderr)
        self.assertIn('early: out/integration/mock.adt depends on stale sources', result.stderr)
        self.assertIn('  python3 diagnostic_sources.py\n', result.stderr)
        self.assertIn('  sh early/build.sh --upstream', result.stderr)
        self.assertNotIn('manifest ', result.stdout)
        self.assertFalse((root / 'out/manifest/early.json').exists())

        root, result, lines = self._early_script(args=('--xnu',), records=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith('build_manifest.py begin early --xnu'))
        self.assertEqual(result.stderr.count('Stale build products. Build stopped.'), 1)
        self.assertIn('sources: out/manifest/sources.json missing', result.stderr)
        self.assertIn('early: out/integration/mock.adt depends on stale sources', result.stderr)
        self.assertIn('  python3 diagnostic_sources.py --xnu', result.stderr)
        self.assertIn('  sh early/build.sh --xnu', result.stderr)
        self.assertNotIn('manifest ', result.stdout)
        self.assertFalse((root / 'out/manifest/early.json').exists())

        root, result, lines = self._early_script(tamper=True)
        self.assertEqual(result.returncode, 1)
        self.assertTrue(any(line.startswith('-m ziglang') for line in lines))
        self.assertIn('build_manifest.py finish early', lines[-1])
        self.assertEqual(result.stderr.count('Stale build products. Build stopped.'), 1)
        self.assertIn('early: early/cold.S changed during build', result.stderr)
        self.assertNotIn('manifest ', result.stdout)
        self.assertFalse((root / 'out/manifest/early.json').exists())

        root, result, lines = self._early_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('build_manifest.py finish early', lines[-1])
        manifest_lines = [line for line in result.stdout.splitlines()
                          if line.startswith('manifest ')]
        self.assertEqual(len(manifest_lines), 8)
        record = json.loads((root / 'out/manifest/early.json').read_text())
        self.assertEqual(record['options'], {'mode': 'none'})
        self.assertEqual(len(record['outputs']), 8)

        root, result, lines = self._early_script(args=('--xnu',))
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest_lines = [line for line in result.stdout.splitlines()
                          if line.startswith('manifest ')]
        self.assertEqual(len(manifest_lines), 10)
        record = json.loads((root / 'out/manifest/early.json').read_text())
        self.assertEqual(record['options'], {'mode': 'xnu'})
        self.assertEqual(len(record['outputs']), 10)

    def test_nested_publication_states_and_source_order(self):
        cold_text = (REPO / 'xnu_cold.py').read_text()
        smp_text = (REPO / 'xnu_smp.py').read_text()
        build_text = (REPO / 'build.sh').read_text()
        early_text = (REPO / 'early/build.sh').read_text()
        self.assertLess(cold_text.index("build_manifest.begin('cold'"),
                        cold_text.index('xnu_smp.build()'))
        self.assertLess(cold_text.index('xnu_smp.build()'),
                        cold_text.index("build_manifest.finish('cold'"))
        self.assertLess(smp_text.index("build_manifest.begin('smp'"),
                        smp_text.index("build_manifest.finish('smp'"))
        self.assertLess(build_text.index('build_manifest.py begin efi'),
                        build_text.index('-m ziglang build-exe'))
        self.assertLess(build_text.index('-m ziglang build-exe'),
                        build_text.index('build_manifest.py finish efi'))
        self.assertLess(build_text.index('build_manifest.py finish efi'),
                        build_text.index('-m unittest'))
        self.assertLess(early_text.index('build_manifest.py begin early'),
                        early_text.index('compile -c'))
        self.assertLess(early_text.index('compile -c'),
                        early_text.index('build_manifest.py finish early'))
        root = self.make_copy()
        bm, built = make_records(root)
        self.assertTrue((root / 'out/manifest/cold.json').exists())
        cold_options = spec_normalize('cold', {'context': True}, promote=True)
        cold_outputs = spec_outputs('cold', cold_options)
        smp_outputs = spec_outputs('smp', {})
        # Scenario A: smp.finish rejects because an smp input changed mid-build.
        bm.begin('cold', {'context': True})
        self.assertFalse((root / 'out/manifest/cold.json').exists())
        bm.begin('smp', {})
        self.assertFalse((root / 'out/manifest/smp.json').exists())
        smp_input = root / 'early/smp.S'
        smp_input.write_bytes(smp_input.read_bytes() + b'\n# changed\n')
        with self.assertRaises(bm.StaleBuild) as caught:
            bm.finish('smp', smp_outputs)
        self.assertTrue(str(caught.exception).startswith(SPEC_BUILD_HEADER))
        self.assertIn('sources: early/smp.S changed', str(caught.exception))
        self.assertIn('smp: early/smp.S changed during build', str(caught.exception))
        self.assertEqual(command_lines(caught.exception), [
            'python3 diagnostic_sources.py --entry',
            'python3 -c "import xnu_smp; xnu_smp.build()"'])
        self.assertFalse((root / 'out/manifest/smp.json').exists())
        self.assertFalse((root / 'out/manifest/cold.json').exists())
        # Scenario B: smp publishes, then cold.finish rejects; smp stays valid.
        fresh = self.make_copy()
        bm, built = make_records(fresh)
        bm.begin('cold', {'context': True})
        bm.begin('smp', {})
        with contextlib.redirect_stdout(io.StringIO()):
            bm.finish('smp', smp_outputs)
        self.assertTrue((fresh / 'out/manifest/smp.json').exists())
        adt = fresh / 'out/integration/mock.adt'
        adt.write_bytes(adt.read_bytes() + b'changed')
        with self.assertRaises(bm.StaleBuild) as caught:
            bm.finish('cold', cold_outputs)
        message = str(caught.exception)
        self.assertIn('cold: out/integration/mock.adt changed during build', message)
        self.assertFalse((fresh / 'out/manifest/cold.json').exists())
        self.assertTrue((fresh / 'out/manifest/smp.json').exists())
        self.assertEqual(set(bm.require(['out/virt/smp2.elf'])), {'out/virt/smp2.elf'})
        exc = catch_stale(bm, ['out/virt/cold.elf'])
        self.assertIn('cold: out/manifest/cold.json missing', problem_lines(exc))

    def test_smp_build_cli_rejection_uses_build_header(self):
        root = self.make_copy()
        make_records(root)
        obj = root / 'out/xnu-objects/start.o'
        obj.write_bytes(obj.read_bytes() + b'corrupted')
        driver = ('import contextlib, io, json, runpy, subprocess, sys\n' + DENY_PROCESS + '''
sys.argv = ["xnu_smp.py", "--build"]
out, err = io.StringIO(), io.StringIO()
result = {}
try:
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        runpy.run_path("xnu_smp.py", run_name="__main__")
    result["exit"] = 0
except SystemExit as exc:
    result["exit"] = exc.code
except Exception as exc:
    result["error"] = type(exc).__name__ + ": " + str(exc)
result["stdout"] = out.getvalue()
result["stderr"] = err.getvalue()
result["calls"] = calls
print('RESULT_JSON:' + json.dumps(result))
''')
        payload = run_driver(self, root, driver)
        self.assertEqual(payload['exit'], 1)
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertNotIn('Traceback', payload['stderr'])
        self.assertEqual(payload['stderr'].count('Stale build products. Build stopped.'), 1)
        self.assertNotIn('QEMU was not started', payload['stderr'])
        self.assertIn('sources: out/xnu-objects/start.o changed', payload['stderr'])
        self.assertIn('smp: out/xnu-objects/start.o depends on stale sources',
                      payload['stderr'])
        self.assertFalse((root / 'out/manifest/smp.json').exists())


def entry_driver(body, call):
    return library_driver(body, call)


def cli_entry_driver(argv):
    return library_driver('sys.argv = ' + repr(list(argv)),
                          'runpy.run_path(%r, run_name="__main__")' % argv[0])


@NEEDS_BUILD
class EntryPointTests(unittest.TestCase):
    def make_copy(self, records=True):
        root = Path(tempfile.mkdtemp(prefix='bm-entry-')).resolve()
        self.addCleanup(shutil.rmtree, root, True)
        if records:
            shutil.copytree(records_template(), root, dirs_exist_ok=True)
        else:
            shutil.copytree(repo_template(), root, dirs_exist_ok=True)
        return root

    def test_batch_entries_reject_before_any_process(self):
        import xnu_context
        full_args = ['qemu_check.py', '--xnu', '--cold', '--platform', '--identify', '--timer',
                     '--queue', '--context', '--bios-dir', '/usr/share/seabios']
        flags = {name: True for name in ('upstream', 'xnu', 'cold', 'platform', 'identify',
                                         'timer', 'queue', 'context')}
        qemu_selection = expected_qemu_targets(flags, efi=SPEC_DEFAULT_EFI,
                                               bios_dir='/usr/share/seabios')
        smp_selection = expected_smp_images()
        ipc_cases = (tuple(xnu_context.TIMED_IPC) + tuple(xnu_context.IRQ_IPC) +
                     tuple(xnu_context.DUAL) + tuple(xnu_context.CHAIN) +
                     tuple(xnu_context.CONTENTION) + tuple(xnu_context.IRQ_CONTENTION))
        ipc_selection = ['out/virt/' + case + '.elf' for case in ipc_cases]
        scenarios = [
            ('B1', qemu_selection,
             lambda root: (root / 'out/virt/smp2.elf').write_bytes(b'corrupted image'),
             lambda root: (root / 'out/c2q.efi').unlink(),
             entry_driver('import qemu_check',
                          'qemu_check.run(qemu_check.build_parser().parse_args(%r))'
                          % full_args[1:]),
             cli_entry_driver(full_args)),
            ('B2', smp_selection,
             lambda root: (root / 'out/virt/smp2.elf').write_bytes(b'corrupted image'),
             lambda root: (root / 'out/virt/hotplug8.elf').unlink(),
             entry_driver('', 'import xnu_smp\nxnu_smp.run()'),
             cli_entry_driver(['xnu_smp.py'])),
            ('B3', ipc_selection,
             lambda root: (root / 'out/virt/ctxrcvearly.elf').write_bytes(b'corrupted image'),
             lambda root: (root / 'out/virt/ctxurgentirq.elf').unlink(),
             entry_driver('', 'import trace_ipc\ntrace_ipc.run()'),
             cli_entry_driver(['trace_ipc.py'])),
            ('B4', expected_qemu_targets({'arminit': True}),
             lambda root: (root / 'out/virt/arminitmap.elf').write_bytes(b'corrupted image'),
             lambda root: (root / 'out/virt/arminittree.elf').unlink(),
             entry_driver('import qemu_check',
                          'qemu_check.run(qemu_check.build_parser().parse_args([\'--arminit\']))'),
             cli_entry_driver(['qemu_check.py', '--arminit'])),
        ]
        for name, selection, first, last, library_code, cli_code in scenarios:
            for state in ('first', 'last', 'both'):
                with self.subTest(scenario=name, state=state):
                    root = self.make_copy()
                    if state in ('first', 'both'):
                        first(root)
                    if state in ('last', 'both'):
                        last(root)
                    expected = spec_expected_refusal(root, selection)
                    self.assertIsNotNone(expected)
                    library = run_driver(self, root, library_code)
                    self.assertEqual(library.get('error'), 'StaleBuild: ' + expected)
                    self.assertEqual(library['calls'], [])
                    self.assertEqual(library['stdout'], '')
                    self.assertEqual(library['stderr'], '')
                    cli = run_driver(self, root, cli_code)
                    self.assertEqual(cli['exit'], 1)
                    self.assertEqual(cli['calls'], [])
                    self.assertEqual(cli['stdout'], '')
                    self.assertEqual(cli['stderr'], expected + '\n')
                    self.assertNotIn('Traceback', cli['stderr'])
                    self.assertNotIn(str(root), cli['stderr'])

    def test_qemu_check_library_raises_without_printing_or_exiting(self):
        args = ['qemu_check.py', '--xnu', '--cold', '--platform', '--identify', '--timer',
                '--queue', '--context', '--bios-dir', '/usr/share/seabios']
        root = self.make_copy()
        (root / 'out/virt/smp2.elf').write_bytes(b'corrupted image')
        payload = run_driver(self, root, entry_driver(
            'import qemu_check',
            'qemu_check.run(qemu_check.build_parser().parse_args(%r))' % args[1:]))
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertEqual(payload['stderr'], '')
        self.assertTrue(payload['error'].startswith('StaleBuild: '), payload['error'])
        self.assertIn('smp: out/virt/smp2.elf changed (recorded ', payload['error'])
        self.assertIn('  python3 -c "import xnu_smp; xnu_smp.build()"', payload['error'])
        (root / 'out/virt/smp2.elf').write_bytes(fake_content('out/virt/smp2.elf'))
        (root / 'out/c2q.efi').unlink()
        payload = run_driver(self, root, entry_driver(
            'import qemu_check',
            'qemu_check.run(qemu_check.build_parser().parse_args(%r))' % args[1:]))
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertEqual(payload['stderr'], '')
        self.assertIn('efi: out/c2q.efi missing', payload['error'])
        self.assertIn('  sh build.sh', payload['error'])
        payload = run_driver(self, root, cli_entry_driver(args))
        self.assertEqual(payload['exit'], 1)
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertNotIn('Traceback', payload['stderr'])
        self.assertEqual(payload['stderr'].count('Stale build products. QEMU was not started.'), 1)

    def test_single_entries_reject_and_keep_validation(self):
        root = self.make_copy()
        (root / 'out/virt/virt.bin').write_bytes(b'corrupted')
        payload = run_driver(self, root, entry_driver('import qemu_check',
                                                      'qemu_check.boot(512)'))
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertEqual(payload['stderr'], '')
        self.assertIn('early: out/virt/virt.bin changed (recorded ', payload['error'])
        self.assertIn('  sh early/build.sh', payload['error'])
        (root / 'out/virt/virt.bin').write_bytes(fake_content('out/virt/virt.bin'))
        (root / 'out/virt/irq.elf').write_bytes(b'corrupted')
        payload = run_driver(self, root, entry_driver(
            'import qemu_check',
            "qemu_check.boot(512, cold='irq', timer_hz=19200000)"))
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertEqual(payload['stderr'], '')
        self.assertIn('cold: out/virt/irq.elf changed (recorded ', payload['error'])
        self.assertIn('  python3 xnu_cold.py --timer', payload['error'])
        (root / 'out/virt/ctxpair.elf').unlink()
        payload = run_driver(self, root, entry_driver(
            'import qemu_check',
            "qemu_check.boot(512, cold='ctxpair', timer_hz=62500000)"))
        self.assertEqual(payload['calls'], [])
        self.assertIn('cold: out/virt/ctxpair.elf missing', payload['error'])
        self.assertIn('  python3 xnu_cold.py --context', payload['error'])
        (root / 'out/virt/smp4.elf').write_bytes(b'corrupted')
        payload = run_driver(self, root, entry_driver('import xnu_smp',
                                                      "xnu_smp.boot(4, 'hvc')"))
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertIn('smp: out/virt/smp4.elf changed (recorded ', payload['error'])
        self.assertIn('  python3 -c "import xnu_smp; xnu_smp.build()"', payload['error'])
        (root / 'out/virt/hotplug8.elf').unlink()
        payload = run_driver(self, root, entry_driver(
            'import xnu_smp', "xnu_smp.boot(8, 'smc', hotplug=True)"))
        self.assertEqual(payload['calls'], [])
        self.assertIn('smp: out/virt/hotplug8.elf missing', payload['error'])
        (root / 'out/virt/ctxrcvearly.elf').write_bytes(b'corrupted')
        payload = run_driver(self, root, entry_driver(
            'import trace_ipc', "trace_ipc.check_trace('ctxrcvearly', 19200000)"))
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertEqual(payload['stderr'], '')
        self.assertIn('cold: out/virt/ctxrcvearly.elf changed (recorded ', payload['error'])
        code = '''
import qemu_check, xnu_smp
outcome = {}
def attempt(name, call):
    try:
        call()
        outcome[name] = 'ok'
    except Exception as exc:
        outcome[name] = type(exc).__name__
attempt('two', lambda: qemu_check.boot(512, trap=True, split=True))
attempt('fault', lambda: qemu_check.boot(512, fault='bogus'))
attempt('cold', lambda: qemu_check.boot(512, cold='nope'))
attempt('upstream_xnu', lambda: qemu_check.boot(512, upstream=True, xnu=True))
attempt('counter', lambda: qemu_check.boot(512, timer_hz=5))
attempt('rate', lambda: qemu_check.boot(512, cold='irq', timer_hz=7))
attempt('smp_flags', lambda: xnu_smp.boot(4, 'hvc', parallel=True, interlock=True))
attempt('smp_count', lambda: xnu_smp.boot(3, 'hvc'))
print('RESULT_JSON:' + json.dumps({'outcome': outcome, 'calls': calls}))
'''
        empty = self.make_copy(records=False)
        payload = run_driver(self, empty, 'import contextlib, io, json, os, subprocess, sys\n' +
                             DENY_PROCESS + '\n' + code)
        self.assertEqual(payload['calls'], [])
        for name in ('two', 'fault', 'cold', 'upstream_xnu', 'counter', 'rate', 'smp_flags',
                     'smp_count'):
            self.assertEqual(payload['outcome'][name], 'ValueError', name)

    def test_consistent_entries_reach_launch_calls(self):
        root = self.make_copy()
        driver = 'import contextlib, io, json, os, shutil, subprocess, sys\n' + \
            'import qemu_check, xnu_smp, trace_ipc\n' + FAKE_CHILD_SOURCE + '''
SERIAL_DATA = ''' + repr(TRAP_SERIAL) + '''
out = io.StringIO()
result = {}
trace_path = os.path.join(os.path.dirname(os.getcwd()), 'external.trace')
with contextlib.redirect_stdout(out):
    qemu_check.boot(512, trap=True)
    qemu_check.boot(512, trap=True, trace=(trace_path, '0x10..0x13'))
result['printed'] = out.getvalue()
result['commands'] = commands
class Sentinel(Exception):
    pass
runs = []
def capture_run(args, **kwargs):
    runs.append([str(part) for part in args])
    raise Sentinel('run')
subprocess.run = capture_run
try:
    qemu_check.boot(512, cold='irqrun', timer_hz=19200000)
except Sentinel:
    pass
result['timer_dump'] = runs[-1]
outputs = []
def fake_run(args, **kwargs):
    text = ' '.join(str(a) for a in args)
    if 'dumpdtb=' in text:
        for part in args:
            if 'dumpdtb=' in str(part):
                path = str(part).split('dumpdtb=', 1)[1]
                open(path, 'wb').write(b'')
        return subprocess.CompletedProcess(args, 0, b'', b'')
    outputs.append([str(part) for part in args])
    raise Sentinel('qemu')
xnu_smp.subprocess.run = fake_run
xnu_smp.nodes = lambda blob: {}
xnu_smp.check_virt = lambda tree, count, method: None
shutil.which = lambda name: 'nm'
def capture_nm(args, **kwargs):
    outputs.append(['nm', str(args[1])])
    raise Sentinel('nm')
subprocess.check_output = capture_nm
try:
    xnu_smp.boot(2, 'hvc', trace=True)
except Sentinel:
    pass
result['smp_trace'] = outputs[-1]
outputs2 = []
def capture_nm2(args, **kwargs):
    outputs2.append(['nm', str(args[1])])
    raise Sentinel('nm')
subprocess.check_output = capture_nm2
try:
    trace_ipc.check_trace('ctxrcvearly', 19200000)
except Sentinel:
    pass
result['ipc_nm'] = outputs2[-1]
print('RESULT_JSON:' + json.dumps(result))
'''
        payload = run_driver(self, root, 'import contextlib\n' + driver)
        self.assertIn('EL1 trap OK 0x10', payload['printed'])
        kernel = str(root / 'out/virt/trap.bin')
        self.assertEqual(payload['commands'][0][-2:], ['-kernel', kernel])
        self.assertEqual(payload['commands'][1][-2:], ['-kernel', kernel])
        self.assertIn('-d', payload['commands'][1])
        self.assertIn('0x10..0x13', payload['commands'][1])
        self.assertTrue(payload['commands'][1][payload['commands'][1].index('-D') + 1]
                        .endswith('external.trace'))
        self.assertTrue((root / 'out/trap-512.log').exists())
        dump = ' '.join(payload['timer_dump'])
        self.assertIn('dumpdtb=', dump)
        self.assertIn('virt,acpi=off,gic-version=3', dump)
        self.assertIn('cortex-a72,cntfrq=19200000', dump)
        self.assertIn('-icount shift=3,align=off,sleep=off', dump)
        self.assertEqual(payload['smp_trace'], ['nm', str(root / 'out/virt/smp2.elf')])
        self.assertEqual(payload['ipc_nm'], ['nm', str(root / 'out/virt/ctxrcvearly.elf')])

    def test_other_working_directory_uses_repository_paths(self):
        root = self.make_copy()
        decoy = Path(tempfile.mkdtemp(prefix='bm-decoy-')).resolve()
        self.addCleanup(shutil.rmtree, decoy, True)
        (decoy / 'out/virt').mkdir(parents=True)
        (decoy / 'out/virt/trap.bin').write_bytes(b'decoy without breakpoint')
        (decoy / 'out/virt/ctxrcvearly.elf').write_bytes(b'decoy elf')
        (decoy / 'out/c2q.efi').write_bytes(b'decoy efi')
        (decoy / 'out/virt/virt.bin').write_bytes(b'decoy bin')
        driver = 'import contextlib, io, json, os, shutil, subprocess\n' + \
            'import qemu_check, trace_ipc\n' + FAKE_CHILD_SOURCE + '''
SERIAL_DATA = ''' + repr(TRAP_SERIAL) + '''
out = io.StringIO()
with contextlib.redirect_stdout(out):
    qemu_check.boot(512, trap=True)
result = {'printed': out.getvalue(), 'commands': commands}
trace_path = os.path.join(os.environ['DECOY'], 'external.trace')
with contextlib.redirect_stdout(out):
    qemu_check.boot(512, trap=True, trace=(trace_path, '0x10..0x13'))
result['trace_command'] = commands[-1]
result['trace_path'] = trace_path
try:
    qemu_check.boot(512, efi='/external/fw.fd', bios_dir='/opt/bios')
except ValueError as exc:
    result['efi_error'] = str(exc)
except Exception as exc:
    result['efi_error'] = type(exc).__name__
result['efi_command'] = commands[-1]
class Sentinel(Exception):
    pass
def capture_nm(args, **kwargs):
    raise Sentinel(str(args[1]))
subprocess.check_output = capture_nm
shutil.which = lambda name: 'nm'
try:
    trace_ipc.check_trace('ctxrcvearly', 19200000)
except Sentinel as exc:
    result['nm_path'] = str(exc)
print('RESULT_JSON:' + json.dumps(result))
'''
        payload = run_driver(self, root, driver, cwd=decoy, env={'DECOY': str(decoy)})
        self.assertIn('EL1 trap OK 0x10', payload['printed'])
        self.assertEqual(payload['commands'][0][-2:],
                         ['-kernel', str(root / 'out/virt/trap.bin')])
        self.assertEqual(payload['trace_command'][-2:],
                         ['-kernel', str(root / 'out/virt/trap.bin')])
        self.assertIn(payload['trace_path'], payload['trace_command'])
        efi_command = payload['efi_command']
        self.assertIn('-bios', efi_command)
        self.assertEqual(efi_command[efi_command.index('-bios') + 1], '/external/fw.fd')
        self.assertIn('-L', efi_command)
        self.assertEqual(efi_command[efi_command.index('-L') + 1], '/opt/bios')
        self.assertEqual(efi_command[-2:], ['-kernel', str(root / 'out/c2q.efi')])
        self.assertEqual(payload['nm_path'], str(root / 'out/virt/ctxrcvearly.elf'))
        self.assertTrue((root / 'out/trap-512.log').exists())
        self.assertFalse((decoy / 'out/trap-512.log').exists())
        self.assertEqual((decoy / 'out/virt/trap.bin').read_bytes(),
                         b'decoy without breakpoint')
        self.assertEqual((decoy / 'out/virt/ctxrcvearly.elf').read_bytes(), b'decoy elf')

    def test_dependency_isolation_on_records(self):
        root = self.make_copy()
        bm = load_manifest(root)
        normal = list(SPEC_EARLY_BINS)
        smp = sorted(SPEC_SMP_TARGETS)
        cold = spec_cold_targets()
        self.assertEqual((len(normal), len(smp), len(cold)), (8, 27, 98))
        self.assertEqual(set(bm.EARLY_NORMAL_BINS), set(normal))
        self.assertEqual(set(bm.SMP_TARGETS), set(smp))
        self.assertEqual(set(bm.COLD_TARGETS), set(cold))
        adt = root / SPEC_ADT
        saved = adt.read_bytes()
        adt.write_bytes(b'replaced adt')
        self.assertEqual(len(bm.require(normal)), 8)
        self.assertEqual(len(bm.require(smp)), 27)
        self.assertEqual(set(bm.require([SPEC_EFI])), {SPEC_EFI})
        for target in cold:
            with self.subTest(target=target):
                exc = catch_stale(bm, [target])
                self.assertTrue(any(line.startswith('cold: ' + SPEC_ADT + ' changed (recorded ')
                                    for line in problem_lines(exc)), problem_lines(exc))
        for target in (SPEC_EARLY_UPSTREAM, SPEC_EARLY_XNU):
            exc = catch_stale(bm, [target])
            self.assertTrue(any(line.startswith('early: ' + SPEC_ADT + ' changed (recorded ')
                                for line in problem_lines(exc)))
        adt.unlink()
        self.assertEqual(len(bm.require(normal)), 8)
        self.assertEqual(len(bm.require(smp)), 27)
        self.assertEqual(set(bm.require([SPEC_EFI])), {SPEC_EFI})
        for target in cold:
            with self.subTest(missing=target):
                exc = catch_stale(bm, [target])
                self.assertIn('cold: ' + SPEC_ADT + ' missing', problem_lines(exc))
        for target in (SPEC_EARLY_UPSTREAM, SPEC_EARLY_XNU):
            exc = catch_stale(bm, [target])
            self.assertIn('early: ' + SPEC_ADT + ' missing', problem_lines(exc))
        adt.write_bytes(saved)
        self.assertEqual(len(bm.require(cold)), 98)
        obj = root / 'out/xnu-objects/start.o'
        saved_obj = obj.read_bytes()
        obj.write_bytes(b'other configuration')
        self.assertEqual(set(bm.require([SPEC_EARLY_XNU])), {SPEC_EARLY_XNU})
        self.assertEqual(len(bm.require(normal)), 8)
        self.assertEqual(set(bm.require([SPEC_EFI])), {SPEC_EFI})
        self.assertEqual(set(bm.require([SPEC_EARLY_UPSTREAM])), {SPEC_EARLY_UPSTREAM})
        for target in ('out/virt/cold.elf', 'out/virt/smp2.elf'):
            with self.subTest(object_target=target):
                exc = catch_stale(bm, [target])
                joined = ' '.join(problem_lines(exc))
                self.assertIn('out/xnu-objects/start.o changed (recorded ', joined)
        obj.write_bytes(saved_obj)
        bcopy = root / 'out/xnu-objects/bcopy.o'
        saved_bcopy = bcopy.read_bytes()
        bcopy.write_bytes(b'other memmove object')
        exc = catch_stale(bm, [SPEC_EARLY_XNU])
        self.assertTrue(any(line.startswith(
            'early: out/xnu-objects/bcopy.o changed (recorded ')
            for line in problem_lines(exc)), problem_lines(exc))
        self.assertEqual(set(bm.require([SPEC_EARLY_UPSTREAM])), {SPEC_EARLY_UPSTREAM})
        self.assertEqual(len(bm.require(normal)), 8)
        self.assertEqual(set(bm.require([SPEC_EFI])), {SPEC_EFI})
        bcopy.write_bytes(saved_bcopy)
        self.assertEqual(len(bm.require(cold)), 98)

    def make_alt_fixture(self):
        root = self.make_copy()
        shutil.rmtree(root, True)
        root.mkdir()
        shutil.copytree(alt_fixture_template(), root, dirs_exist_ok=True)
        return root

    def test_entry_matrix_faults_and_recovery(self):
        import xnu_context
        flags_order = ('upstream', 'xnu', 'cold', 'platform', 'identify', 'timer', 'queue',
                       'context', 'arminit')
        batch_flags = {name: True for name in flags_order}
        ipc_cases = (tuple(xnu_context.TIMED_IPC) + tuple(xnu_context.IRQ_IPC) +
                     tuple(xnu_context.DUAL) + tuple(xnu_context.CHAIN) +
                     tuple(xnu_context.CONTENTION) + tuple(xnu_context.IRQ_CONTENTION))
        selections = {
            'qemu_batch': expected_qemu_targets(batch_flags),
            'qemu_boot_cold': ['out/virt/irq.elf'],
            'qemu_boot_virt': ['out/virt/virt.bin'],
            'qemu_boot_efi': [SPEC_EFI],
            'qemu_boot_upstream': [SPEC_EARLY_UPSTREAM],
            'qemu_boot_xnu': [SPEC_EARLY_XNU],
            'smp_run': expected_smp_images(),
            'smp_boot': ['out/virt/smp2.elf'],
            'ipc_run': ['out/virt/' + case + '.elf' for case in ipc_cases],
            'ipc_check': ['out/virt/ctxrcvearly.elf'],
        }
        entry_names = ('qemu_batch', 'qemu_boot_cold', 'qemu_boot_virt', 'qemu_boot_efi',
                       'qemu_boot_upstream', 'qemu_boot_xnu', 'smp_run', 'smp_boot', 'ipc_run',
                       'ipc_check')
        alt_root = self.make_alt_fixture()

        def apply_fault(name, root, alt_source):
            # Only inputs that the printed commands cannot repair are put back;
            # missing products and damaged records must be fixed by the replay.
            repairs = []

            def change(rel, data, repair=False):
                path = root / rel
                saved = path.read_bytes()
                if data is None:
                    path.unlink()
                else:
                    path.write_bytes(data)
                if repair:
                    repairs.append((path, saved))

            def tamper_input(stage, key, value):
                rel = 'out/manifest/' + stage + '.json'
                path = root / rel
                saved = path.read_bytes()
                record = json.loads(saved)
                record['inputs'][key] = value
                path.write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')

            def edit_record(stage, modifier):
                rel = 'out/manifest/' + stage + '.json'
                path = root / rel
                saved = path.read_bytes()
                record = json.loads(saved)
                modifier(record)
                path.write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')

            if name == 'adt_replaced':
                change(SPEC_ADT, b'replaced adt')
            elif name == 'adt_missing':
                change(SPEC_ADT, None)
            elif name == 'valid_new_adt':
                data = b'fresh valid adt'
                change(SPEC_ADT, data)
                edit_record('sources', lambda record: record['outputs'].__setitem__(
                    SPEC_ADT, digest(data)))
            elif name == 'defconfig_changed':
                rel = 'configs/c2q_diag_defconfig'
                change(rel, (root / rel).read_bytes() + b'\n# changed\n', repair=True)
            elif name == 'spec_changed':
                rel = 'xnu-source.json'
                data = json.loads((root / rel).read_text())
                data['sha256'] = '0' * 64
                change(rel, (json.dumps(data, indent=2) + '\n').encode(), repair=True)
            elif name == 'spec2_changed':
                rel = 'diagnostic-sources.json'
                data = json.loads((root / rel).read_text())
                data[0]['sha256'] = '0' * 64
                change(rel, (json.dumps(data, indent=2) + '\n').encode(), repair=True)
            elif name == 'narrow_sources':
                path = root / 'out/manifest/sources.json'
                source_option = json.loads(path.read_bytes())['options']['source']
                rebuild_commands(load_manifest(root),
                                 ['python3 diagnostic_sources.py --xnu'], source_option)
            elif name == 'start_object_changed':
                rel = 'out/xnu-objects/start.o'
                change(rel, (alt_source / rel).read_bytes())
            elif name == 'bcopy_changed':
                rel = 'out/xnu-objects/bcopy.o'
                change(rel, (alt_source / rel).read_bytes())
            elif name == 'smp_elf_missing':
                change('out/virt/smp2.elf', None)
            elif name == 'cold_elf_missing':
                change('out/virt/ctxrcvearly.elf', None)
            elif name == 'efi_record_digest':
                tamper_input('efi', 'probe.zig', 'd' * 64)
            elif name == 'early_record_digest':
                tamper_input('early', 'early/cold.S', 'c' * 64)
            elif name == 'cold_record_digest':
                tamper_input('cold', 'out/xnu-objects/start.o', 'b' * 64)
            elif name == 'smp_record_digest':
                tamper_input('smp', 'out/xnu-objects/start.o', 'f' * 64)
            elif name == 'arminit_elf_missing':
                change('out/virt/arminitmap.elf', None)
            else:
                raise AssertionError(name)

            def restore():
                for path, data in repairs:
                    path.write_bytes(data)
            return restore

        faults = ('adt_replaced', 'adt_missing', 'valid_new_adt', 'defconfig_changed',
                  'spec_changed', 'spec2_changed', 'narrow_sources', 'start_object_changed',
                  'bcopy_changed', 'smp_elf_missing', 'cold_elf_missing', 'efi_record_digest',
                  'early_record_digest', 'cold_record_digest', 'smp_record_digest',
                  'arminit_elf_missing')
        old_adt = digest(fake_content(SPEC_ADT))[:12]
        replaced_adt = digest(b'replaced adt')[:12]
        handwritten = {
            ('smp_elf_missing', 'smp_boot'): refusal_text(
                SPEC_RUN_HEADER, ['smp: out/virt/smp2.elf missing'],
                [SPEC_SMP_COMMAND]),
            ('efi_record_digest', 'qemu_boot_efi'): refusal_text(
                SPEC_RUN_HEADER,
                ['efi: probe.zig changed (recorded %s, found %s)' % (
                    'd' * 12, digest((REPO / 'probe.zig').read_bytes())[:12])],
                ['sh build.sh']),
            ('adt_replaced', 'qemu_boot_cold'): refusal_text(
                SPEC_RUN_HEADER,
                ['sources: out/integration/mock.adt changed (recorded %s, found %s)' % (
                    old_adt, replaced_adt),
                 'cold: out/integration/mock.adt changed (recorded %s, found %s)' % (
                     old_adt, replaced_adt)],
                ['python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py --timer']),
        }

        def returned_commands(message):
            lines = message.splitlines()
            index = lines.index(SPEC_REBUILD_HEADER)
            return [line[2:] for line in lines[index + 1:]]

        def source_of(root):
            return json.loads(
                (root / 'out/manifest/sources.json').read_text())['options']['source']

        for name in faults:
            with self.subTest(fault=name):
                root = self.make_copy()
                restore = apply_fault(name, root, alt_root)
                expected = {entry: spec_expected_refusal(root, selections[entry])
                            for entry in entry_names}
                self.assertTrue(any(message is not None for message in expected.values()),
                                (name, expected))
                payload = run_driver(self, root, ENTRY_MATRIX_DRIVER)
                results = payload['results']
                self.assertEqual(set(results), set(entry_names))
                returned = {}
                for entry in entry_names:
                    item = results[entry]
                    self.assertEqual(item['requires'][0], selections[entry], (name, entry))
                    self.assertEqual(item['stdout'], '', (name, entry))
                    self.assertEqual(item['stderr'], '', (name, entry))
                    if expected[entry] is None:
                        self.assertEqual(item['status'], 'launched', (name, entry, item))
                        self.assertEqual(item['calls'], ['process'], (name, entry))
                        self.assertEqual(item['message'], '', (name, entry))
                    else:
                        self.assertEqual(item['status'], 'stale', (name, entry, item))
                        self.assertEqual(item['calls'], [], (name, entry))
                        self.assertEqual(item['message'], expected[entry], (name, entry))
                        self.assertNotIn(str(root), item['message'])
                        returned[entry] = item['message']
                for (fault, entry), text in handwritten.items():
                    if fault == name:
                        with self.subTest(handwritten=entry):
                            self.assertIn(entry, returned)
                            self.assertEqual(returned[entry], text)
                restore()
                # Every refused entry recovers on its own independent faulted copy.
                for entry in entry_names:
                    if expected[entry] is None:
                        continue
                    commands = returned_commands(returned[entry])
                    solo = self.make_copy()
                    solo_source = source_of(solo)
                    apply_fault(name, solo, alt_root)()
                    solo_bm = load_manifest(solo)
                    with contextlib.redirect_stdout(io.StringIO()):
                        rebuild_commands(solo_bm, commands, solo_source, produce=True)
                    with self.subTest(recovery=entry):
                        self.assertEqual(set(solo_bm.require(selections[entry])),
                                         set(selections[entry]), (name, entry, commands))
                # A separate combined copy replays every returned command before
                # checking that all entries reach their launch calls again.
                combined = self.make_copy()
                combined_source = source_of(combined)
                apply_fault(name, combined, alt_root)()
                combined_bm = load_manifest(combined)
                for entry in entry_names:
                    if expected[entry] is None:
                        continue
                    with contextlib.redirect_stdout(io.StringIO()):
                        rebuild_commands(combined_bm, returned_commands(returned[entry]),
                                         combined_source, produce=True)
                self.assertEqual(set(combined_bm.require(selections['qemu_batch'])),
                                 set(selections['qemu_batch']), name)
                payload = run_driver(self, combined, ENTRY_MATRIX_DRIVER)
                for entry in entry_names:
                    item = payload['results'][entry]
                    self.assertEqual(item['status'], 'launched', (name, entry, item))
                    self.assertEqual(item['calls'], ['process'], (name, entry))
                    self.assertEqual(item['requires'][0], selections[entry], (name, entry))
                    self.assertEqual(item['stdout'], '', (name, entry))
                    self.assertEqual(item['stderr'], '', (name, entry))

    def test_cli_scenario_orders_and_counts(self):
        root = self.make_copy()
        driver = """
import json, os
os.environ.pop('QEMU_EFI', None)
import build_manifest, qemu_check, xnu_smp
PARAMS = ('mib', 'efi', 'display', 'bios_dir', 'trap', 'split', 'fault', 'badargs',
          'upstream', 'xnu', 'cold', 'timer_hz')
DEFAULTS = {'efi': None, 'display': False, 'bios_dir': None, 'trap': False, 'split': False,
            'fault': None, 'badargs': False, 'upstream': False, 'xnu': False, 'cold': None,
            'timer_hz': None}
def canonical(args, kwargs):
    values = dict(DEFAULTS)
    for name, value in zip(PARAMS, args):
        values[name] = value
    values.update(kwargs)
    result = {'mib': values.pop('mib')}
    for key, value in values.items():
        if value != DEFAULTS[key]:
            result[key] = value
    return result
current = []
def fake_boot(*args, **kwargs):
    current.append(['boot', canonical(args, kwargs)])
def fake_smp_run(*args, **kwargs):
    current.append(['smp_run', list(args), kwargs])
def fake_arm_run(*args, **kwargs):
    current.append(['arminit_run', list(args), kwargs])
def fake_require(targets):
    current.append(['require', list(targets)])
    return {}
build_manifest.require = fake_require
qemu_check.boot = fake_boot
xnu_smp.run = fake_smp_run
import xnu_arminit
xnu_arminit.run = fake_arm_run
FLAGS = ('upstream', 'xnu', 'cold', 'platform', 'identify', 'timer', 'queue', 'context')
tests = []
for mask in range(256):
    argv = []
    for index, flag in enumerate(FLAGS):
        if mask >> index & 1:
            argv.append('--' + flag)
    tests.append(argv)
tests.append(['--bios-dir', '/usr/share/seabios', '--efi', '/usr/share/fw.fd'])
tests.append(['--xnu', '--context', '--efi', '/usr/share/other.fd', '--bios-dir', '/opt/bios'])
tests.append(['--arminit'])
tests.append(['--context', '--arminit'])
tests.append(['--bios-dir', '/usr/share/seabios', '--arminit'])
tests.append(['--xnu', '--cold', '--platform', '--identify', '--timer', '--queue',
              '--context', '--arminit', '--bios-dir', '/opt/bios', '--efi', '/usr/share/fw.fd'])
logs = []
for argv in tests:
    current = []
    args = qemu_check.build_parser().parse_args(argv)
    qemu_check.run(args)
    logs.append({'argv': argv, 'log': current})
print('RESULT_JSON:' + json.dumps({'logs': logs}))
"""
        payload = run_driver(self, root, driver)
        flags_order = ('upstream', 'xnu', 'cold', 'platform', 'identify', 'timer', 'queue',
                       'context')
        all_flags = flags_order + ('arminit',)
        boot_counts = {'upstream': 12, 'xnu': 13, 'cold': 13, 'platform': 13, 'identify': 17,
                       'timer': 15, 'queue': 17, 'context': 177}
        require_counts = {'upstream': 10, 'xnu': 11, 'cold': 11, 'platform': 11, 'identify': 15,
                          'timer': 11, 'queue': 12, 'context': 119}
        self.assertEqual(len(payload['logs']), 262)
        for index, item in enumerate(payload['logs']):
            argv = item['argv']
            flags = {name: ('--' + name) in argv for name in all_flags}
            efi = SPEC_DEFAULT_EFI
            bios_dir = None
            if '--efi' in argv:
                efi = argv[argv.index('--efi') + 1]
            if '--bios-dir' in argv:
                bios_dir = argv[argv.index('--bios-dir') + 1]
            calls = expected_qemu_calls(flags, efi=efi, bios_dir=bios_dir)
            expected_log = [['require', expected_qemu_targets(flags, efi=efi, bios_dir=bios_dir)]]
            if flags['context']:
                expected_log.append(['smp_run', [], {}])
            expected_log.extend(['boot', call] for call in calls)
            if flags['arminit']:
                expected_log.append(['arminit_run', [], {}])
            with self.subTest(argv=argv):
                self.assertEqual(item['log'], expected_log)
                require_targets = item['log'][0][1]
                self.assertEqual(len(require_targets), len(set(require_targets)))
                scenario_targets = {expected_profile_target(call) for call in calls}
                if flags['context']:
                    scenario_targets |= set(expected_smp_images())
                if flags['arminit']:
                    scenario_targets |= set(expected_arminit_images())
                self.assertEqual(set(require_targets), scenario_targets)
            if index < 256 and bin(index).count('1') <= 1:
                boots = [entry for entry in item['log'] if entry[0] == 'boot']
                if index == 0:
                    self.assertEqual(len(boots), 11)
                    self.assertEqual(len(item['log'][0][1]), 9)
                else:
                    chosen = next(name for name, value in flags.items() if value)
                    self.assertEqual(len(boots), boot_counts[chosen], chosen)
                    self.assertEqual(len(item['log'][0][1]), require_counts[chosen], chosen)
                    if chosen != 'context':
                        self.assertFalse(any(entry[0] == 'smp_run' for entry in item['log']))
        full_flags = {name: True for name in flags_order}
        full = payload['logs'][255]
        self.assertEqual(len([entry for entry in full['log'] if entry[0] == 'boot']), 199)
        self.assertEqual(len([entry for entry in full['log'] if entry[0] == 'smp_run']), 1)
        self.assertEqual(full['log'], [['require', expected_qemu_targets(full_flags)],
                                       ['smp_run', [], {}]] +
                         [['boot', call] for call in expected_qemu_calls(full_flags)])
        with_arm = dict(full_flags, arminit=True)
        arm_full = payload['logs'][-1]
        self.assertEqual(len([entry for entry in arm_full['log'] if entry[0] == 'boot']), 199)
        self.assertEqual(len([entry for entry in arm_full['log'] if entry[0] == 'smp_run']), 1)
        self.assertEqual(len([entry for entry in arm_full['log']
                              if entry[0] == 'arminit_run']), 1)
        self.assertEqual(arm_full['log'], [['require', expected_qemu_targets(
                                               with_arm, efi='/usr/share/fw.fd',
                                               bios_dir='/opt/bios')],
                                           ['smp_run', [], {}]] +
                         [['boot', call] for call in expected_qemu_calls(
                             with_arm, efi='/usr/share/fw.fd', bios_dir='/opt/bios')] +
                         [['arminit_run', [], {}]])
        self.assertEqual(len(expected_qemu_targets(with_arm)) -
                         len(expected_qemu_targets(full_flags)), 5)
        self.assertEqual(len(expected_qemu_targets(full_flags)), 136)
        single = payload['logs'][-4]
        self.assertEqual(single['argv'], ['--arminit'])
        self.assertEqual(len([entry for entry in single['log'] if entry[0] == 'boot']), 11)
        self.assertEqual(len(single['log'][0][1]), len(expected_qemu_targets(
            {'arminit': True})))
        self.assertEqual(len(single['log'][0][1]), 9 + 5)
        self.assertEqual(single['log'][-1], ['arminit_run', [], {}])
        # SMP run order: count, method, rate, then every kind.
        smp_driver = """
import json
import build_manifest, xnu_smp
log = []
def require(targets):
    log.append(['require', list(targets)])
    return {}
xnu_smp.build_manifest.require = require
def fake_boot(*args, **kwargs):
    log.append(['boot', list(args), kwargs])
xnu_smp.boot = fake_boot
xnu_smp.run()
print('RESULT_JSON:' + json.dumps({'log': log}))
"""
        payload = run_driver(self, root, smp_driver)
        self.assertEqual(payload['log'][0], ['require', expected_smp_images()])
        expected_smp = []
        for count in SPEC_SMP_SIZES:
            for method in ('hvc', 'smc'):
                for hz in SPEC_RATES:
                    expected_smp.append(['boot', [count, method, hz, False], {}])
                    for kind in SPEC_SMP_KINDS[1:]:
                        expected_smp.append(['boot', [count, method, hz, False], {kind: True}])
        self.assertEqual(payload['log'][1:], expected_smp)
        self.assertEqual(len(payload['log']) - 1, 108)
        # IPC trace order: every case from the baseline constants, both rates.
        import xnu_context
        ipc_cases = (tuple(xnu_context.TIMED_IPC) + tuple(xnu_context.IRQ_IPC) +
                     tuple(xnu_context.DUAL) + tuple(xnu_context.CHAIN) +
                     tuple(xnu_context.CONTENTION) + tuple(xnu_context.IRQ_CONTENTION))
        self.assertEqual(len(ipc_cases), 36)
        self.assertEqual(len(set(ipc_cases)), 36)
        self.assertTrue(set(ipc_cases) <= set(SPEC_COLD_CONTEXT))
        ipc_driver = """
import json
import trace_ipc
log = []
def require(targets):
    log.append(['require', list(targets)])
    return {}
trace_ipc.build_manifest.require = require
def fake_check(case, hz):
    log.append(['check', case, hz])
trace_ipc.check_trace = fake_check
trace_ipc.run()
print('RESULT_JSON:' + json.dumps({'log': log}))
"""
        payload = run_driver(self, root, ipc_driver)
        self.assertEqual(payload['log'][0],
                         ['require', ['out/virt/' + case + '.elf' for case in ipc_cases]])
        expected_checks = [['check', case, hz] for case in ipc_cases for hz in SPEC_RATES]
        self.assertEqual(payload['log'][1:], expected_checks)
        self.assertEqual(len(payload['log']) - 1, 72)

    def test_baseline_scenario_constants_match_spec(self):
        import xnu_context, xnu_identify, xnu_queue, xnu_timer
        self.assertEqual(xnu_timer.RATES, SPEC_RATES)
        self.assertEqual(tuple(xnu_timer.CASES), SPEC_TIMER_CASES)
        self.assertEqual(tuple(xnu_queue.CASES), SPEC_QUEUE_CASES)
        self.assertEqual(tuple(xnu_context.CASES), SPEC_COLD_CONTEXT)
        self.assertEqual(list(xnu_identify.SAMPLES), list(SPEC_SAMPLES))

    def test_boot_argument_tuples_preserved(self):
        root = self.make_copy()
        driver = 'import contextlib, io, json, os, subprocess\n' + \
            'import qemu_check\n' + FAKE_CHILD_SOURCE + '''
SERIAL_DATA = b'GOP unavailable\\n'
def scenario(call):
    before = len(commands)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            call()
    except ValueError:
        pass
    return commands[before] if len(commands) > before else None
result = {
    'default': scenario(lambda: qemu_check.boot(512)),
    'high': scenario(lambda: qemu_check.boot(6144)),
    'split': scenario(lambda: qemu_check.boot(512, split=True)),
    'badargs': scenario(lambda: qemu_check.boot(512, badargs=True)),
    'upstream': scenario(lambda: qemu_check.boot(512, upstream=True)),
    'xnu': scenario(lambda: qemu_check.boot(512, xnu=True)),
    'ro': scenario(lambda: qemu_check.boot(512, fault='ro')),
}
print('RESULT_JSON:' + json.dumps(result))
'''
        payload = run_driver(self, root, driver)
        base = ['qemu-system-aarch64', '-machine', 'virt,acpi=off', '-cpu', 'cortex-a72',
                '-m', '512', '-nic', 'none', '-nographic', '-monitor', 'none', '-no-reboot']
        for name, kernel in (('default', 'out/virt/virt.bin'),
                             ('split', 'out/virt/split.bin'),
                             ('badargs', 'out/virt/badargs.bin'),
                             ('upstream', 'out/virt/upstream.bin'),
                             ('xnu', 'out/virt/xnu.bin'),
                             ('ro', 'out/virt/ro.bin')):
            with self.subTest(name=name):
                self.assertEqual(payload[name],
                                 base + ['-kernel', str(root / kernel)])
        self.assertEqual(payload['high'],
                         ['qemu-system-aarch64', '-machine', 'virt,acpi=off', '-cpu',
                          'cortex-a72', '-m', '6144', '-nic', 'none', '-nographic',
                          '-monitor', 'none', '-no-reboot', '-kernel',
                          str(root / 'out/virt/high.bin')])


def expected_profile_target(call):
    """Image a scenario boots, derived from the specification profile rules."""
    mib = call['mib']
    efi = call.get('efi')
    display = call.get('display', False)
    label = 'virt' if not efi else 'ramfb' if display else 'headless'
    cold = call.get('cold')
    if cold is not None:
        label = cold
    if call.get('upstream') or call.get('xnu'):
        label = 'xnu' if call.get('xnu') else 'upstream'
    if call.get('badargs'):
        label = 'badargs'
    fault = call.get('fault')
    if fault:
        label = fault
    high = mib == 6144 and not (efi or call.get('split') or call.get('trap') or fault
                                or call.get('badargs'))
    if high:
        label = 'high'
    if call.get('split'):
        label = 'split'
    if call.get('trap'):
        label = 'trap'
    if efi:
        return 'out/c2q.efi'
    if cold is not None:
        return 'out/virt/' + label + '.elf'
    return 'out/virt/' + label + '.bin'


def expected_qemu_calls(flags, efi=SPEC_DEFAULT_EFI, bios_dir=None):
    """Boot call sequence for one flag combination, from baseline CLI order."""
    calls = []

    def add(mib, **kwargs):
        call = {'mib': mib}
        for key, value in kwargs.items():
            if value not in (None, False):
                call[key] = value
        calls.append(call)

    if flags.get('context'):
        for rate in SPEC_RATES:
            for case in SPEC_COLD_CONTEXT:
                add(mib=512, cold=case, timer_hz=rate)
    if flags.get('queue'):
        for rate in SPEC_RATES:
            for case in SPEC_QUEUE_CASES:
                add(mib=512, cold=case, timer_hz=rate)
    if flags.get('timer'):
        for rate in SPEC_RATES:
            for case in SPEC_TIMER_CASES:
                add(mib=512, cold=case, timer_hz=rate)
    if flags.get('identify'):
        for sample in SPEC_SAMPLES:
            add(mib=512, cold=sample)
    if flags.get('platform'):
        add(mib=512, cold='platform')
        add(mib=512, cold='platformempty')
    if flags.get('cold'):
        add(mib=512, cold='cold')
        add(mib=512, cold='coldfault')
    if flags.get('xnu'):
        add(mib=512, xnu=True)
    if flags.get('upstream') or flags.get('xnu'):
        add(mib=512, upstream=True)
    add(mib=512, trap=True)
    add(mib=512, split=True)
    add(mib=512, badargs=True)
    add(mib=6144)
    for fault in SPEC_FAULTS:
        add(mib=512, fault=fault)
    for size in (512, 768):
        add(mib=size)
        add(mib=size, efi=efi, display=size == 512, bios_dir=bios_dir)
    return calls


def expected_smp_images():
    return ['out/virt/%s%d.elf' % (kind, count)
            for count in SPEC_SMP_SIZES for kind in SPEC_SMP_KINDS]


def expected_arminit_images():
    return ['out/virt/' + name + '.elf' for name in SPEC_ARMINIT_NAMES]


def expected_qemu_targets(flags, efi=SPEC_DEFAULT_EFI, bios_dir=None):
    ordered = []
    for call in expected_qemu_calls(flags, efi=efi, bios_dir=bios_dir):
        target = expected_profile_target(call)
        if target not in ordered:
            ordered.append(target)
    if flags.get('context'):
        smp = expected_smp_images()
        ordered = smp + [target for target in ordered if target not in smp]
    if flags.get('arminit'):
        for target in expected_arminit_images():
            if target not in ordered:
                ordered.append(target)
    return ordered
