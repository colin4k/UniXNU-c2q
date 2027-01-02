"""Record and verify which inputs produced each build stage output.

Each build stage writes out/manifest/<stage>.json with the effective options,
the SHA-256 of every repository input it read and the SHA-256 of every file it
created.  Builders call begin() before reading inputs and finish() after all
checks passed; run entry points call require() before starting any process.

Only the standard library is used so the module works on Python 3.10 and 3.12.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tempfile
import unicodedata

SCHEMA_VERSION = 1
ROOT = Path(__file__).resolve().parent
STAGES = ('sources', 'cold', 'smp', 'arminit', 'early', 'efi')
STAGE_ORDER = {name: index for index, name in enumerate(STAGES)}

RUN_HEADER = 'Stale build products. QEMU was not started.'
BUILD_HEADER = 'Stale build products. Build stopped.'
REBUILD_HEADER = 'Rebuild in this order:'

ADT = 'out/integration/mock.adt'
OBJECTS = 'out/xnu-objects/'
EARLY_UPSTREAM = 'out/virt/upstream.bin'
EARLY_XNU = 'out/virt/xnu.bin'
EFI = 'out/c2q.efi'
MANIFEST_DIR = 'out/manifest'

O1_NAMES = ('layout', 'bcopy', 'bzero', 'memcmp_zero', 'strnlen', 'strncmp', 'WKdmCompress_4k',
            'WKdmDecompress_4k', 'WKdmData', 'lz4_encode_arm64', 'lz4_decode_arm64')
O2_OBJECTS = ('start', 'machine', 'cswitch', 'registers', 'arm_init', 'arm_vm_init', 'cpu',
              'routines', 'rtclock', 'strings', 'pe', 'dt_init', 'machine_routines_apple',
              'debug', 'pe_gen', 'bootargs', 'pe_bootargs', 'pe_identify_machine', 'dt_reader',
              'loose_ends', 'cpu_common')
O2_ELF = ('resident', 'pmap', 'vmboot', 'proclayout', 'taskboot', 'kthread', 'migration',
          'smpwait', 'interlock', 'rearm', 'hotplug', 'switchcalls', 'callouts', 'heap',
          'dt_view', 'id_view')
O1 = tuple(OBJECTS + name + '.o' for name in O1_NAMES)
O2 = O1 + (OBJECTS + 'assym.s',) + tuple(OBJECTS + name + '.o' for name in O2_OBJECTS) + \
    tuple(OBJECTS + name + '.elf.o' for name in O2_ELF)

EARLY_NORMAL_BINS = tuple('out/virt/' + name + '.bin' for name in
                          ('virt', 'trap', 'split', 'high', 'ro', 'gap', 'xn', 'badargs'))

COLD_BASE = ('cold', 'coldfault')
COLD_PLATFORM = ('platform', 'platformempty')
COLD_SAMPLES = ('missinghz', 'clock32', 'clock64', 'zerobus', 'widebus', 'badwidth')
COLD_TIMER = ('irq', 'irqhold')
COLD_QUEUE = ('irqqueue', 'irqcancel', 'irqrun')
COLD_CONTEXT = (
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
COLD_TARGETS = frozenset('out/virt/' + name + '.elf' for name in
                         COLD_BASE + COLD_PLATFORM + COLD_SAMPLES + COLD_TIMER + COLD_QUEUE +
                         COLD_CONTEXT)

SMP_SIZES = (2, 4, 8)
SMP_KINDS = ('smp', 'migrate', 'parallel', 'timeslice', 'stream', 'smpwait', 'interlock',
             'rearm', 'hotplug')
SMP_TARGETS = frozenset('out/virt/%s%d.elf' % (kind, count)
                        for count in SMP_SIZES for kind in SMP_KINDS)

ARMINIT_NAMES = ('arminit', 'arminitargs', 'arminitmap', 'arminitreloc', 'arminittree')
ARMINIT_TARGETS = frozenset('out/virt/' + name + '.elf' for name in ARMINIT_NAMES)

SOURCE_ROOT_FILES = ('diagnostic-sources.json', 'xnu-source.json', 'board.toml',
                     'rev07c-candidate.json', 'rev07c-core.json',
                     'configs/c2q_diag_defconfig')
SOURCE_OPTIONAL_FILES = ('feeds.toml', 'local.toml', 'unixnu.lock', '.gitmodules')
SOURCE_DIRS = ('dts', 'patches')
SOURCE_OPTIONAL_DIRS = ('drivers', 'kits', 'package', 'os-profiles')
SOURCE_SCAN_DIRS = SOURCE_DIRS + SOURCE_OPTIONAL_DIRS
EARLY_SUFFIXES = ('.c', '.h', '.S', '.ld', '.py', '.sh')
P_MODULES = ('adt_check', 'board_scan', 'inspect_c2q', 'xnu_bootstrap', 'xnu_cold', 'xnu_context',
             'xnu_entry', 'xnu_identify', 'xnu_ipc', 'xnu_objects', 'xnu_platform', 'xnu_pmap',
             'xnu_queue', 'xnu_smp', 'xnu_task', 'xnu_timer')
Q_MODULES = P_MODULES + ('build_board', 'core_topology', 'diagnostic_sources', 'upstream_check',
                         'verify_rev07c')
HOST_ONLY_MODULES = ('xnu_hotplug', 'xnu_interlock', 'xnu_parallel', 'xnu_rearm', 'xnu_stream',
                     'xnu_timeslice')
EXCLUDED_MODULES = HOST_ONLY_MODULES + ('build_manifest',)
EFI_INPUTS = ('build.sh', 'probe.zig', 'early/fdt.c', 'early/fdt.h')

OPTION_KEYS = {
    'sources': ('entry', 'source', 'xnu'),
    'cold': ('context', 'identify', 'platform', 'queue', 'timer'),
    'smp': (),
    'arminit': (),
    'early': ('mode',),
    'efi': (),
}
TOP_KEYS = frozenset(('schema_version', 'stage', 'options', 'inputs', 'outputs'))
PENDING_KEYS = frozenset(('schema_version', 'stage', 'options', 'inputs'))
SMP_COMMAND = 'python3 -c "import xnu_smp; xnu_smp.build()"'
ARMINIT_COMMAND = 'python3 -c "import xnu_arminit; xnu_arminit.build()"'


class StaleBuild(RuntimeError):
    """Build products cannot be matched to the records describing them."""

    def __init__(self, header, problems, commands):
        self.header = header
        self.problems = tuple(problems)
        self.commands = tuple(commands)
        lines = [header]
        lines.extend('  %s: %s %s' % item for item in problems)
        lines.append(REBUILD_HEADER)
        lines.extend('  ' + command for command in commands)
        super().__init__('\n'.join(lines))


def _kind(stage, path):
    if stage == 'sources':
        return 'adt' if path == ADT else 'object'
    if stage in ('cold', 'arminit'):
        return 'image-adt'
    if stage == 'early':
        return 'image-adt' if path in (EARLY_UPSTREAM, EARLY_XNU) else 'image'
    return 'image'


class _Scan:
    """Per-operation cache; a fresh instance is created for every public call."""

    def __init__(self, root):
        self.root = root
        self._early = None
        self._early_problems = ()
        self._sources = None
        self._source_problems = ()
        self._inputs = {}
        self._deps = {}
        self._digests = {}

    def _directory(self, rel, base, problems):
        try:
            link = base.is_symlink()
            info = base.stat()
        except FileNotFoundError:
            return False
        except OSError:
            problems.append((rel, 'unreadable'))
            return False
        if link or not stat.S_ISDIR(info.st_mode):
            problems.append((rel, 'unreadable'))
            return False
        return True

    def _walk(self, rel_base, problems, prune=(), suffixes=None):
        """Yield every scanned leaf below rel_base using an explicit stack.

        Both input scans share this enumeration, and each passes its own rules:
        prune names directories skipped before descending (early/ bytecode
        caches) and suffixes, when given, drops non-directory leaves that can
        never be inputs before their names are validated.  Directories are
        listed one at a time so deep trees never recurse and a directory that
        cannot be listed is reported once by its relative path instead of
        silently dropping its contents.  Each item is (relative path, mode) for
        a plain item or a link that resolves to a non-directory; invalid names,
        directory links, broken links and non-regular input items are reported
        without echoing unsafe text.
        """
        stack = [rel_base]
        while stack:
            rel = stack.pop()
            try:
                with os.scandir(self.root / rel) as iterator:
                    entries = sorted(iterator, key=lambda item: item.name)
            except OSError:
                problems.append((rel, 'unreadable'))
                continue
            for entry in entries:
                child = rel + '/' + entry.name
                try:
                    mode = entry.stat(follow_symlinks=False).st_mode
                except OSError:
                    problems.append((child, 'unreadable'))
                    continue
                if stat.S_ISDIR(mode):
                    if not _valid_path(child):
                        problems.append((child, 'invalid value inputs'))
                    elif entry.name not in prune:
                        stack.append(child)
                    continue
                if stat.S_ISLNK(mode):
                    try:
                        target = entry.stat(follow_symlinks=True).st_mode
                    except OSError:
                        if suffixes is not None and \
                                PurePosixPath(entry.name).suffix not in suffixes:
                            continue
                        if not _valid_path(child):
                            problems.append((child, 'invalid value inputs'))
                        else:
                            problems.append((child, 'unreadable'))
                        continue
                    if stat.S_ISDIR(target):
                        problems.append((child, 'unreadable' if _valid_path(child)
                                         else 'invalid value inputs'))
                        continue
                    mode = target
                # A non-directory leaf: unrelated suffixes are skipped before
                # the recorded name is checked.
                if suffixes is not None and PurePosixPath(entry.name).suffix not in suffixes:
                    continue
                if not _valid_path(child):
                    problems.append((child, 'invalid value inputs'))
                    continue
                yield child, mode

    def scan_problems(self, stage):
        """Relative filesystem failures met while enumerating a stage's inputs."""
        if stage == 'efi':
            return ()
        self.early()
        if stage == 'sources':
            self.sources()
            raw = set(self._early_problems) | set(self._source_problems)
        else:
            raw = set(self._early_problems)
        return tuple(sorted(raw))

    def early(self):
        if self._early is None:
            base = self.root / 'early'
            problems = []
            names = []
            if self._directory('early', base, problems):
                for rel, mode in self._walk('early', problems, prune=('__pycache__',),
                                            suffixes=EARLY_SUFFIXES):
                    if stat.S_ISREG(mode):
                        names.append(rel)
                    else:
                        problems.append((rel, 'unreadable'))
            self._early = tuple(sorted(set(names)))
            self._early_problems = tuple(sorted(set(problems)))
        return self._early

    def sources(self):
        if self._sources is None:
            names = set(SOURCE_ROOT_FILES)
            problems = []
            for name in SOURCE_OPTIONAL_FILES:
                path = self.root / name
                try:
                    mode = path.lstat().st_mode
                except FileNotFoundError:
                    continue
                except OSError:
                    problems.append((name, 'unreadable'))
                    continue
                if stat.S_ISLNK(mode):
                    try:
                        mode = path.stat().st_mode
                    except OSError:
                        problems.append((name, 'unreadable'))
                        continue
                if not stat.S_ISREG(mode):
                    problems.append((name, 'unreadable'))
                    continue
                names.add(name)
            for folder in SOURCE_SCAN_DIRS:
                base = self.root / folder
                if not self._directory(folder, base, problems):
                    continue
                for rel, mode in self._walk(folder, problems):
                    if stat.S_ISREG(mode):
                        names.add(rel)
                    else:
                        problems.append((rel, 'unreadable'))
            self._sources = tuple(sorted(names))
            self._source_problems = tuple(sorted(set(problems)))
        return self._sources

    def stage_inputs(self, stage, mode=None):
        key = (stage, mode)
        if key not in self._inputs:
            if stage == 'efi':
                self._inputs[key] = tuple(sorted(EFI_INPUTS))
                return self._inputs[key]
            names = set(self.early())
            if stage == 'sources':
                names.update(self.sources())
                names.update(module_files(Q_MODULES))
            elif stage == 'cold':
                names.update(module_files(P_MODULES))
                names.add(ADT)
                names.update(O2)
            elif stage == 'smp':
                names.update(module_files(P_MODULES))
                names.update(O2)
            elif stage == 'arminit':
                names.update(module_files(P_MODULES))
                names.add('xnu_arminit.py')
                names.add(ADT)
                names.update(O2)
            elif stage == 'early':
                if mode in ('upstream', 'xnu'):
                    names.add(ADT)
                if mode == 'xnu':
                    names.add(OBJECTS + 'bcopy.o')
                    names.add('xnu_objects.py')
            self._inputs[key] = tuple(sorted(names))
        return self._inputs[key]

    def dependencies(self, target):
        if target not in self._deps:
            stage = TARGET_STAGE[target]
            mode = None
            if stage == 'early':
                mode = 'xnu' if target == EARLY_XNU else \
                    'upstream' if target == EARLY_UPSTREAM else 'none'
            self._deps[target] = frozenset(self.stage_inputs(stage, mode))
        return self._deps[target]

    def digest(self, rel):
        if rel not in self._digests:
            self._digests[rel] = _hash_path(self.root / rel)
        return self._digests[rel]


def source_files(root):
    """Repository inputs of the sources stage: specifications, board files and closure."""
    return sorted(_Scan(root).sources())


def early_files(root):
    """early/ sources with a registered suffix; bytecode and caches are ignored."""
    return sorted(_Scan(root).early())


def module_files(modules):
    return sorted(name + '.py' for name in modules)


def expected_inputs(stage, options, root=ROOT, session=None):
    session = session or _Scan(root)
    mode = options.get('mode') if stage == 'early' else None
    return sorted(session.stage_inputs(stage, mode))


def expected_outputs(stage, options):
    if stage == 'sources':
        outputs = [ADT]
        if options['entry']:
            outputs += list(O2)
        elif options['xnu']:
            outputs += list(O1)
        return sorted(outputs)
    if stage == 'cold':
        names = list(COLD_BASE)
        if options['platform']:
            names += COLD_PLATFORM
        if options['identify']:
            names += COLD_SAMPLES
        if options['timer']:
            names += COLD_TIMER
        if options['queue']:
            names += COLD_QUEUE
        if options['context']:
            names += COLD_CONTEXT
        return sorted('out/virt/' + name + '.elf' for name in names)
    if stage == 'smp':
        return sorted(SMP_TARGETS)
    if stage == 'arminit':
        return sorted(ARMINIT_TARGETS)
    if stage == 'early':
        outputs = list(EARLY_NORMAL_BINS)
        if options['mode'] in ('upstream', 'xnu'):
            outputs.append(EARLY_UPSTREAM)
        if options['mode'] == 'xnu':
            outputs.append(EARLY_XNU)
        return sorted(outputs)
    return [EFI]


def _target_stage_table():
    table = {ADT: 'sources'}
    table.update({path: 'sources' for path in O2})
    table.update({path: 'cold' for path in COLD_TARGETS})
    table.update({path: 'smp' for path in SMP_TARGETS})
    table.update({path: 'arminit' for path in ARMINIT_TARGETS})
    table.update({path: 'early' for path in EARLY_NORMAL_BINS})
    table[EARLY_UPSTREAM] = 'early'
    table[EARLY_XNU] = 'early'
    table[EFI] = 'efi'
    return table


TARGET_STAGE = _target_stage_table()


_ABSOLUTE_FRAGMENT = re.compile(r'(?:^|[\s:=,;()\[\]{}"\'<>|/])/')
_DRIVE_FRAGMENT = re.compile(r'(?:^|[\s:=,;()\[\]{}"\'<>|/])[A-Za-z]:[\\/]')


def _root_sequence(text, root):
    """True when text shows every repository-root component as a path sequence.

    At least two complete components are required, so ordinary names equal to
    a single root component such as /build, /early or /sources stay visible.
    """
    parts = [part for part in str(root).split('/') if part]
    if len(parts) < 2:
        return False
    pieces = text.split('/')
    width = len(parts)
    return any(pieces[index:index + width] == parts
               for index in range(len(pieces) - width + 1))


def _displayable(text, root=None):
    """Single check applied to external text before it enters a diagnostic.

    Record validity never depends on this decision: it only answers whether
    the text may be echoed unchanged in a diagnostic or exception.  Text with
    control, format or Unicode line separator characters, text that shows the
    repository root as its full component sequence or an embedded absolute
    path, and text that cannot be encoded as UTF-8 is not displayed; callers
    then report the record path and a fixed reason and still reject or allow
    as usual.
    """
    if not isinstance(text, str) or not text:
        return False
    try:
        text.encode('utf-8')
    except UnicodeEncodeError:
        return False
    for char in text:
        category = unicodedata.category(char)
        if category[0] == 'C' or category in ('Zl', 'Zp'):
            return False
    if _root_sequence(text, ROOT if root is None else Path(root)):
        return False
    return _ABSOLUTE_FRAGMENT.search(text) is None and \
        _DRIVE_FRAGMENT.search(text) is None


def _token(value, root=None):
    if isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,32}', value) and \
            _displayable(value, root):
        return value
    return '<invalid>'


def _valid_path(name):
    """Spec B record key: a canonical repository-relative POSIX path.

    Common name characters such as spaces, non-ASCII letters, @ and + are
    valid.  Whether a path can be echoed in a diagnostic is decided only by
    _displayable, so display restrictions never change record validity.
    """
    if not isinstance(name, str) or not name:
        return False
    try:
        name.encode('utf-8')
    except UnicodeEncodeError:
        return False
    if '\x00' in name or '\\' in name:
        return False
    if name.startswith('/') or re.match(r'^[A-Za-z]:', name):
        return False
    parts = name.split('/')
    if any(part in ('', '.', '..') for part in parts):
        return False
    return PurePosixPath(name).as_posix() == name


def _display_path(path, root):
    """True when a recorded or scanned relative path may be shown unchanged."""
    return _valid_path(path) and _displayable(path, root)


def _valid_digest(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def _short(digest):
    return digest[:12]


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def _check_stage(stage):
    if stage not in STAGE_ORDER:
        raise ValueError('Unknown build stage: ' + _token(stage))


def _option_bool(options, name):
    value = options[name]
    if type(value) is not bool:
        raise ValueError('Invalid manifest option ' + name)
    return value


def normalize_options(stage, options, promote=False):
    """Validate option keys and values and return canonical effective options."""
    _check_stage(stage)
    if not isinstance(options, dict):
        raise ValueError('Invalid manifest options')
    if promote:
        defaults = {'sources': {'entry': False, 'source': 'vendored', 'xnu': False},
                    'cold': {name: False for name in OPTION_KEYS['cold']},
                    'smp': {}, 'arminit': {}, 'early': {'mode': 'none'}, 'efi': {}}
        options = dict(defaults[stage], **options)
    if set(options) != set(OPTION_KEYS[stage]):
        raise ValueError('Invalid manifest option keys')
    if stage == 'sources':
        source = options['source']
        if not isinstance(source, str) or source not in ('archive', 'vendored'):
            raise ValueError('Invalid manifest option source')
        return {'entry': _option_bool(options, 'entry'), 'source': source,
                'xnu': _option_bool(options, 'xnu')}
    if stage == 'cold':
        raw = {name: _option_bool(options, name) for name in OPTION_KEYS['cold']}
        context = raw['context']
        queue = raw['queue'] or context
        timer = raw['timer'] or queue
        identify = raw['identify'] or timer
        platform = raw['platform'] or identify
        if not promote and (queue != raw['queue'] or timer != raw['timer'] or
                            identify != raw['identify'] or platform != raw['platform']):
            raise ValueError('Non-canonical cold options')
        return {'context': context, 'identify': identify, 'platform': platform,
                'queue': queue, 'timer': timer}
    if stage == 'early':
        mode = options['mode']
        if not isinstance(mode, str) or mode not in ('none', 'upstream', 'xnu'):
            raise ValueError('Invalid manifest option mode')
        return {'mode': mode}
    return {}


def _validated_options(stage, rel, raw, problems):
    if not isinstance(raw, dict):
        problems.append((stage, rel, 'invalid value options'))
        return None
    keys = set(raw)
    expected = set(OPTION_KEYS[stage])
    if expected - keys:
        problems.append((stage, rel, 'missing key options'))
        return None
    if keys - expected:
        problems.append((stage, rel, 'unexpected key options'))
        return None
    try:
        normalized = normalize_options(stage, raw)
    except ValueError:
        problems.append((stage, rel, 'invalid value options'))
        return None
    if normalized != raw:
        problems.append((stage, rel, 'invalid value options'))
        return None
    return normalized


def _disk_hash(stage, rel, session, problems):
    status, digest = session.digest(rel)
    if status == 'missing':
        problems.append((stage, rel, 'missing'))
        return None
    if status == 'unreadable':
        problems.append((stage, rel, 'unreadable'))
        return None
    return digest


def _hash_path(path):
    """Digest a repository file: ('ok', sha256) or a missing/unreadable status."""
    status, handle = _open_regular(path)
    if status != 'ok':
        return status, None
    digest = hashlib.sha256()
    try:
        while True:
            block = os.read(handle, 1 << 20)
            if not block:
                break
            digest.update(block)
    except OSError:
        return 'unreadable', None
    finally:
        _close_quietly(handle)
    return 'ok', digest.hexdigest()


def _open_regular(path):
    """Open path only when it resolves to a regular file, never blocking.

    The resolved target is checked before opening and again with fstat after a
    non-blocking open, so a FIFO, directory, socket or device at a recorded or
    expected path is refused instead of waiting for a writer.  Links to regular
    files stay usable and a missing target keeps its own status.
    """
    try:
        info = os.stat(path)
    except FileNotFoundError:
        return 'missing', None
    except OSError:
        return 'unreadable', None
    if not stat.S_ISREG(info.st_mode):
        return 'unreadable', None
    try:
        handle = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))
    except FileNotFoundError:
        return 'missing', None
    except OSError:
        return 'unreadable', None
    try:
        info = os.fstat(handle)
    except OSError:
        _close_quietly(handle)
        return 'unreadable', None
    if not stat.S_ISREG(info.st_mode):
        _close_quietly(handle)
        return 'unreadable', None
    return 'ok', handle


def _close_quietly(handle):
    try:
        os.close(handle)
    except OSError:
        pass


def _read_regular(path):
    """Read a regular file: ('ok', bytes) or a missing/unreadable status."""
    status, handle = _open_regular(path)
    if status != 'ok':
        return status, None
    blocks = []
    try:
        while True:
            block = os.read(handle, 1 << 20)
            if not block:
                break
            blocks.append(block)
    except OSError:
        return 'unreadable', None
    finally:
        _close_quietly(handle)
    return 'ok', b''.join(blocks)


def read_regular_bytes(path):
    """Read one file only when it resolves to a regular file, never blocking."""
    return _read_regular(path)


def regular_file_digest(path):
    """Digest one regular file without blocking: ('ok', sha256) or a status."""
    return _hash_path(path)


def _record_rel(stage):
    return MANIFEST_DIR + '/' + stage + '.json'


def _load_json(path, problems, stage, rel):
    status, raw = _read_regular(path)
    if status == 'missing':
        problems.append((stage, rel, 'missing'))
        return None
    if status == 'unreadable':
        problems.append((stage, rel, 'unreadable'))
        return None
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_pairs)
    except (UnicodeDecodeError, ValueError, RecursionError):
        problems.append((stage, rel, 'invalid manifest'))
        return None
    if not isinstance(data, dict):
        problems.append((stage, rel, 'invalid manifest'))
        return None
    return data


def _check_common_fields(stage, rel, data, expected_keys, problems):
    """Validate top level keys, schema version and stage name."""
    missing = sorted(expected_keys - set(data))
    extra = sorted(set(data) - expected_keys)
    bad = False
    for key in missing:
        problems.append((stage, rel, 'missing key ' + key))
        bad = True
    for key in extra:
        problems.append((stage, rel, 'unexpected key ' + _token(key)))
        bad = True
    if bad:
        return False
    version = data['schema_version']
    if type(version) is not int:
        problems.append((stage, rel, 'invalid value schema_version'))
        return False
    if version != SCHEMA_VERSION:
        problems.append((stage, rel, 'unsupported schema (expected %d, found %d)' %
                         (SCHEMA_VERSION, version)))
        return False
    name = data['stage']
    if not isinstance(name, str):
        problems.append((stage, rel, 'invalid value stage'))
        return False
    if name != stage:
        problems.append((stage, rel, 'stage mismatch (expected %s, found %s)' %
                         (stage, _token(name))))
        return False
    return True


def _check_mapping(stage, rel, field, mapping, problems):
    if not isinstance(mapping, dict):
        problems.append((stage, rel, 'invalid value ' + field))
        return False
    for key, value in mapping.items():
        if not _valid_path(key) or not _valid_digest(value):
            problems.append((stage, rel, 'invalid value ' + field))
            return False
    return True


def _load_record(stage, session, problems):
    rel = _record_rel(stage)
    scan_problems = session.scan_problems(stage)
    for path, reason in scan_problems:
        problems.append((stage, path, reason))
    data = _load_json(session.root / rel, problems, stage, rel)
    if data is None:
        return None
    if not _check_common_fields(stage, rel, data, TOP_KEYS, problems):
        return None
    options = _validated_options(stage, rel, data['options'], problems)
    if options is None:
        return None
    inputs = data['inputs']
    outputs = data['outputs']
    if not _check_mapping(stage, rel, 'inputs', inputs, problems):
        return None
    if not _check_mapping(stage, rel, 'outputs', outputs, problems):
        return None
    if scan_problems:
        return None
    want_in = set(expected_inputs(stage, options, session.root, session))
    want_out = set(expected_outputs(stage, options))
    got_in = set(inputs)
    got_out = set(outputs)
    bad = False
    if want_in - got_in:
        problems.append((stage, rel, 'missing key inputs'))
        bad = True
    if got_in - want_in:
        problems.append((stage, rel, 'unexpected key inputs'))
        bad = True
    if want_out - got_out:
        problems.append((stage, rel, 'missing key outputs'))
        bad = True
    if got_out - want_out:
        problems.append((stage, rel, 'unexpected key outputs'))
        bad = True
    if bad:
        return None
    return {'options': dict(options), 'inputs': dict(inputs), 'outputs': dict(outputs)}


def _found_flag(options):
    if options['entry']:
        return '--entry'
    if options['xnu']:
        return '--xnu'
    return 'none'


def _satisfies(options, flag):
    if flag == '--entry':
        return options['entry']
    return options['entry'] or options['xnu']


def _required_flag(target):
    """Flag the sources record needs to cover one target, or None."""
    stage = TARGET_STAGE[target]
    if stage in ('cold', 'smp', 'arminit'):
        return '--entry'
    if stage == 'early':
        if target == EARLY_XNU:
            return '--xnu'
        return None
    if stage == 'sources':
        if target in O1:
            return '--xnu'
        if target in O2:
            return '--entry'
    return None


def _cold_level(options):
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


def _required_cold_level(target):
    name = target[len('out/virt/'):-len('.elf')]
    if name in COLD_CONTEXT:
        return 5, '--context'
    if name in COLD_QUEUE:
        return 4, '--queue'
    if name in COLD_TIMER:
        return 3, '--timer'
    if name in COLD_SAMPLES:
        return 2, '--identify'
    if name in COLD_PLATFORM:
        return 1, '--platform'
    return 0, 'none'


def _early_level(mode):
    return {'none': 0, 'upstream': 1, 'xnu': 2}[mode], \
        {'none': 'none', 'upstream': '--upstream', 'xnu': '--xnu'}[mode]


def _stage_capability(stage, options, targets, problems):
    """Reject targets that a narrower record of the same stage cannot cover."""
    if stage == 'cold':
        have, found = _cold_level(options)
        for target in targets:
            need, flag = _required_cold_level(target)
            if need > have:
                problems.append((stage, target, 'requires %s (found %s)' % (flag, found)))
    elif stage == 'early':
        have, found = _early_level(options['mode'])
        for target in targets:
            if target == EARLY_XNU and have < 2:
                problems.append((stage, target, 'requires --xnu (found %s)' % found))
            elif target == EARLY_UPSTREAM and have < 1:
                problems.append((stage, target, 'requires --upstream (found %s)' % found))


def _selection(targets):
    result = []
    for item in targets:
        if isinstance(item, Path):
            name = item.as_posix()
        else:
            name = item
        if not _valid_path(name):
            raise ValueError('Invalid manifest target')
        if name not in TARGET_STAGE:
            raise ValueError('Unknown manifest target')
        if name not in result:
            result.append(name)
    return result


def _sources_command(selection):
    entry_only = set(O2) - set(O1)
    if any(target in COLD_TARGETS or target in SMP_TARGETS or target in ARMINIT_TARGETS
           or target in entry_only for target in selection):
        return 'python3 diagnostic_sources.py --entry'
    if any(target == EARLY_XNU or target in O1 for target in selection):
        return 'python3 diagnostic_sources.py --xnu'
    return 'python3 diagnostic_sources.py'


def _cold_command(selection):
    names = {target[len('out/virt/'):-len('.elf')] for target in selection
             if target in COLD_TARGETS}
    if names & set(COLD_CONTEXT):
        return 'python3 xnu_cold.py --context'
    if names & set(COLD_QUEUE):
        return 'python3 xnu_cold.py --queue'
    if names & set(COLD_TIMER):
        return 'python3 xnu_cold.py --timer'
    if names & set(COLD_SAMPLES):
        return 'python3 xnu_cold.py --identify'
    if names & set(COLD_PLATFORM):
        return 'python3 xnu_cold.py --platform'
    return 'python3 xnu_cold.py'


def _early_command(selection):
    if EARLY_XNU in selection:
        return 'sh early/build.sh --xnu'
    if EARLY_UPSTREAM in selection:
        return 'sh early/build.sh --upstream'
    return 'sh early/build.sh'


def _commands(flags, selection):
    commands = []
    cold_context = False
    if 'sources' in flags:
        commands.append(_sources_command(selection))
    if 'cold' in flags:
        command = _cold_command(selection)
        cold_context = command.endswith('--context')
        commands.append(command)
    if 'smp' in flags and not cold_context:
        commands.append(SMP_COMMAND)
    if 'arminit' in flags:
        commands.append(ARMINIT_COMMAND)
    if 'early' in flags:
        commands.append(_early_command(selection))
    if 'efi' in flags:
        commands.append('sh build.sh')
    return commands


def _with_source_dependents(flags, selection):
    """Add every selected downstream stage that depends on a stale sources record."""
    if 'sources' in flags:
        for target in selection:
            stage = TARGET_STAGE[target]
            if stage in ('cold', 'smp', 'arminit'):
                flags.add(stage)
            elif stage == 'early' and target in (EARLY_UPSTREAM, EARLY_XNU):
                flags.add('early')
    return flags


def _valid_stage_outputs(stage, outputs):
    """Valid outputs of this stage, used when pending options cannot be read."""
    try:
        items = list(outputs)
    except TypeError:
        return []
    result = []
    for item in items:
        name = item.as_posix() if isinstance(item, Path) else item
        if isinstance(name, str) and _valid_path(name) and TARGET_STAGE.get(name) == stage:
            result.append(name)
    return result


def _sorted_problems(problems, root):
    """Apply the single display check and order every diagnostic problem line."""
    cleaned = set()
    for item in problems:
        stage, path, reason = item
        stage_text = stage if stage in STAGE_ORDER else 'sources'
        if _display_path(path, root) and _displayable(reason, root):
            cleaned.add((stage_text, path, reason))
        else:
            cleaned.add((stage_text, _record_rel(stage_text), 'invalid value inputs'))
    return sorted(cleaned, key=lambda item: (STAGE_ORDER[item[0]], item[1], item[2]))


def _check_sources(selection, session, problems, needed_outputs):
    """Validate the sources record for the requested targets.

    Returns a dict describing whether sources outputs are usable and which
    needed output paths are stale.
    """
    state = {'usable': False, 'record': None, 'output_bad': set(), 'inputs_stale': False,
             'capability': False}
    record = _load_record('sources', session, problems)
    if record is None:
        return state
    state['record'] = record
    state['usable'] = True
    options = record['options']
    for target in selection:
        flag = _required_flag(target)
        if flag is None:
            continue
        if not _satisfies(options, flag):
            problems.append((TARGET_STAGE[target], target,
                             'requires %s (found %s)' % (flag, _found_flag(options))))
            state['capability'] = True
    for rel in sorted(record['inputs']):
        digest = _disk_hash('sources', rel, session, problems)
        if digest is None:
            state['inputs_stale'] = True
        elif digest != record['inputs'][rel]:
            problems.append(('sources', rel, 'changed (recorded %s, found %s)' %
                             (_short(record['inputs'][rel]), _short(digest))))
            state['inputs_stale'] = True
    for rel in sorted(needed_outputs):
        if rel not in record['outputs']:
            continue
        digest = _disk_hash('sources', rel, session, problems)
        if digest is None:
            state['output_bad'].add(rel)
        elif digest != record['outputs'][rel]:
            problems.append(('sources', rel, 'changed (recorded %s, found %s)' %
                             (_short(record['outputs'][rel]), _short(digest))))
            state['output_bad'].add(rel)
    return state


def require(targets):
    """Check every target and its recursive dependencies without writing."""
    root = ROOT
    selection = _selection(targets)
    if not selection:
        return {}
    problems = []
    flags = set()
    session = _Scan(root)
    by_stage = {stage: [t for t in selection if TARGET_STAGE[t] == stage]
                for stage in STAGES}
    deps = {target: session.dependencies(target) for target in selection}
    source_needed = set()
    for target in selection:
        for path in deps[target]:
            if TARGET_STAGE.get(path) == 'sources':
                source_needed.add(path)
    source_needed.update(by_stage['sources'])
    sources_required = bool(by_stage['sources'] or source_needed)
    state = {'usable': False, 'output_bad': set(), 'inputs_stale': False, 'capability': False}
    if sources_required:
        state = _check_sources(selection, session, problems, sorted(source_needed))
    for stage in STAGES:
        if stage == 'sources':
            continue
        targets = by_stage[stage]
        if not targets:
            continue
        record = _load_record(stage, session, problems)
        stage_deps = {path for target in targets for path in deps[target]}
        source_deps = sorted(path for path in stage_deps
                             if TARGET_STAGE.get(path) == 'sources')
        if record is None:
            if sources_required and (
                    not state['usable'] or state['inputs_stale'] or
                    any(path in state['output_bad'] for path in source_deps)):
                for path in source_deps:
                    problems.append((stage, path, 'depends on stale sources'))
            continue
        _stage_capability(stage, record['options'], targets, problems)
        for target in targets:
            if target not in record['outputs']:
                continue
            digest = _disk_hash(stage, target, session, problems)
            if digest is not None and digest != record['outputs'][target]:
                problems.append((stage, target, 'changed (recorded %s, found %s)' %
                                 (_short(record['outputs'][target]), _short(digest))))
        for path in sorted(stage_deps & set(record['inputs'])):
            digest = _disk_hash(stage, path, session, problems)
            if digest is not None and digest != record['inputs'][path]:
                problems.append((stage, path, 'changed (recorded %s, found %s)' %
                                 (_short(record['inputs'][path]), _short(digest))))
        if sources_required:
            for path in source_deps:
                if state['usable'] and not state['inputs_stale'] and \
                        path not in state['output_bad']:
                    continue
                if not any(item[0] == stage and item[1] == path for item in problems):
                    problems.append((stage, path, 'depends on stale sources'))
    if not problems:
        return {target: root / target for target in selection}
    for stage, _path, _reason in problems:
        flags.add(stage)
    if sources_required and state['capability']:
        flags.add('sources')
    flags = _with_source_dependents(flags, selection)
    ordered = _sorted_problems(problems, root)
    raise StaleBuild(RUN_HEADER, ordered, _commands(flags, selection))


def _check_producer(selection, session, problems):
    """Check only the upstream sources record for a stage that is about to build."""
    if not selection:
        return set()
    needed = set()
    for target in selection:
        for path in session.dependencies(target):
            if TARGET_STAGE.get(path) == 'sources':
                needed.add(path)
    if not needed:
        return set()
    state = _check_sources(selection, session, problems, sorted(needed))
    fallback = not state['usable'] or state['inputs_stale']
    flags = set()
    if not state['usable'] or state['inputs_stale'] or state['output_bad'] or state['capability']:
        flags.add('sources')
    stage = TARGET_STAGE[selection[0]]
    for path in sorted(needed):
        if not fallback and path not in state['output_bad']:
            continue
        if not any(item[0] == stage and item[1] == path for item in problems):
            problems.append((stage, path, 'depends on stale sources'))
            flags.add(stage)
    for item in problems:
        flags.add(item[0])
    return flags


def begin(stage, options):
    """Invalidate the stage record, verify upstream products and snapshot inputs."""
    _check_stage(stage)
    root = ROOT
    session = _Scan(root)
    normalized = normalize_options(stage, options, promote=True)
    manifest_dir = root / MANIFEST_DIR
    record_rel = _record_rel(stage)
    selection = expected_outputs(stage, normalized)
    problems = []
    try:
        manifest_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        problems.append((stage, record_rel, 'unreadable'))
    else:
        for name in (stage + '.json', stage + '.pending.json'):
            try:
                (manifest_dir / name).unlink()
            except FileNotFoundError:
                pass
            except OSError:
                problems.append((stage, record_rel, 'unreadable'))
    for rel, reason in session.scan_problems(stage):
        problems.append((stage, rel, reason))
    flags = _check_producer(selection, session, problems)
    inputs = {}
    for rel in expected_inputs(stage, normalized, root, session):
        digest = _disk_hash(stage, rel, session, problems)
        if digest is not None:
            inputs[rel] = digest
    if not all(_valid_path(rel) for rel in inputs):
        problems.append((stage, record_rel, 'invalid value inputs'))
    if problems:
        for item in problems:
            flags.add(item[0])
        flags = _with_source_dependents(flags, selection)
        raise StaleBuild(BUILD_HEADER, _sorted_problems(problems, root),
                         _commands(flags, selection))
    pending = {'schema_version': SCHEMA_VERSION, 'stage': stage, 'options': normalized,
               'inputs': dict(sorted(inputs.items()))}
    try:
        _write_json(manifest_dir / (stage + '.pending.json'), pending)
    except OSError:
        raise StaleBuild(BUILD_HEADER,
                         _sorted_problems([(stage, record_rel, 'unreadable')], root),
                         _commands(flags | {stage}, selection))
    return normalized


def _write_json(path, data):
    directory = path.parent
    handle = tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=directory,
                                         prefix='.' + path.name + '.', delete=False)
    try:
        with handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write('\n')
        os.replace(handle.name, path)
    except BaseException:
        try:
            os.unlink(handle.name)
        except OSError:
            pass
        raise


def finish(stage, outputs):
    """Publish the stage record after verifying stable inputs and exact outputs."""
    _check_stage(stage)
    root = ROOT
    session = _Scan(root)
    manifest_dir = root / MANIFEST_DIR
    record_rel = _record_rel(stage)
    pending_path = manifest_dir / (stage + '.pending.json')
    problems = []
    flags = {stage}
    for rel, reason in session.scan_problems(stage):
        problems.append((stage, rel, reason))
    data = _load_json(pending_path, problems, stage, record_rel)
    options = None
    if data is not None:
        if not _check_common_fields(stage, record_rel, data, PENDING_KEYS, problems):
            data = None
    if data is not None:
        options = _validated_options(stage, record_rel, data['options'], problems)
        if options is None:
            data = None
    if data is not None:
        pending_inputs = data['inputs']
        if not _check_mapping(stage, record_rel, 'inputs', pending_inputs, problems):
            data = None
    if data is not None:
        current = expected_inputs(stage, options, root, session)
        current_set = set(current)
        pending_set = set(pending_inputs)
        for rel in sorted(current_set | pending_set):
            if rel in current_set:
                status, digest = session.digest(rel)
                if status == 'missing':
                    problems.append((stage, rel, 'missing'))
                    continue
                if status == 'unreadable':
                    problems.append((stage, rel, 'unreadable'))
                    continue
                if rel in pending_set:
                    if digest != pending_inputs[rel]:
                        problems.append((stage, rel, 'changed during build (recorded %s, found %s)' %
                                         (_short(pending_inputs[rel]), _short(digest))))
                else:
                    problems.append((stage, rel, 'changed during build (recorded missing, found %s)' %
                                     _short(digest)))
            elif rel in pending_set:
                problems.append((stage, rel, 'changed during build (recorded %s, found missing)' %
                                 _short(pending_inputs[rel])))
        provided = []
        seen = set()
        invalid = False
        for item in outputs:
            name = item.as_posix() if isinstance(item, Path) else item
            if not _valid_path(name) or name in seen:
                invalid = True
            else:
                seen.add(name)
                provided.append(name)
        if invalid:
            problems.append((stage, record_rel, 'invalid value outputs'))
        want = set(expected_outputs(stage, options))
        got = set(provided)
        if want - got:
            problems.append((stage, record_rel, 'missing key outputs'))
        if got - want:
            problems.append((stage, record_rel, 'unexpected key outputs'))
        recorded = {}
        for rel in sorted(want & got):
            digest = _disk_hash(stage, rel, session, problems)
            if digest is not None:
                recorded[rel] = digest
    # Without readable staged options the selection comes from the valid outputs
    # of this stage; upstream dependencies of that selection are still checked.
    selection = expected_outputs(stage, options) if options is not None else \
        _valid_stage_outputs(stage, outputs)
    flags |= _check_producer(selection, session, problems)
    record = {'schema_version': SCHEMA_VERSION, 'stage': stage, 'options': options,
              'inputs': dict(sorted(pending_inputs.items())) if data is not None else {},
              'outputs': dict(sorted(recorded.items())) if data is not None else {}}
    if data is not None:
        for field in ('inputs', 'outputs'):
            if not all(_valid_path(key) for key in record[field]):
                problems.append((stage, record_rel, 'invalid value ' + field))
    if not problems:
        try:
            pending_path.unlink()
        except FileNotFoundError:
            problems.append((stage, record_rel, 'missing'))
        except OSError:
            problems.append((stage, record_rel, 'unreadable'))
    if not problems:
        try:
            _write_json(manifest_dir / (stage + '.json'), record)
        except OSError:
            problems.append((stage, record_rel, 'unreadable'))
    if problems:
        try:
            pending_path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            problems.append((stage, record_rel, 'unreadable'))
        for item in problems:
            flags.add(item[0])
        flags = _with_source_dependents(flags, selection)
        raise StaleBuild(BUILD_HEADER, _sorted_problems(problems, root),
                         _commands(flags, selection))
    for rel in sorted(recorded):
        print('manifest %s %s %s %s' % (stage, _kind(stage, rel), rel, recorded[rel]))


def _cli_options(stage, args):
    _check_stage(stage)
    if stage == 'sources':
        options = {'entry': False, 'source': 'vendored', 'xnu': False}
        for item in args:
            if item == '--entry':
                options['entry'] = True
            elif item == '--xnu':
                options['xnu'] = True
            elif item == '--archive':
                options['source'] = 'archive'
            elif item == '--vendored':
                options['source'] = 'vendored'
            else:
                raise ValueError('Unknown option ' + _token(item))
        return options
    if stage == 'cold':
        options = {name: False for name in OPTION_KEYS['cold']}
        for item in args:
            name = item[2:] if item.startswith('--') else ''
            if name not in options:
                raise ValueError('Unknown option ' + _token(item))
            options[name] = True
        return options
    if stage == 'early':
        if not args:
            return {'mode': 'none'}
        if len(args) == 1 and args[0] in ('--upstream', '--xnu'):
            return {'mode': args[0][2:]}
        raise ValueError('Invalid early options')
    if args:
        raise ValueError('Unexpected option ' + _token(args[0]))
    return {}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if len(argv) < 2 or argv[0] not in ('begin', 'finish'):
        print('usage: build_manifest.py begin <stage> [options] | finish <stage> <output>...',
              file=sys.stderr)
        return 2
    command, stage, rest = argv[0], argv[1], argv[2:]
    try:
        _check_stage(stage)
        if command == 'begin':
            begin(stage, _cli_options(stage, rest))
        else:
            finish(stage, rest)
    except StaleBuild as exc:
        print(exc, file=sys.stderr)
        return 1
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
