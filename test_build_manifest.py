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
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parent
MANIFEST_SOURCE = REPO / 'build_manifest.py'

EARLY_NAMES = (
    'build.sh chain_ipc.c chain_wait.c cold.S contention.c context.S context.c deadline.c '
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
        for name in Q_MODULES + HOST_ONLY:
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
        outputs = self.bm.expected_outputs(stage, options)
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
        sources = sources or {'entry': True, 'source': 'vendored', 'xnu': False}
        cold = cold or {'context': True}
        early = early or {'mode': 'xnu'}
        built = {}
        options = self.bm.normalize_options('sources', sources, promote=True)
        self.begin('sources', options)
        outputs = self.fill_outputs('sources', options)
        built['sources'] = (options, outputs, self.finish('sources', outputs))
        options = self.bm.normalize_options('cold', cold, promote=True)
        self.begin('cold', options)
        outputs = self.fill_outputs('cold', options)
        built['cold'] = (options, outputs, self.finish('cold', outputs))
        self.begin('smp', {})
        outputs = self.fill_outputs('smp', {})
        built['smp'] = ({}, outputs, self.finish('smp', outputs))
        options = self.bm.normalize_options('early', early, promote=True)
        self.begin('early', options)
        outputs = self.fill_outputs('early', options)
        built['early'] = (options, outputs, self.finish('early', outputs))
        self.begin('efi', {})
        outputs = self.fill_outputs('efi', {})
        built['efi'] = ({}, outputs, self.finish('efi', outputs))
        return built

    def all_targets(self, built):
        targets = []
        for stage in self.bm.STAGES:
            targets.extend(built[stage][1])
        return targets

    def catch(self, targets):
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.require(targets)
        return caught.exception

    def assert_rejected(self, targets, lines, commands):
        exc = self.catch(targets)
        message = str(exc)
        self.assertTrue(message.startswith(self.bm.RUN_HEADER + '\n'), message)
        found = problem_lines(exc)
        for line in lines:
            self.assertIn(line, found)
        self.assertEqual(command_lines(exc), list(commands))
        self.assertEqual(len(found), len(set(found)))
        return exc


class ManifestInterface(ManifestTestCase):
    def test_require_is_read_only_and_path_free(self):
        built = self.build_all()
        targets = self.all_targets(built)
        self.assertEqual(len(targets), 177)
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
        for stage in self.bm.STAGES:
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
        self.assertEqual(len(mapping), 177)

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
        root = self.bm.ROOT
        repo_files = {path.stem for path in root.glob('*.py')
                      if not path.stem.startswith('test_')}
        self.assertTrue(set(self.bm.EXCLUDED_MODULES) <= repo_files)
        self.assertEqual(set(self.bm.Q_MODULES), repo_files - set(self.bm.EXCLUDED_MODULES))
        self.assertEqual(set(self.bm.P_MODULES), set(self.bm.Q_MODULES) -
                         {'build_board', 'core_topology', 'diagnostic_sources', 'upstream_check',
                          'verify_rev07c'})
        closures = {name: ast_closure(root, name) for name in
                    ('upstream_check', 'xnu_cold', 'xnu_smp')}
        excluded = set(self.bm.EXCLUDED_MODULES)
        self.assertEqual(closures['upstream_check'] - excluded, set(self.bm.Q_MODULES))
        self.assertEqual(closures['xnu_cold'] - excluded, set(self.bm.P_MODULES))
        self.assertEqual(closures['xnu_smp'] - excluded, set(self.bm.P_MODULES))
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
        for path in (root / 'early').rglob('*'):
            if path.is_dir() or path.suffix == '.pyc':
                continue
            self.assertIn(path.suffix, self.bm.EARLY_SUFFIXES, path.name)
        self.assertEqual(sorted(path.split('/', 1)[1] for path in self.bm.early_files(root)),
                         sorted(EARLY_NAMES))
        self.assertEqual(len(EARLY_NAMES), 95)

    def test_dynamic_early_and_optional_inputs(self):
        root = self.root
        self.touch('early/extra.cc', b'ignored suffix')
        built = self.build_all()
        record = self.read_record('sources')
        self.assertNotIn('early/extra.cc', record['inputs'])
        self.assertTrue(self.bm.require(['out/integration/mock.adt']))
        # Adding an optional input invalidates records written before it existed.
        self.touch('feeds.toml', b'optional feed')
        exc = self.catch(['out/integration/mock.adt'])
        self.assertIn('sources: out/manifest/sources.json missing key inputs', problem_lines(exc))
        # A record built with the optional file includes it and rejects its removal.
        self.build_all()
        self.assertIn('feeds.toml', self.read_record('sources')['inputs'])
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
        # Adding or removing an early/ source changes the expected key set.
        self.touch('early/new_source.c', b'new source')
        exc = self.catch(['out/integration/mock.adt'])
        self.assertIn('sources: out/manifest/sources.json missing key inputs', problem_lines(exc))
        self.build_all()
        self.assertIn('early/new_source.c', self.read_record('sources')['inputs'])
        (root / 'early/new_source.c').unlink()
        exc = self.catch(['out/integration/mock.adt'])
        self.assertIn('sources: out/manifest/sources.json unexpected key inputs',
                      problem_lines(exc))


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
        self.assertEqual(len(bm.O1), 11)
        self.assertEqual(len(bm.O2), 40)
        self.assertEqual(len(bm.O2_ELF), 16)
        self.assertEqual(set(bm.O1) - set(bm.O2), set())
        self.assertEqual(len(bm.expected_outputs('sources', {'entry': False, 'source': 'x',
                                                            'xnu': False})), 1)
        self.assertEqual(len(bm.expected_outputs('sources', {'entry': False, 'source': 'x',
                                                            'xnu': True})), 12)
        self.assertEqual(len(bm.expected_outputs('sources', {'entry': True, 'source': 'x',
                                                            'xnu': False})), 41)
        counts = {(): 2, ('platform',): 4, ('identify',): 10, ('timer',): 12, ('queue',): 15,
                  ('context',): 98}
        for flags, total in counts.items():
            options = bm.normalize_options('cold', {name: True for name in flags}, promote=True)
            self.assertEqual(len(bm.expected_outputs('cold', options)), total)
        self.assertEqual(len(bm.expected_outputs('smp', {})), 27)
        self.assertEqual(len(bm.expected_outputs('early', {'mode': 'none'})), 8)
        self.assertEqual(len(bm.expected_outputs('early', {'mode': 'upstream'})), 9)
        self.assertEqual(len(bm.expected_outputs('early', {'mode': 'xnu'})), 10)
        self.assertEqual(bm.expected_outputs('efi', {}), ['out/c2q.efi'])

    def test_kinds_and_manifest_line_counts(self):
        built = self.build_all()
        texts = {stage: built[stage][2].splitlines() for stage in self.bm.STAGES}
        everything = [line for stage in self.bm.STAGES for line in texts[stage]]
        self.assertEqual(len(everything), 177)
        kinds = {}
        for line in everything:
            match = re.fullmatch(r'manifest (\w+) (\S+) (\S+) ([0-9a-f]{64})', line)
            self.assertIsNotNone(match, line)
            self.assertNotIn(' OK', line)
            stage, kind, rel, sha = match.groups()
            self.assertEqual(rel, rel.strip())
            self.assertEqual(sha, file_digest(self.path(rel)))
            self.assertEqual(stage, self.bm.TARGET_STAGE[rel])
            kinds[kind] = kinds.get(kind, 0) + 1
        self.assertEqual(kinds, {'adt': 1, 'object': 40, 'image-adt': 100, 'image': 36})
        self.assertEqual(len(texts['sources']), 41)
        self.assertEqual(len(texts['cold']), 98)
        self.assertEqual(len(texts['smp']), 27)
        self.assertEqual(len(texts['early']), 10)
        self.assertEqual(len(texts['efi']), 1)
        self.assertEqual(sorted(texts['sources']), texts['sources'])

    def test_key_set_mismatches_are_rejected(self):
        built = self.build_all()
        original = {stage: self.record_path(stage).read_text() for stage in self.bm.STAGES}

        def restore():
            for stage, text in original.items():
                self.record_path(stage).write_text(text)

        record = json.loads(original['sources'])
        del record['outputs']['out/xnu-objects/assym.s']
        self.write_record('sources', record)
        exc = self.catch(['out/integration/mock.adt'])
        self.assertIn('sources: out/manifest/sources.json missing key outputs', problem_lines(exc))
        restore()
        for name in self.bm.O2_ELF:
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
        record = json.loads(original['efi'])
        record['inputs']['configs/extra.config'] = '0' * 64
        self.write_record('efi', record)
        exc = self.catch(['out/c2q.efi'])
        self.assertIn('efi: out/manifest/efi.json unexpected key inputs', problem_lines(exc))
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
                self.assertTrue(str(exc).startswith(self.bm.RUN_HEADER))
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
            self.assertEqual(len(self.bm.require(targets)), 177)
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
            'early: out/integration/mock.adt changed (recorded %s, found %s)' % (old, new),
        ])
        self.assertEqual(command_lines(exc), [
            'python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py --context',
            'sh early/build.sh --xnu'])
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
            'early: out/integration/mock.adt changed (recorded %s, found %s)' % (old_digest,
                                                                               new_digest),
        ])
        self.assertEqual(command_lines(exc), [
            'python3 xnu_cold.py --context', 'sh early/build.sh --xnu'])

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
            normalized = self.bm.normalize_options(stage, options, promote=True)
            outputs = self.bm.expected_outputs(stage, normalized)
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
        self.assertEqual(stages, sorted(stages, key=self.bm.STAGE_ORDER.get))
        self.assertEqual(lines, sorted(lines, key=lambda line: (
            self.bm.STAGE_ORDER[line.split(':', 1)[0]],
            line.split(': ', 1)[1].rsplit(' ', 2)[0])))
        self.assertIn('sources: out/integration/mock.adt changed', ' '.join(lines))
        self.assertIn('cold: out/virt/irqrun.elf missing', lines)
        self.assertIn('smp: out/virt/smp2.elf missing', lines)
        self.assertIn('efi: out/c2q.efi missing', lines)
        self.assertIn('early: out/integration/mock.adt changed', ' '.join(lines))
        self.assertEqual(command_lines(exc), [
            'python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py --context',
            'sh early/build.sh --xnu', 'sh build.sh'])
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
        options = self.bm.normalize_options('sources', {'entry': True, 'source': 'vendored',
                                                        'xnu': False}, promote=True)
        outputs = self.bm.expected_outputs('sources', options)
        old_adt = self.read_record('cold')['inputs']['out/integration/mock.adt'][:12]
        self.finish('sources', outputs)
        exc = self.catch(targets)
        self.assertEqual(problem_lines(exc), [
            'cold: out/integration/mock.adt changed (recorded %s, found %s)' %
            (old_adt, file_digest(self.path('out/integration/mock.adt'))[:12])])
        self.assertEqual(command_lines(exc), ['python3 xnu_cold.py'])
        self.begin('cold', {'context': True})
        options = self.bm.normalize_options('cold', {'context': True}, promote=True)
        outputs = self.bm.expected_outputs('cold', options)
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
        options = self.bm.normalize_options('cold', {'context': True}, promote=True)
        outputs = self.fill_outputs('cold', options)
        self.finish('cold', outputs)
        self.assertTrue(self.bm.require(['out/virt/cold.elf']))

    def test_finish_rejects_bad_output_lists(self):
        self.begin('efi', {})
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.bm.finish('efi', ['out/c2q.efi'])
        self.assertTrue(str(caught.exception).startswith(self.bm.BUILD_HEADER))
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

    def test_begin_rejects_missing_inputs(self):
        (self.root / 'probe.zig').unlink()
        with self.assertRaises(self.bm.StaleBuild) as caught:
            self.begin('efi', {})
        self.assertTrue(str(caught.exception).startswith(self.bm.BUILD_HEADER))
        self.assertIn('efi: probe.zig missing', problem_lines(caught.exception))
        self.assertEqual(command_lines(caught.exception), ['sh build.sh'])
        self.assertFalse((self.root / 'out/manifest/efi.pending.json').exists())

    def test_cli_begin_finish_and_rejections(self):
        env = dict(os.environ)
        script = str(self.root / 'build_manifest.py')
        result = subprocess.run([sys.executable, script, 'finish', 'sources',
                                 'out/integration/mock.adt'], cwd=self.root, env=env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count(self.bm.BUILD_HEADER), 1)
        self.assertNotIn('Traceback', result.stderr)
        self.assertIn('sources: out/manifest/sources.json missing', result.stderr)
        self.assertIn('  python3 diagnostic_sources.py\n', result.stderr)
        self.assertEqual(result.stdout, '')
        (self.root / 'probe.zig').unlink()
        result = subprocess.run([sys.executable, script, 'begin', 'efi'], cwd=self.root, env=env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count(self.bm.BUILD_HEADER), 1)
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


BRK = (0xd4200000 | (0xc2 << 5)).to_bytes(4, 'little')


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
        'early': early or {'mode': 'xnu'},
        'efi': {},
    }
    built = {}
    for stage in bm.STAGES:
        bm.begin(stage, defaults[stage])
        options = bm.normalize_options(stage, defaults[stage], promote=True)
        outputs = bm.expected_outputs(stage, options)
        for rel in outputs:
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(fake_content(rel))
        with contextlib.redirect_stdout(io.StringIO()):
            bm.finish(stage, outputs)
        built[stage] = (options, outputs)
    return bm, built


def complete_targets(bm):
    targets = []
    targets.extend(bm.expected_outputs('sources', bm.normalize_options(
        'sources', {'entry': True, 'source': 'vendored', 'xnu': False}, promote=True)))
    targets.extend(bm.expected_outputs('cold', bm.normalize_options(
        'cold', {'context': True}, promote=True)))
    targets.extend(bm.expected_outputs('smp', {}))
    targets.extend(bm.expected_outputs('early', {'mode': 'xnu'}))
    targets.extend(bm.expected_outputs('efi', {}))
    return targets


def check_real_records(bm, environ):
    """Require the five complete build records; strict only in GitHub Actions."""
    targets = complete_targets(bm)
    try:
        bm.require(targets)
    except bm.StaleBuild as exc:
        stages = sorted({item[0] for item in exc.problems}, key=bm.STAGE_ORDER.get)
        label = ', '.join(stages) if stages else 'unknown'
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
    for stage in bm.STAGES:
        record = json.loads((Path(root) / 'out/manifest' / (stage + '.json')).read_text())
        files.update(record['inputs'])
        files.update(record['outputs'])
    return sorted(files)


def run_copy_suite(case, root, bm):
    """Repeat the four negatives and recovery on temporary copies of real files."""
    root = Path(root).resolve()
    targets = complete_targets(bm)
    files = record_files(bm, root)
    original = hash_tree(root, files)
    originals_text = {stage: (root / 'out/manifest' / (stage + '.json')).read_text()
                      for stage in bm.STAGES}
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
    copy_bm = load_manifest(copy_root)
    case.assertEqual(set(copy_bm.require(targets)), set(targets))
    # Negative 1: replaced ADT.
    adt = copy_root / copy_bm.ADT
    saved = adt.read_bytes()
    adt.write_bytes(b'replaced adt')
    with case.assertRaises(copy_bm.StaleBuild) as caught:
        copy_bm.require(targets)
    lines = problem_lines(caught.exception)
    for stage in ('sources', 'cold', 'early'):
        case.assertTrue(any(line.startswith(stage + ': ' + copy_bm.ADT + ' changed (recorded ')
                            for line in lines), lines)
    case.assertEqual(command_lines(caught.exception), [
        'python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py --context',
        'sh early/build.sh --xnu'])
    case.assertEqual(set(copy_bm.require(['out/virt/smp2.elf'])), {'out/virt/smp2.elf'})
    case.assertEqual(len(copy_bm.require(copy_bm.EARLY_NORMAL_BINS)), 8)
    case.assertEqual(set(copy_bm.require(['out/c2q.efi'])), {'out/c2q.efi'})
    adt.write_bytes(saved)
    # Negative 2: deleted selected ELF, unselected ELF tolerated.
    for rel, command in (('out/virt/ctxrcvearly.elf', 'python3 xnu_cold.py --context'),
                         ('out/virt/irqrun.elf', 'python3 xnu_cold.py --queue'),
                         ('out/virt/smp2.elf', 'python3 -c "import xnu_smp; xnu_smp.build()"')):
        with case.subTest(rel=rel):
            path = copy_root / rel
            saved = path.read_bytes()
            path.unlink()
            exc = catch_stale(copy_bm, [rel])
            case.assertEqual(problem_lines(exc), ['%s: %s missing' %
                                                  (copy_bm.TARGET_STAGE[rel], rel)])
            case.assertEqual(command_lines(exc), [command])
            path.write_bytes(saved)
    other = copy_root / 'out/virt/ctxurgentirq.elf'
    saved_other = other.read_bytes()
    other.unlink()
    case.assertEqual(set(copy_bm.require(['out/virt/cold.elf'])), {'out/virt/cold.elf'})
    other.write_bytes(saved_other)
    # Negative 3: cross-configuration object.
    obj = copy_root / 'out/xnu-objects/start.o'
    saved_obj = obj.read_bytes()
    obj.write_bytes(b'other configuration object')
    exc = catch_stale(copy_bm, ['out/virt/cold.elf'])
    lines = problem_lines(exc)
    case.assertEqual(len(lines), 2, lines)
    case.assertTrue(all('out/xnu-objects/start.o changed (recorded ' in line for line in lines))
    case.assertEqual(command_lines(exc),
                     ['python3 diagnostic_sources.py --entry', 'python3 xnu_cold.py'])
    case.assertEqual(set(copy_bm.require(['out/virt/xnu.bin'])), {'out/virt/xnu.bin'})
    case.assertEqual(len(copy_bm.require(copy_bm.EARLY_NORMAL_BINS)), 8)
    case.assertEqual(set(copy_bm.require(['out/c2q.efi'])), {'out/c2q.efi'})
    obj.write_bytes(saved_obj)
    # Negative 4: tampered record digest and changed specification file.
    sources_path = copy_root / 'out/manifest/sources.json'
    saved_sources = sources_path.read_text()
    record = json.loads(saved_sources)
    record['inputs']['board.toml'] = '0' * 64
    sources_path.write_text(json.dumps(record))
    exc = catch_stale(copy_bm, [copy_bm.ADT])
    case.assertEqual(problem_lines(exc), [
        'sources: board.toml changed (recorded %s, found %s)' %
        ('0' * 12, file_digest(copy_root / 'board.toml')[:12])])
    case.assertEqual(command_lines(exc), ['python3 diagnostic_sources.py'])
    sources_path.write_text(saved_sources)
    spec = copy_root / 'diagnostic-sources.json'
    saved_spec = spec.read_bytes()
    spec.write_bytes(saved_spec + b'\n')
    exc = catch_stale(copy_bm, [copy_bm.ADT])
    case.assertEqual(problem_lines(exc), [
        'sources: diagnostic-sources.json changed (recorded %s, found %s)' %
        (digest(saved_spec)[:12], digest(saved_spec + b'\n')[:12])])
    spec.write_bytes(saved_spec)
    case.assertEqual(set(copy_bm.require(targets)), set(targets))
    # Recovery: clean copy, then republish the stages in the printed order.
    recover = Path(tempfile.mkdtemp(prefix='bm-recover-')).resolve()
    case.addCleanup(shutil.rmtree, recover, True)
    for rel in files:
        target = recover / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / rel, target)
    shutil.copyfile(MANIFEST_SOURCE, recover / 'build_manifest.py')
    (recover / 'out/manifest').mkdir(parents=True, exist_ok=True)
    for stage, text in originals_text.items():
        (recover / 'out/manifest' / (stage + '.json')).write_text(text)
    recover_bm = load_manifest(recover)
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        for stage in ('sources', 'cold', 'early'):
            options = json.loads(originals_text[stage])['options']
            recover_bm.begin(stage, options)
            outputs = recover_bm.expected_outputs(stage, options)
            recover_bm.finish(stage, outputs)
    lines = printed.getvalue().splitlines()
    case.assertEqual(len(lines), 41 + 98 + 10)
    case.assertTrue(all(line.startswith('manifest ') for line in lines))
    case.assertEqual(set(recover_bm.require(targets)), set(targets))
    case.assertEqual(hash_tree(root, files), original)
    for stage, text in originals_text.items():
        case.assertEqual((root / 'out/manifest' / (stage + '.json')).read_text(), text)


class ManifestRealRecords(ManifestTestCase):
    def test_environment_branch_rejects_incomplete_and_skips_elsewhere(self):
        with self.assertRaises(AssertionError) as caught:
            check_real_records(self.bm, {'GITHUB_ACTIONS': 'true'})
        message = str(caught.exception)
        self.assertTrue(message.startswith('complete build records required: '))
        for stage in self.bm.STAGES:
            self.assertIn(stage, message)
        for environ in ({}, {'GITHUB_ACTIONS': 'True'}, {'GITHUB_ACTIONS': '1'},
                        {'GITHUB_ACTIONS': 'false'}, {'GITHUB_ACTIONS': 'true '}):
            with self.subTest(environ=environ):
                with self.assertRaises(unittest.SkipTest) as skipped:
                    check_real_records(self.bm, environ)
                for stage in self.bm.STAGES:
                    self.assertIn(stage, str(skipped.exception))

    def test_environment_branch_narrow_and_stale_stages(self):
        bm, built = make_records(self.root)
        self.assertEqual(len(check_real_records(bm, {})), 177)
        self.assertEqual(len(check_real_records(bm, {'GITHUB_ACTIONS': 'true'})), 177)
        bm.begin('sources', {'entry': False, 'source': 'vendored', 'xnu': True})
        options = bm.normalize_options('sources', {'entry': False, 'source': 'vendored',
                                                   'xnu': True}, promote=True)
        with contextlib.redirect_stdout(io.StringIO()):
            bm.finish('sources', bm.expected_outputs('sources', options))
        with self.assertRaises(AssertionError) as caught:
            check_real_records(bm, {'GITHUB_ACTIONS': 'true'})
        self.assertIn('cold', str(caught.exception))
        self.assertIn('smp', str(caught.exception))
        self.assertNotIn('efi', str(caught.exception))
        with self.assertRaises(unittest.SkipTest) as skipped:
            check_real_records(bm, {})
        self.assertIn('cold', str(skipped.exception))
        (self.root / 'out/integration/mock.adt').write_bytes(b'corrupted adt')
        with self.assertRaises(AssertionError) as caught:
            check_real_records(bm, {'GITHUB_ACTIONS': 'true'})
        for stage in ('sources', 'cold', 'early'):
            self.assertIn(stage, str(caught.exception))
        for environ in ({}, {'GITHUB_ACTIONS': 'True'}, {'GITHUB_ACTIONS': '1'}):
            with self.assertRaises(unittest.SkipTest) as skipped:
                check_real_records(bm, environ)
            for stage in ('sources', 'cold', 'early'):
                self.assertIn(stage, str(skipped.exception))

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


DENY_PROCESS = '''
calls = []
def deny(*args, **kwargs):
    calls.append(repr(args[:1]))
    raise AssertionError('external process started')
subprocess.run = deny
subprocess.check_output = deny
subprocess.Popen = deny
'''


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


def cli_driver(body, argv):
    code = library_driver(body, 'runpy.run_path(%r, run_name="__main__")' % argv[0])
    return code.replace('import contextlib', 'import contextlib, runpy', 1).replace(
        "os, subprocess, sys", "os, subprocess, sys")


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
        self.assertEqual(len(record['outputs']), 41)
        self.assertEqual(set(record['outputs']), set(complete_targets(load_manifest(root))[:41]))
        parser = ast.parse((REPO / 'xnu_objects.py').read_text())
        build = next(node for node in parser.body if isinstance(node, ast.FunctionDef)
                     and node.name == 'build')
        returns = [node for node in ast.walk(build) if isinstance(node, ast.Return)]
        self.assertTrue(returns)
        assigns = {target.id for node in ast.walk(build) if isinstance(node, ast.Assign)
                   for target in node.targets if isinstance(target, ast.Name)}
        self.assertIn('written', assigns)

    def _l1_fixture(self):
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
        (root / 'diagnostic-sources.json').write_text('[]\n')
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

    def _run_l1(self, mode, tamper):
        root = self._l1_fixture()
        env = dict(os.environ)
        env['PATH'] = str(root / 'bin') + os.pathsep + env.get('PATH', '')
        env['PYTHONPATH'] = str(root / 'shims')
        env['L1_ROOT'] = str(root)
        env['L1_TREE'] = str(root / 'fixture-tree')
        if tamper:
            env['L1_TAMPER'] = str(root / 'board.toml')
        if mode == 'direct':
            shutil.copytree(root / 'fixture-tree/UniXNU', root / 'out/upstream/UniXNU')
            shutil.copytree(root / 'fixture-tree/UniXNU-sm8250-common',
                            root / 'out/upstream/UniXNU-sm8250-common')
            command = [sys.executable, 'upstream_check.py', '--upstream',
                       'out/upstream/UniXNU', '--soc', 'out/upstream/UniXNU-sm8250-common',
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
                root, result, text = self._run_l1(mode, tamper=True)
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
                root, result, text = self._run_l1(mode, tamper=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIsNotNone(text)
                record = json.loads(text)
                self.assertEqual(record['options']['source'],
                                 'vendored' if mode == 'direct' else 'archive')
                self.assertTrue(record['options']['entry'])
                manifest_lines = [line for line in result.stdout.splitlines()
                                  if line.startswith('manifest ')]
                self.assertEqual(len(manifest_lines), 41)
                self.assertNotIn(str(root), result.stdout)
                module = load_manifest(root)
                self.assertEqual(set(module.require([module.ADT])), {module.ADT})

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
        cold_options = bm.normalize_options('cold', {'context': True}, promote=True)
        cold_outputs = bm.expected_outputs('cold', cold_options)
        smp_outputs = bm.expected_outputs('smp', {})
        # Scenario A: smp.finish rejects because an smp input changed mid-build.
        bm.begin('cold', cold_options)
        self.assertFalse((root / 'out/manifest/cold.json').exists())
        bm.begin('smp', {})
        self.assertFalse((root / 'out/manifest/smp.json').exists())
        smp_input = root / 'early/smp.S'
        smp_input.write_bytes(smp_input.read_bytes() + b'\n# changed\n')
        with self.assertRaises(bm.StaleBuild) as caught:
            bm.finish('smp', smp_outputs)
        self.assertTrue(str(caught.exception).startswith(bm.BUILD_HEADER))
        self.assertIn('smp: early/smp.S changed during build', str(caught.exception))
        self.assertEqual(command_lines(caught.exception),
                         ['python3 -c "import xnu_smp; xnu_smp.build()"'])
        self.assertFalse((root / 'out/manifest/smp.json').exists())
        self.assertFalse((root / 'out/manifest/cold.json').exists())
        # Scenario B: smp publishes, then cold.finish rejects; smp stays valid.
        fresh = self.make_copy()
        bm, built = make_records(fresh)
        bm.begin('cold', cold_options)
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
        copy_repository(root)
        if records:
            make_records(root)
        return root

    def test_batch_entries_reject_before_any_process(self):
        full_args = ['qemu_check.py', '--xnu', '--cold', '--platform', '--identify', '--timer',
                     '--queue', '--context', '--bios-dir', '/usr/share/seabios']
        smp_command = 'python3 -c "import xnu_smp; xnu_smp.build()"'
        # B1 first item corrupted.
        root = self.make_copy()
        (root / 'out/virt/smp2.elf').write_bytes(b'corrupted image')
        payload = run_driver(self, root, cli_entry_driver(full_args))
        self.assertEqual(payload['exit'], 1)
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertNotIn('Traceback', payload['stderr'])
        self.assertEqual(payload['stderr'].count('Stale build products. QEMU was not started.'), 1)
        self.assertNotIn('Build stopped', payload['stderr'])
        self.assertIn('smp: out/virt/smp2.elf changed (recorded ', payload['stderr'])
        self.assertIn('  ' + smp_command, payload['stderr'])
        # B1 last item missing.
        root = self.make_copy()
        (root / 'out/c2q.efi').unlink()
        payload = run_driver(self, root, cli_entry_driver(full_args))
        self.assertEqual(payload['exit'], 1)
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertIn('efi: out/c2q.efi missing', payload['stderr'])
        self.assertIn('  sh build.sh\n', payload['stderr'])
        self.assertNotIn(smp_command, payload['stderr'])
        # B1 both errors reported in stage order.
        (root / 'out/virt/smp2.elf').write_bytes(b'corrupted image')
        payload = run_driver(self, root, cli_entry_driver(full_args))
        stderr = payload['stderr']
        self.assertLess(stderr.index('smp: out/virt/smp2.elf changed'),
                        stderr.index('efi: out/c2q.efi missing'))
        self.assertLess(stderr.index('  ' + smp_command), stderr.index('  sh build.sh'))
        # B2 SMP run first item corrupted and last item missing.
        root = self.make_copy()
        (root / 'out/virt/smp2.elf').write_bytes(b'corrupted image')
        payload = run_driver(self, root, entry_driver(
            '', 'import xnu_smp\nxnu_smp.run()'))
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertEqual(payload['stderr'], '')
        self.assertTrue(payload['error'].startswith('StaleBuild: '))
        self.assertIn('smp: out/virt/smp2.elf changed (recorded ', payload['error'])
        self.assertIn('  ' + smp_command, payload['error'])
        (root / 'out/virt/smp2.elf').write_bytes(fake_content('out/virt/smp2.elf'))
        (root / 'out/virt/hotplug8.elf').unlink()
        payload = run_driver(self, root, entry_driver('', 'import xnu_smp\nxnu_smp.run()'))
        self.assertEqual(payload['calls'], [])
        self.assertIn('smp: out/virt/hotplug8.elf missing', payload['error'])
        self.assertIn('  ' + smp_command, payload['error'])
        payload = run_driver(self, root, cli_entry_driver(['xnu_smp.py']))
        self.assertEqual(payload['exit'], 1)
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertNotIn('Traceback', payload['stderr'])
        self.assertEqual(payload['stderr'].count('Stale build products. QEMU was not started.'), 1)
        self.assertIn('smp: out/virt/hotplug8.elf missing', payload['stderr'])
        # B3 trace_ipc batch first item corrupted and last item missing.
        root = self.make_copy()
        (root / 'out/virt/ctxrcvearly.elf').write_bytes(b'corrupted image')
        payload = run_driver(self, root, entry_driver(
            '', 'import trace_ipc\ntrace_ipc.run()'))
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertEqual(payload['stderr'], '')
        self.assertTrue(payload['error'].startswith('StaleBuild: '))
        self.assertIn('cold: out/virt/ctxrcvearly.elf changed (recorded ', payload['error'])
        self.assertIn('  python3 xnu_cold.py --context', payload['error'])
        (root / 'out/virt/ctxrcvearly.elf').write_bytes(fake_content('out/virt/ctxrcvearly.elf'))
        (root / 'out/virt/ctxurgentirq.elf').unlink()
        payload = run_driver(self, root, entry_driver(
            '', 'import trace_ipc\ntrace_ipc.run()'))
        self.assertEqual(payload['calls'], [])
        self.assertIn('cold: out/virt/ctxurgentirq.elf missing', payload['error'])
        payload = run_driver(self, root, cli_entry_driver(['trace_ipc.py']))
        self.assertEqual(payload['exit'], 1)
        self.assertEqual(payload['calls'], [])
        self.assertEqual(payload['stdout'], '')
        self.assertNotIn('Traceback', payload['stderr'])
        self.assertEqual(payload['stderr'].count('Stale build products. QEMU was not started.'), 1)
        self.assertIn('cold: out/virt/ctxurgentirq.elf missing', payload['stderr'])
        self.assertIn('  python3 xnu_cold.py --context\n', payload['stderr'])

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
        driver = '''
import contextlib, io, json, os, shutil, subprocess, sys
import qemu_check, xnu_smp, trace_ipc
out = io.StringIO()
result = {}
brk_offset = 0x10
serial = (b'FAULT slot=0004 esr=00000000f20000c2 offset=0000000000000010 '
          b'far_raw=0000000000000000\\nFAULT END\\n')
commands = []
class FakeChild:
    def __init__(self, cmd, **kwargs):
        commands.append([str(part) for part in cmd])
        r, w = os.pipe()
        os.write(w, serial)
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
        driver = '''
import contextlib, io, json, os, shutil, subprocess
import qemu_check, trace_ipc
serial_file = os.path.join(os.environ['DECOY'], 'serial')
serial = (b'FAULT slot=0004 esr=00000000f20000c2 offset=0000000000000010 '
          b'far_raw=0000000000000000\\nFAULT END\\n')
commands = []
class FakeChild:
    def __init__(self, cmd, **kwargs):
        commands.append([str(part) for part in cmd])
        r, w = os.pipe()
        os.write(w, serial)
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
        payload = run_driver(self, root, 'import contextlib\n' + driver, cwd=decoy,
                             env={'DECOY': str(decoy)})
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
        normal = list(bm.EARLY_NORMAL_BINS)
        smp = sorted(bm.SMP_TARGETS)
        cold = sorted(bm.COLD_TARGETS)
        self.assertEqual((len(normal), len(smp), len(cold)), (8, 27, 98))
        adt = root / bm.ADT
        saved = adt.read_bytes()
        adt.write_bytes(b'replaced adt')
        self.assertEqual(len(bm.require(normal)), 8)
        self.assertEqual(len(bm.require(smp)), 27)
        self.assertEqual(set(bm.require([bm.EFI])), {bm.EFI})
        for target in cold:
            with self.subTest(target=target):
                exc = catch_stale(bm, [target])
                self.assertTrue(any(line.startswith('cold: ' + bm.ADT + ' changed (recorded ')
                                    for line in problem_lines(exc)), problem_lines(exc))
        for target in (bm.EARLY_UPSTREAM, bm.EARLY_XNU):
            exc = catch_stale(bm, [target])
            self.assertTrue(any(line.startswith('early: ' + bm.ADT + ' changed (recorded ')
                                for line in problem_lines(exc)))
        adt.unlink()
        self.assertEqual(len(bm.require(normal)), 8)
        self.assertEqual(len(bm.require(smp)), 27)
        self.assertEqual(set(bm.require([bm.EFI])), {bm.EFI})
        for target in cold[:10] + cold[-5:]:
            with self.subTest(missing=target):
                exc = catch_stale(bm, [target])
                self.assertIn('cold: ' + bm.ADT + ' missing', problem_lines(exc))
        for target in (bm.EARLY_UPSTREAM, bm.EARLY_XNU):
            exc = catch_stale(bm, [target])
            self.assertIn('early: ' + bm.ADT + ' missing', problem_lines(exc))
        adt.write_bytes(saved)
        self.assertEqual(len(bm.require(cold)), 98)
        obj = root / 'out/xnu-objects/start.o'
        saved_obj = obj.read_bytes()
        obj.write_bytes(b'other configuration')
        self.assertEqual(set(bm.require([bm.EARLY_XNU])), {bm.EARLY_XNU})
        self.assertEqual(len(bm.require(normal)), 8)
        self.assertEqual(set(bm.require([bm.EFI])), {bm.EFI})
        self.assertEqual(set(bm.require([bm.EARLY_UPSTREAM])), {bm.EARLY_UPSTREAM})
        for target in ('out/virt/cold.elf', 'out/virt/smp2.elf'):
            with self.subTest(object_target=target):
                exc = catch_stale(bm, [target])
                joined = ' '.join(problem_lines(exc))
                self.assertIn('out/xnu-objects/start.o changed (recorded ', joined)
        obj.write_bytes(saved_obj)
        bcopy = root / 'out/xnu-objects/bcopy.o'
        saved_bcopy = bcopy.read_bytes()
        bcopy.write_bytes(b'other memmove object')
        exc = catch_stale(bm, [bm.EARLY_XNU])
        self.assertTrue(any(line.startswith(
            'early: out/xnu-objects/bcopy.o changed (recorded ')
            for line in problem_lines(exc)), problem_lines(exc))
        self.assertEqual(set(bm.require([bm.EARLY_UPSTREAM])), {bm.EARLY_UPSTREAM})
        self.assertEqual(len(bm.require(normal)), 8)
        self.assertEqual(set(bm.require([bm.EFI])), {bm.EFI})
        bcopy.write_bytes(saved_bcopy)
        self.assertEqual(len(bm.require(cold)), 98)

    def test_cli_scenario_orders_and_counts(self):
        root = self.make_copy()
        qemu_log = '''
import json, subprocess, sys
import build_manifest, qemu_check, xnu_smp
log = []
original_require = build_manifest.require
def require(targets):
    log.append(['require', list(targets)])
    return original_require(targets)
build_manifest.require = require
def fake_boot(*args, **kwargs):
    log.append(['boot', list(args), kwargs])
qemu_check.boot = fake_boot
def fake_run(*args, **kwargs):
    log.append(['smp_run', list(args), kwargs])
xnu_smp.run = fake_run
args = qemu_check.build_parser().parse_args(ARGS)
qemu_check.run(args)
print('RESULT_JSON:' + json.dumps({'log': log}))
'''
        def invoke(argv):
            code = qemu_log.replace('ARGS', repr(list(argv)))
            return run_driver(self, root, code)['log']

        log = invoke([])
        self.assertEqual(len(log), 12)
        self.assertEqual(log[0][0], 'require')
        self.assertEqual(log[0][1], list(log[0][1]))
        boots = log[1:]
        self.assertEqual(log[1][2], {'mib': 512, 'trap': True})
        expected_tail = [
            (512, {'mib': 512, 'trap': True}),
            (512, {'mib': 512, 'split': True}),
            (512, {'mib': 512, 'badargs': True}),
            (6144, {'mib': 6144}),
            (512, {'mib': 512, 'fault': 'ro'}),
            (512, {'mib': 512, 'fault': 'gap'}),
            (512, {'mib': 512, 'fault': 'xn'}),
            (512, {'mib': 512}),
            (512, {'mib': 512, 'efi': '/usr/share/qemu-efi-aarch64/QEMU_EFI.fd',
                   'display': True, 'bios_dir': None}),
            (768, {'mib': 768}),
            (768, {'mib': 768, 'efi': '/usr/share/qemu-efi-aarch64/QEMU_EFI.fd',
                   'display': False, 'bios_dir': None}),
        ]
        self.assertEqual([(entry[1], entry[2]) for entry in boots],
                         [([], kwargs) for _mib, kwargs in expected_tail])
        self.assertEqual(log[0][1], [
            'out/virt/trap.bin', 'out/virt/split.bin', 'out/virt/badargs.bin',
            'out/virt/high.bin', 'out/virt/ro.bin', 'out/virt/gap.bin', 'out/virt/xn.bin',
            'out/virt/virt.bin', 'out/c2q.efi'])

        counts = {'--queue': 17, '--identify': 17, '--platform': 13, '--cold': 13,
                  '--xnu': 13, '--upstream': 12, '--timer': 15}
        for flag, total in counts.items():
            with self.subTest(flag=flag):
                log = invoke([flag])
                self.assertEqual(log[0][0], 'require')
                self.assertEqual(len(log) - 1, total)  # require + boots (no smp run)
                self.assertFalse(any(entry[0] == 'smp_run' for entry in log))

        log = invoke(['--context'])
        self.assertEqual(log[0][0], 'require')
        self.assertEqual(log[0][1][:27], xnu_smp_images())
        self.assertEqual(len(log[0][1]), 119)
        self.assertEqual(log[1], ['smp_run', [], {}])
        self.assertEqual(len(log) - 2, 177)
        self.assertEqual(sum(1 for entry in log if entry[0] == 'boot'), 177)

        log = invoke(['--xnu', '--cold', '--platform', '--identify', '--timer', '--queue',
                      '--context'])
        self.assertEqual(log[0][0], 'require')
        self.assertEqual(len(log[0][1]), 136)
        self.assertEqual(log[1], ['smp_run', [], {}])
        self.assertEqual(sum(1 for entry in log if entry[0] == 'boot'), 199)
        self.assertEqual(len(log) - 2, 199)
        self.assertIn('out/virt/xnu.bin', log[0][1])
        self.assertIn('out/virt/upstream.bin', log[0][1])
        self.assertIn('out/c2q.efi', log[0][1])

        smp_driver = '''
import json
import build_manifest, xnu_smp
log = []
original_require = build_manifest.require
def require(targets):
    log.append(['require', list(targets)])
    return original_require(targets)
xnu_smp.build_manifest.require = require
def fake_boot(*args, **kwargs):
    log.append(['boot', list(args), kwargs])
xnu_smp.boot = fake_boot
xnu_smp.run()
print('RESULT_JSON:' + json.dumps({'log': log}))
'''
        payload = run_driver(self, root, smp_driver)
        self.assertEqual(payload['log'][0][0], 'require')
        self.assertEqual(payload['log'][0][1], xnu_smp_images())
        boots = payload['log'][1:]
        self.assertEqual(len(boots), 108)
        self.assertEqual(boots[0][1], [2, 'hvc', 62500000, False])
        self.assertEqual(boots[1][2], {'migrate': True})
        self.assertEqual(boots[8][2], {'hotplug': True})
        self.assertEqual(boots[-1][1], [8, 'smc', 19200000, False])
        self.assertEqual(boots[-1][2], {'hotplug': True})

        ipc_driver = '''
import json
import trace_ipc
log = []
original_require = trace_ipc.build_manifest.require
def require(targets):
    log.append(['require', list(targets)])
    return original_require(targets)
trace_ipc.build_manifest.require = require
def fake_check(case, hz):
    log.append(['check', case, hz])
trace_ipc.check_trace = fake_check
trace_ipc.run()
print('RESULT_JSON:' + json.dumps({'log': log}))
'''
        payload = run_driver(self, root, ipc_driver)
        self.assertEqual(len(payload['log'][0][1]), 36)
        self.assertEqual(len(set(payload['log'][0][1])), 36)
        checks = payload['log'][1:]
        self.assertEqual(len(checks), 72)
        self.assertEqual(checks[0], ['check', 'ctxrcvearly', 62500000])
        self.assertEqual(checks[1], ['check', 'ctxrcvearly', 19200000])
        self.assertEqual(checks[-1], ['check', 'ctxurgentirq', 19200000])

    def test_boot_argument_tuples_preserved(self):
        root = self.make_copy()
        driver = '''
import contextlib, io, json, os, subprocess
import qemu_check
commands = []
class FakeChild:
    def __init__(self, cmd, **kwargs):
        commands.append([str(part) for part in cmd])
        r, w = os.pipe()
        os.write(w, b'GOP unavailable\\n')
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


def xnu_smp_images():
    return ['out/virt/%s%d.elf' % (kind, count)
            for count in (2, 4, 8)
            for kind in ('smp', 'migrate', 'parallel', 'timeslice', 'stream', 'smpwait',
                         'interlock', 'rearm', 'hotplug')]
