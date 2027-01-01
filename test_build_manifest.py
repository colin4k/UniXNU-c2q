import ast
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
