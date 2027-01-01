"""Run pinned UniXNU's configuration and hardware-to-ADT tools without building firmware."""
import argparse
import hashlib
import json
import os
from adt_check import verify_adt
import build_manifest
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from build_board import verify, SHA

ROOT = Path(__file__).resolve().parent
OUT = ROOT/'out/integration'


def _stream_digest(handle):
    digest = hashlib.sha256()
    for block in iter(lambda: handle.read(1 << 20), b''):
        digest.update(block)
    return digest.hexdigest()


def _regular_bytes(path, message):
    """Read one file through build_manifest's regular-file entry."""
    status, raw = build_manifest.read_regular_bytes(path)
    if status != 'ok':
        raise ValueError(message)
    return raw


class _Unverified(Exception):
    """The source tree is not provably the verified archive contents."""


def _tree_digests(root):
    base = Path(root)
    try:
        if base.is_symlink() or not base.is_dir():
            raise _Unverified()
    except OSError:
        raise _Unverified()
    records = {}
    pending = [('', base)]
    while pending:
        prefix, directory = pending.pop()
        try:
            with os.scandir(directory) as iterator:
                entries = list(iterator)
        except OSError:
            raise _Unverified()
        for entry in entries:
            rel = prefix + entry.name
            try:
                if entry.is_symlink():
                    raise _Unverified()
                if entry.is_dir(follow_symlinks=False):
                    pending.append((rel + '/', Path(entry.path)))
                elif entry.is_file(follow_symlinks=False):
                    status, digest = build_manifest.regular_file_digest(Path(entry.path))
                    if status != 'ok':
                        raise _Unverified()
                    records[rel] = digest
                else:
                    raise _Unverified()
            except OSError:
                raise _Unverified()
    return records


def _archive_digests(archive, folder):
    """Map source-tree paths to digests for files extracted from one archive."""
    if not isinstance(folder, str):
        raise ValueError('Unexpected archive folder')
    top, _, sub = folder.partition('/')
    records = {}
    with tarfile.open(archive, 'r:gz') as bundle:
        for member in bundle:
            if not member.isfile():
                continue
            if '/' not in member.name:
                raise ValueError('Unexpected archive member')
            name = member.name.split('/', 1)[1]
            parts = name.split('/')
            if name.startswith('/') or any(part in ('', '.', '..') for part in parts):
                raise ValueError('Unexpected archive member')
            rel = sub + '/' + name if sub else name
            handle = bundle.extractfile(member)
            records[rel] = _stream_digest(handle)
    return top, records


def _valid_spec(item):
    if not isinstance(item, dict):
        return False
    repo = item.get('repo')
    folder = item.get('folder')
    sha = item.get('sha256')
    if not isinstance(repo, str) or not isinstance(folder, str) or not isinstance(sha, str):
        return False
    if not repo or not folder or not sha or '\\' in folder:
        return False
    name = repo.rsplit('/', 1)[-1]
    if not name or '\\' in name or name in ('.', '..'):
        return False
    if any(part in ('', '.', '..') for part in folder.split('/')):
        return False
    return True


def source_kind(upstream, soc):
    """Return 'archive' only when both trees match the verified pinned archives.

    diagnostic_sources.py verifies and extracts the archives listed in
    diagnostic-sources.json.  A tree passed directly has no such evidence
    unless its bytes equal those archives and every archive still matches its
    pinned SHA-256; otherwise it is conservatively marked as vendored source.
    """
    try:
        return _source_kind(upstream, soc)
    except Exception:
        return 'vendored'


def _source_kind(upstream, soc):
    cache = ROOT/'out/upstream'
    try:
        status, raw = build_manifest.read_regular_bytes(ROOT/'diagnostic-sources.json')
        if status != 'ok':
            return 'vendored'
        specs = json.loads(raw.decode('utf-8'))
    except (OSError, ValueError, RecursionError):
        return 'vendored'
    if not isinstance(specs, list) or not specs:
        return 'vendored'
    roots = {}
    for root in (Path(upstream), Path(soc)):
        name = root.name
        if not name or name in roots:
            return 'vendored'
        roots[name] = root
    if len(roots) != 2:
        return 'vendored'
    expected = {name: {} for name in roots}
    for item in specs:
        if not _valid_spec(item):
            return 'vendored'
        archive = cache/(item['repo'].rsplit('/', 1)[-1] + '.tgz')
        try:
            status, digest = build_manifest.regular_file_digest(archive)
            if status != 'ok' or digest != item['sha256']:
                return 'vendored'
            top, records = _archive_digests(archive, item['folder'])
        except Exception:
            return 'vendored'
        if top not in roots:
            return 'vendored'
        expected[top].update(records)
    if not all(expected.values()):
        return 'vendored'
    try:
        for name, root in roots.items():
            if _tree_digests(root) != expected[name]:
                return 'vendored'
    except (_Unverified, OSError, ValueError):
        return 'vendored'
    return 'archive'


def integrate(upstream, soc, xnu=False, entry=False):
    kind = source_kind(upstream, soc)
    build_manifest.begin('sources', {'entry': entry, 'source': kind, 'xnu': xnu})
    sys.path.insert(0, str(upstream/'scripts'))
    from unixnu import cli, config, devicetree as dt
    from unixnu.util import Error
    sm8250 = _regular_bytes(soc/'dts/sm8250.dtsi', 'Wrong SM8250 source')
    if hashlib.sha256(sm8250).hexdigest() != SHA:
        raise ValueError('Wrong SM8250 source')
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT/"mock.adt").unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT) as scratch:
        work = Path(scratch)
        flags = ['-D', str(ROOT), '--out', str(work), '--local-module', f'soc:sm8250={soc}']
        command = [sys.executable, str(upstream/'unixnu')]
        subprocess.run(command+['defconfig','c2q_diag_defconfig',*flags], check=True)
        result = subprocess.check_output(command+['status','--json',*flags])
        status = json.loads(result)
        ctx = config.Context(cli.parser().parse_args(['status', *flags]))
        components = sorted(item['id'] for item in status['components'])
        if (not status['configured'] or not ctx.example or ctx.name!='c2q' or
                config.active_page_size(ctx)!=4096 or
                components!=['ArmCpu','ArmDTPlatform','SoftwareAES','XnuPrelink']):
            raise ValueError('Profile selection mismatch')
        image = dt.compile_hardware(ctx)
        verify(image.read_bytes(), json.loads(_regular_bytes(
            ROOT/'rev07c-candidate.json', 'Unreadable candidate facts')))
        try:
            dt.generate(image, ctx.board)
        except Error as exc:
            if 'one contiguous DRAM range' not in str(exc):
                raise
        else:
            raise ValueError('Missing real memory guard')
        # This temporary description is never used for a device image.
        mock = work/'mock.dts'
        mock.write_text('/include/ "c2q.dts"\n/ { memory@40000000 { device_type = "memory"; '
                        'reg = <0 0x40000000 0 0x20000000>; }; };\n')
        hybrid = work/'mock.dtb'
        subprocess.run(['dtc','-I','dts','-O','dtb','-i',ROOT/'dts','-i',soc/'dts',
                        '-o',hybrid,mock],check=True)
        adt = dt.generate(hybrid,ctx.board)
        core = json.loads(_regular_bytes(ROOT/'rev07c-core.json', 'Unreadable core facts'))
        count = verify_adt(adt,core)
        if entry:
            from xnu_timer import check_board
            check_board(core, _regular_bytes(upstream/'drivers/ArmCpu/ArmCpu.cpp',
                                             'Unreadable ArmCpu source').decode('utf-8'))
        if count!=20 or not 4096 < len(adt) <= 16384:
            raise ValueError('Unexpected ADT size')
        print(f'ADT: {count} nodes, verified CPUs, PSCI, timer and GIC')
        (OUT/'mock.adt').write_bytes(adt)
        print(components,len(status['patch_order']),len(adt))
        outputs = ['out/integration/mock.adt']
        if xnu or entry:
            import diagnostic_sources
            import xnu_objects
            spec = json.loads(_regular_bytes(ROOT/'xnu-source.json',
                                             'Unreadable XNU source facts'))
            diagnostic_sources.prepare(spec,ROOT/'out/upstream',work)
            outputs += xnu_objects.build(work/'xnu',status,ctx,upstream if entry else None)
    build_manifest.finish('sources', outputs)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--upstream',type=Path,default=ROOT/'out/upstream/UniXNU')
    parser.add_argument('--soc',type=Path,default=ROOT/'out/upstream/UniXNU-sm8250-common')
    parser.add_argument('--xnu',action='store_true')
    parser.add_argument('--entry',action='store_true')
    args = parser.parse_args()
    try:
        integrate(args.upstream.resolve(),args.soc.resolve(),args.xnu,args.entry)
    except build_manifest.StaleBuild as exc:
        print(exc,file=sys.stderr)
        sys.exit(1)
