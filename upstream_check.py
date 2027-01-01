"""Run pinned UniXNU's configuration and hardware-to-ADT tools without building firmware."""
import argparse
import hashlib
import json
from adt_check import verify_adt
import build_manifest
import subprocess
import sys
import tempfile
from pathlib import Path
from build_board import verify, SHA

ROOT = Path(__file__).resolve().parent
OUT = ROOT/'out/integration'


def source_kind(upstream, soc):
    """Tell verified archives from a directly supplied source tree.

    diagnostic_sources.py extracts verified archives into a private temporary
    directory under out/upstream and passes both trees from that directory.
    """
    cache = (ROOT/'out/upstream').resolve()
    parent = upstream.parent
    if parent == soc.parent and parent.parent == cache and parent != cache:
        return 'archive'
    return 'vendored'


def integrate(upstream, soc, xnu=False, entry=False):
    kind = source_kind(upstream, soc)
    build_manifest.begin('sources', {'entry': entry, 'source': kind, 'xnu': xnu})
    sys.path.insert(0, str(upstream/'scripts'))
    from unixnu import cli, config, devicetree as dt
    from unixnu.util import Error
    if hashlib.sha256((soc/'dts/sm8250.dtsi').read_bytes()).hexdigest() != SHA:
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
        verify(image.read_bytes(), json.loads((ROOT/'rev07c-candidate.json').read_text()))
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
        core = json.loads((ROOT/'rev07c-core.json').read_text())
        count = verify_adt(adt,core)
        if entry:
            from xnu_timer import check_board
            check_board(core,(upstream/'drivers/ArmCpu/ArmCpu.cpp').read_text())
        if count!=20 or not 4096 < len(adt) <= 16384:
            raise ValueError('Unexpected ADT size')
        print(f'ADT: {count} nodes, verified CPUs, PSCI, timer and GIC')
        (OUT/'mock.adt').write_bytes(adt)
        print(components,len(status['patch_order']),len(adt))
        outputs = ['out/integration/mock.adt']
        if xnu or entry:
            import diagnostic_sources
            import xnu_objects
            spec = json.loads((ROOT/'xnu-source.json').read_text())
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
