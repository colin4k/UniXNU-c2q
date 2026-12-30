"""Build an offline topology only. No UEFI or XNU boot image is produced."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib
import urllib.request
from board_scan import nodes
from core_topology import core

ROOT = Path(__file__).resolve().parent
PIN = 'a67a9bf33e44b29c275d13225633ec3475c38461'
URL = f'https://raw.githubusercontent.com/FFT-infra/UniXNU-sm8250-common/{PIN}/dts/sm8250.dtsi'
SHA = '28da88eb2a7e1442dad7d0fbad8f293f203c472618b6871e32d75ea427495621'


def verify(blob, reference):
    t = nodes(blob)
    if core(t) != json.loads((ROOT/"rev07c-core.json").read_text()):
        raise ValueError("REV07C core topology mismatch")
    if 'unixnu,diagnostic-only' not in t['/'] or any(p.startswith('/memory') for p in t):
        raise ValueError('Missing diagnostic guard or unexpected memory bank')
    if sum(p.startswith('/cpus/cpu@') for p in t) != 8:
        raise ValueError('CPU topology mismatch')
    for path, props in reference.items():
        if path == '/memory' or path.endswith('/st_fts@49'):
            continue
        reg = t[path]['reg']
        expected = bytes.fromhex(props['reg'])
        if path.endswith('/ufshc@1d84000'):
            # Common SoC DTS describes only the first window in 64-bit cells.
            expected = bytes(4) + expected[:4] + bytes(4) + expected[4:8]
        elif path.startswith('/soc/i2c@') and path.count('/') == 2:
            expected = bytes(4) + expected[:4] + bytes(4) + expected[4:]
        if reg != expected:
            raise ValueError('Register mismatch: ' + path)
        if path.startswith('/soc/') and t[path].get('status') != b'disabled\0':
            raise ValueError('Unexpected enabled device: '+path)
        if 'compatible' in props and props['compatible'].encode() not in t[path]['compatible'].split(b'\0'):
            raise ValueError('Incompatible: '+path)


def build(local=None):
    cfg = tomllib.loads((ROOT/'board.toml').read_text())
    tree = cfg['device_tree']
    if not cfg['board']['example'] or tree['include_dirs'] != ['soc:dts']:
        raise ValueError('Only the diagnostic profile is supported')
    out = ROOT/'out'
    include = out/'common'
    include.mkdir(parents=True, exist_ok=True)
    cached = include/'sm8250.dtsi'
    if local or not cached.exists():
        if local:
            data = local.read_bytes()
        else:
            with urllib.request.urlopen(URL, timeout=30) as f:
                data = f.read(65536)
    else:
        data = cached.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('SM8250 common DTS checksum mismatch')
    cached.write_bytes(data)
    src = ROOT/tree['source'].removeprefix('device:')
    blob = subprocess.check_output(['dtc','-I','dts','-O','dtb','-i',str(include),str(src)])
    verify(blob,json.loads((ROOT/'rev07c-candidate.json').read_text()))
    target = out/'c2q-diagnostic.dtb'
    target.write_bytes(blob)
    print(target, len(blob), hashlib.sha256(blob).hexdigest())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dtsi', type=Path)
    build(parser.parse_args().dtsi)
