"""Extract candidate uncompressed FDTs from local c2q firmware. No device I/O."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess

BOARD = json.loads(Path(__file__).with_name('c2q.json').read_text())


def candidates(data):
    pos = 0
    while (start := data.find(b'\xd0\x0d\xfe\xed', pos)) >= 0:
        pos = start + 4
        if start + 40 > len(data):
            break
        _, size, tree, names, reserve, ver, compat, _, ns, ts = struct.unpack_from('>10I', data, start)
        if not (56 <= size <= len(data)-start and ver == 17 and compat <= ver
                and 40 <= reserve <= size-16 and reserve % 8 == 0
                and 40 <= tree <= size-ts and tree % 4 == 0 and ts >= 16
                and 40 <= names <= size-ns and (tree+ts <= names or names+ns <= tree)):
            continue
        blob = data[start:start+size]
        if blob[tree:tree+4] == struct.pack('>I', 1) and blob[tree+ts-4:tree+ts] == struct.pack('>I', 9):
            yield start, blob


def inspect(path, part, dest):
    limit = BOARD['partition_KiB'][part] * 1024
    if path.stat().st_size > limit:
        raise ValueError('Image exceeds measured partition size')
    data = path.read_bytes()
    if data.startswith(b'\x04\x22\x4d\x18'):
        raise ValueError('Decompress LZ4 first')
    dest.mkdir(parents=True, exist_ok=False)
    report = {'partition': part, 'sha256': hashlib.sha256(data).hexdigest(), 'trees': []}
    for offset, blob in candidates(data):
        name = dest / f'{offset:08x}.dtb'
        name.write_bytes(blob)
        status = 'unchecked'
        if shutil.which('dtc'):
            result = subprocess.run(['dtc', '-I', 'dtb', '-O', 'dts', '-o',
                                     str(name.with_suffix('.dts')), str(name)], timeout=30)
            status = 'decoded' if not result.returncode else 'invalid'
        report['trees'].append(dict(offset=offset, size=len(blob), status=status))
    (dest/'report.json').write_text(json.dumps(report, indent=2))
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('partition', choices=['boot', 'dtbo', 'recovery'])
    p.add_argument('image', type=Path)
    p.add_argument('output', type=Path)
    args = p.parse_args()
    print(json.dumps(inspect(args.image, args.partition, args.output), indent=2))
