"""Report allocation constraints, never assign physical addresses."""
import json
import os
import struct
import sys
from pathlib import Path
from reservations import inventory
from verify_rev07c import merge, select


def constraints(tree):
    requests = []
    unknown = []
    for name in inventory(tree)['unresolved']:
        props = tree['/reserved-memory/' + name]
        if 'reg' in props or 'size' not in props:
            unknown.append(name)
            continue

        def cell(key):
            data = props[key]
            if len(data) != 8 or not any(data):
                raise ValueError(f'{name}: invalid {key}')
            return int.from_bytes(data, 'big')

        size = cell('size')
        align = cell('alignment') if 'alignment' in props else None
        raw = props.get('alloc-ranges', b'')
        if len(raw) % 16 or ('alloc-ranges' in props and not raw):
            raise ValueError(f'{name}: invalid alloc-ranges')
        windows = []
        for base, length in struct.iter_unpack('>QQ', raw):
            if not length or base + length > 2**64:
                raise ValueError(f'{name}: invalid window')
            windows.append([hex(base), hex(base + length)])
        requests.append(dict(node=name, bytes=size, alignment=align,
                             windows_half_open=windows, reusable='reusable' in props,
                             no_map='no-map' in props))
    return dict(requests=requests, unknown=unknown, addresses_confirmed=False)


if __name__ == '__main__':
    tree = merge(*select(Path(sys.argv[1])), os.getenv('LIBFDT'))
    print(json.dumps(constraints(tree), indent=2))
