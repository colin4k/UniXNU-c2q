"""Inventory candidate reserved-memory ranges without inferring RAM banks."""
import json
import struct
from pathlib import Path
from verify_rev07c import select, merge


def inventory(tree):
    parent = '/reserved-memory'
    for key in ('#address-cells','#size-cells'):
        if tree[parent].get(key,tree['/'].get(key)) != struct.pack('>I',2):
            raise ValueError('Expected two cells for physical addresses and lengths')
    if tree[parent].get('ranges'):
        raise ValueError('Non-identity reserved-memory mapping')
    fixed, unresolved = [], []
    for path, props in sorted(tree.items()):
        if not path.startswith(parent+'/') or path.count('/') != 2:
            continue
        if props.get('status',b'okay\0').rstrip(b'\0') not in (b'ok',b'okay'):
            continue
        name = path.split('/')[-1]
        reg = props.get('reg',b'')
        if not reg or len(reg)%16:
            unresolved.append(name)
            continue
        for addr, size in struct.iter_unpack('>QQ',reg):
            if not size or not addr or addr+size > 2**64:
                unresolved.append(name)
                continue
            fixed.append(dict(node=name,start=hex(addr),end_exclusive=hex(addr+size)))
    fixed.sort(key=lambda r:int(r['start'],16))
    return dict(fixed=fixed,unresolved=sorted(set(unresolved)))


if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('folder',type=Path)
    p.add_argument('--libfdt')
    args = p.parse_args()
    print(json.dumps(inventory(merge(*select(args.folder),args.libfdt)),indent=2))
