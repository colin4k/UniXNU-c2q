"""Reconstruct a candidate FDT in RAM only, from pinned decompressed images."""
import ctypes as c
import ctypes.util
from board_scan import Path, candidates, nodes, hashlib, json, argparse


def select(folder, revision=10, soc=(2, 1)):
    manifest = json.loads(Path(__file__).with_name('N9860ZCSDHYD1.json').read_text())
    result = []
    for part, key, cells in [('boot','qcom,msm-id',(356,soc[0]<<16 | soc[1])),
                             ('dtbo','qcom,board-id',(8,revision))]:
        data = (folder / (part+'.img')).read_bytes()
        if hashlib.sha256(data).hexdigest() != manifest[part]['sha256']:
            raise ValueError('Unexpected image: '+part)
        expected = b''.join(v.to_bytes(4,'big') for v in cells)
        matches = [b for _,b in candidates(data) if nodes(b)['/'].get(key)==expected]
        if len(matches) != 1:
            raise ValueError('No unique candidate for '+key)
        result.append(matches[0])
    return result


def merge(base, overlay, library=None):
    lib = c.CDLL(library or ctypes.util.find_library('fdt') or 'libfdt.so')
    target = c.create_string_buffer(4*1024*1024)
    def run(name, *args):
        status = getattr(lib, name)(*args)
        if status:
            raise ValueError(f'{name}: libfdt error {status}')
    run('fdt_open_into', base, target, len(target))
    run('fdt_overlay_apply', target, c.create_string_buffer(overlay))
    run('fdt_pack', target)
    size = int.from_bytes(target[4:8], 'big')
    run('fdt_check_full', target, c.c_size_t(size))
    return nodes(target.raw[:size])


def summarize(tree):
    facts = {}
    for path, attrs in tree.items():
        if path in ('/memory','/soc/ufshc@1d84000','/soc/i2c@994000','/soc/i2c@a94000') or path.endswith(('/touchscreen@48','/wacom@56','/st_fts@49')) or path.startswith('/reserved-memory/cont_splash'):
            facts[path] = {k: (v.hex() if k=='reg' else v.rstrip(b'\0').decode('ascii'))
                           for k,v in attrs.items() if k in ('compatible','status','reg')}
    return facts


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--libfdt')
    args = parser.parse_args()
    print(json.dumps(summarize(merge(*select(args.folder), args.libfdt)), indent=2, sort_keys=True))
