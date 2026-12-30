"""Read selected hardware facts from SM-N9860 images without applying overlays."""
from inspect_c2q import candidates, BOARD
from pathlib import Path
import struct
import hashlib
import json
import argparse
import zipfile


def nodes(blob):
    _, length, i, names, _, _, _, _, ns, ts = struct.unpack_from('>10I', blob)
    end = i + ts
    if length != len(blob) or end > length or names + ns > length:
        raise ValueError("FDT bounds")
    stack, tree = [], {}
    while i + 4 <= end:
        tag, = struct.unpack_from('>I', blob, i)
        i += 4
        if tag == 1:
            stop = blob.index(0, i, end)
            stack.append(blob[i:stop].decode('ascii'))
            path = '/'.join(stack) or '/'
            tree[path] = {}
            i = (stop + 4) & ~3
        elif tag == 2 and stack:
            stack.pop()
        elif tag == 3 and stack:
            size, off = struct.unpack_from('>II', blob, i)
            i += 8
            if i + size > end or off >= ns:
                raise ValueError("FDT property bounds")
            key = blob[names+off:blob.index(0, names+off, names+ns)].decode('ascii')
            tree['/'.join(stack) or '/'][key] = blob[i:i+size]
            i = (i + size + 3) & ~3
        elif tag == 9 and not stack and '/' in tree:
            return tree
        elif tag != 4:
            raise ValueError("FDT structure")
    raise ValueError("Missing FDT end")


def string(value):
    return value.rstrip(b'\0').decode('ascii')


def describe(blob):
    tree = nodes(blob)
    root = tree['/']
    result = {'model': string(root.get('model', b''))}
    if not result['model']:
        return {'metadata_keys': sorted(root)}
    if 'qcom,board-id' in root:
        result['board_id'] = list(struct.unpack('>II', root['qcom,board-id']))
    buses = {}
    for label, data in tree.get('/__fixups__', {}).items():
        for ref in string(data).split('\0'):
            if ref.endswith(':target:0'):
                buses[ref.split(':')[0]] = label
    for path, props in tree.items():
        if path.startswith('/reserved-memory/cont_splash_region@'):
            result['splash_reg'] = [hex(x) for x in struct.unpack('>QQ', props['reg'])]
        if path in ('/memory', '/soc/ufshc@1d84000'):
            result[path] = props.get('reg', b'').hex()
        if not path.startswith('/fragment@'):
            continue
        bus = buses.get('/'+path.split('/')[1])
        leaf = path.split('/')[-1]
        if leaf.startswith('ss_dsi_panel_'):
            result.setdefault('panels', []).append(leaf)
        if leaf == '__overlay__' and bus == 'ufshc_mem' and 'status' in props:
            result.setdefault('ufs_status', []).append(string(props['status']))
        if leaf in ('st_fts@49','touchscreen@48','wacom@56'):
            entry = result.setdefault('input', {}).setdefault(str(bus)+'/'+leaf, {})
            for key in ('compatible','status','sec,firmware_name'):
                if key in props:
                    entry[key] = sorted(set(string(props[key]).split('\0')))
            for key in ('sec,irq_gpio','wacom,irq-gpio'):
                if key in props:
                    entry['irq_gpio_cell'] = struct.unpack_from('>I', props[key], 4)[0]
    return result


def scan(path):
    result, groups = {}, {}
    with zipfile.ZipFile(path) as z:
        for part in ('boot','dtbo','recovery'):
            matches = [m for m in z.infolist() if m.filename in (part+'.img',part+'.img.lz4')]
            if len(matches) != 1:
                raise ValueError('Expected exactly one '+part)
            info = matches[0]
            limit = BOARD['partition_KiB'][part]*1024
            if info.file_size > limit + 2**20:
                raise ValueError('Archive member too large')
            raw = z.read(info)
            if info.filename.endswith('.lz4'):
                import lz4.frame
                decoder = lz4.frame.LZ4FrameDecompressor()
                raw = decoder.decompress(raw, max_length=limit+1)
                if not decoder.eof or decoder.unused_data:
                    raise ValueError('Incomplete, oversized or trailing LZ4 data')
            if len(raw) > limit:
                raise ValueError('Partition overflow')
            trees = list(candidates(raw))
            groups[part] = [b for _, b in trees]
            record = result[part] = dict(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
            if part == 'dtbo':
                magic, total, header, stride, count, pos, page, version = struct.unpack_from('>8I',raw)
                if (magic != 0xd7b7ab1e or not 32 <= header <= pos or stride < 32
                        or not pos+count*stride <= total <= len(raw) or len(trees) != count):
                    raise ValueError('Invalid DT table')
                for i,(offset,b) in enumerate(trees):
                    if struct.unpack_from('>II',raw,pos+i*stride) != (len(b),offset) or offset+len(b)>total:
                        raise ValueError('DT entry mismatch')
            else:
                page, version = struct.unpack_from('<II',raw,36)
                if raw[:8] != b'ANDROID!' or version != 2 or page != 4096:
                    raise ValueError('Unexpected Android boot format')
                record.update(header=version, page=page)
            if part != 'recovery':
                record['trees'] = [dict(offset=o, **describe(b)) for o,b in trees]
    result['recovery']['matches_dtbo_then_boot'] = groups['recovery'] == groups['dtbo']+groups['boot']
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('zip')
    print(json.dumps(scan(parser.parse_args().zip), indent=2, sort_keys=True))
