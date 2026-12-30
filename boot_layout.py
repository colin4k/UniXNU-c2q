"""Read-only c2q boot v2 layout audit. No image creation or device writes."""
import hashlib
import json
import struct
from pathlib import Path
from inspect_c2q import candidates


def layout(image):
    if len(image)<4096 or image[:8]!=b'ANDROID!':
        raise ValueError('Not Android boot')
    kernel, _, ramdisk, _, second, _, _, page, version = struct.unpack_from('<9I', image, 8)
    dtbo, dtbo_offset, header, dtb, _ = struct.unpack_from('<IQIIQ', image, 1632)
    if (version,page,header)!=(2,4096,1660) or kernel<64 or not dtb:
        raise ValueError('Unexpected c2q boot geometry')
    def aligned(n):
        return (n+page-1)//page*page
    pos = page
    parts = {}
    for name,size in [('kernel',kernel),('ramdisk',ramdisk),('second',second),
                      ('recovery_dtbo',dtbo),('dtb',dtb)]:
        if not size:
            continue
        if name=='recovery_dtbo' and pos!=dtbo_offset:
            raise ValueError('Recovery table offset mismatch')
        if pos+size > len(image)-64:
            raise ValueError('Truncated '+name)
        section = image[pos:pos+size]
        parts[name] = dict(offset=pos, size=size, sha256=hashlib.sha256(section).hexdigest())
        if name=='kernel':
            if section[56:60]!=b'ARMd':
                raise ValueError('Missing ARM64 Image magic')
            text, span, flags = struct.unpack_from('<QQQ',section,8)
            parts[name].update(text_offset=text,image_size=span,flags=flags)
        if name=='dtb':
            parts[name]['fdt_offsets'] = [p for p,_ in candidates(section)]
        pos+=aligned(size)
    return dict(header_version=version, page=page, segments=parts,
                avb_footer_present=image[-64:-60]==b'AVBf')


def audit(folder):
    pins = json.loads(Path(__file__).with_name('N9860ZCSDHYD1.json').read_text())
    out = {}
    for part in ('boot','recovery','dtbo'):
        image = (folder/(part+'.img')).read_bytes()
        if hashlib.sha256(image).hexdigest()!=pins[part]['sha256']:
            raise ValueError('Unexpected '+part)
        if part=='dtbo':
            standalone = image
        else:
            out[part]=layout(image)
    boot, recovery = (out[k]['segments'] for k in ('boot','recovery'))
    for key in ('kernel','dtb'):
        if boot[key]['sha256']!=recovery[key]['sha256']:
            raise ValueError('Different '+key)
    seg = recovery['recovery_dtbo']
    if hashlib.sha256(standalone[:seg['size']]).hexdigest()!=seg['sha256']:
        raise ValueError('DTBO section differs')
    return out


if __name__=='__main__':
    import sys
    print(json.dumps(audit(Path(sys.argv[1])),indent=2,sort_keys=True))
