"""python3 extract_ap.py [firmware.zip] [output.zip] — local only, no dependencies."""
from pathlib import Path
import sys
import tarfile
import tempfile
import zipfile
import shutil

BUILD = 'N9860ZCSDHYD1'
LIMITS = {'boot.img': 70, 'recovery.img': 85, 'dtbo.img': 12}


def extract(source, target):
    target = Path(target)
    if target.exists():
        raise FileExistsError(target)
    seen = set()
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        result = Path(tmp) / 'images.zip'
        with zipfile.ZipFile(source) as z, zipfile.ZipFile(result, 'x') as out:
            aps = [i for i in z.infolist() if Path(i.filename).name.startswith('AP_' + BUILD)
                   and i.filename.endswith(('.tar.md5', '.tar'))]
            if len(aps) != 1 or aps[0].file_size > 16 * 1024**3:
                raise ValueError('Expected one AP archive for ' + BUILD)
            with z.open(aps[0]) as ap, tarfile.open(fileobj=ap, mode='r|', bufsize=1024**2) as tar:
                for item in tar:
                    name = Path(item.name).name
                    raw = name[:-4] if name.endswith('.lz4') else name
                    if raw not in LIMITS:
                        continue
                    if raw in seen or not item.isfile() or not 0 < item.size <= LIMITS[raw]*1024**2:
                        raise ValueError('Invalid image member ' + name)
                    with tar.extractfile(item) as f, out.open(name, 'w') as dst:
                        prefix = f.read(8)
                        if name.endswith('.lz4') and not prefix.startswith(b'\x04\x22\x4d\x18'):
                            raise ValueError('Bad LZ4 header ' + name)
                        dst.write(prefix)
                        shutil.copyfileobj(f, dst, 1024**2)
                    seen.add(raw)
                    print(name, item.size, flush=True)
                # Consume trailing bytes for the outer ZIP member CRC check.
                while ap.read(1024**2):
                    pass
        if seen != set(LIMITS):
            raise ValueError('Missing ' + str(set(LIMITS) - seen))
        with zipfile.ZipFile(result) as check:
            if check.testzip():
                raise ValueError('Output CRC mismatch')
        with target.open('xb') as out, result.open('rb') as f:
            shutil.copyfileobj(f, out)
    return target.resolve()


if __name__ == '__main__':
    source = Path(sys.argv[1]) if len(sys.argv)>1 else Path.home()/'Downloads'/f'SAMFW.COM_SM-N9860_CHC_{BUILD}_fac.zip'
    destination = Path(sys.argv[2]) if len(sys.argv)>2 else source.with_name('c2q-images.zip')
    print(extract(source, destination))
