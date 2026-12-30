"""Prepare verified UniXNU sources in a private temporary directory for one integration run."""
from pathlib import Path
import argparse
import hashlib
import json
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parent


def prepare(spec, cache, dest):
    repo, ref = spec['repo'], spec['ref']
    archive = cache/(repo.split('/')[-1]+'.tgz')
    if not archive.exists():
        url = f'https://codeload.github.com/{repo}/tar.gz/{ref}'
        with urllib.request.urlopen(url, timeout=90) as response:
            data = response.read(64<<20)
        if hashlib.sha256(data).hexdigest()!=spec['sha256']:
            raise ValueError(f'Archive digest mismatch for {repo}')
        archive.write_bytes(data)
    if hashlib.sha256(archive.read_bytes()).hexdigest()!=spec['sha256']:
        raise ValueError(f'Wrong cached revision in {archive}')
    folder = dest/spec['folder']
    folder.mkdir(parents=True,exist_ok=True)
    with tarfile.open(archive,'r:gz') as bundle:
        for item in bundle:
            if item.isfile():
                item.name = item.name.split('/',1)[1]
                bundle.extract(item,folder,filter='data')


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--xnu', action='store_true', help='patch and compile selected ARM64 objects')
    parser.add_argument('--entry', action='store_true', help='include XNU ARM64 startup code and mapping checks')
    args = parser.parse_args()
    cache = ROOT/'out/upstream'
    cache.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache) as directory:
        source = Path(directory)
        for item in json.loads((ROOT/'diagnostic-sources.json').read_text()):
            prepare(item,cache,source)
        subprocess.run([sys.executable,ROOT/'upstream_check.py','--upstream',source/'UniXNU',
                        '--soc',source/'UniXNU-sm8250-common',
                        *(['--entry'] if args.entry else ['--xnu'] if args.xnu else [])], check=True)
