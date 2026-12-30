"""Compare a complete diagnostic console log with the static reservation inventory."""
import json
import re
from pathlib import Path


def check(log, ranges):
    lines = [s.strip() for s in log.splitlines() if s.strip()]
    starts = [i for i,s in enumerate(lines) if s.startswith('MAP ')]
    if len(starts) != 1:
        raise ValueError('Expected a single MAP block')
    pos = starts[0]
    head = re.fullmatch(r'MAP v1 count=(\d+) stride=(\d+)',lines[pos])
    if not head:
        raise ValueError('Invalid MAP header')
    count,stride = map(int,head.groups())
    if not count or stride < 40 or stride%8 or count*stride > 65536 or pos+1+count >= len(lines):
        raise ValueError('Invalid count, stride or truncated log')
    items = []
    for line in lines[pos+1:pos+1+count]:
        m = re.fullmatch(r'MEM (\d+) ([\da-fA-F]+) ([\da-fA-F]+) ([\da-fA-F]+)',line)
        if not m:
            raise ValueError('Malformed descriptor')
        kind = int(m[1])
        a,b,attr = (int(x,16) for x in m.groups()[1:])
        if a >= b or b >= 2**64 or a%4096 or b%4096 or attr >= 2**64:
            raise ValueError('Invalid physical range')
        items.append((a,b,kind,attr))
    items.sort()
    if any(x[1]>y[0] for x,y in zip(items,items[1:])):
        raise ValueError('Overlapping EFI descriptors')
    pages, conflicts = [], []
    for a,b,kind,attr in items:
        if kind != 7 or attr & (1<<63):
            continue
        pages.append((b-a)//4096)
        for entry in ranges['fixed']:
            lo = max(a,int(entry['start'],16))
            hi = min(b,int(entry['end_exclusive'],16))
            if lo < hi:
                conflicts.append([entry['node'],hex(lo),hex(hi)])
    if lines[pos+1+count] != f'END pages={sum(pages)} largest={max(pages,default=0)}':
        raise ValueError('Inconsistent summary')
    return dict(descriptors=count, conventional_pages=sum(pages), conflicts=conflicts,
                unresolved=ranges['unresolved'], boot_validated=False)


if __name__ == '__main__':
    import sys
    path = Path(__file__).with_name('rev07c-reservations.json')
    result = check(Path(sys.argv[1]).read_text(),json.loads(path.read_text()))
    print(json.dumps(result,indent=2))
    if result['conflicts']:
        sys.exit(2)
