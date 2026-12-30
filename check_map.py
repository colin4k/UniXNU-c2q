"""Compare a complete diagnostic console log with the static reservation inventory."""
import json
import re
from pathlib import Path


def check(log, ranges, *, handoff=False):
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
    result = dict(descriptors=count, conventional_pages=sum(pages), conflicts=conflicts,
                unresolved=ranges['unresolved'], boot_validated=False)
    if handoff:
        result.update(audit(lines[pos+2+count:], items, ranges))
    return result


def audit(tail, items, ranges):
    banks = []
    for line in tail:
        if line == 'FDT END':
            break
        m = re.fullmatch(r'BANK ([0-9a-fA-F]+) ([0-9a-fA-F]+)', line)
        if not m:
            raise ValueError('Incomplete FDT')
        base, size = (int(x, 16) for x in m.groups())
        if not size or base + size > 2**64:
            raise ValueError('Invalid bank')
        banks.append((base, base + size))
    if not banks or tail[len(banks):len(banks)+1] != ['FDT END']:
        raise ValueError('Missing banks or FDT END')
    display = tail[len(banks)+1:]
    banks.sort()
    if any(a[1] > b[0] for a, b in zip(banks, banks[1:])):
        raise ValueError('Overlapping banks')

    def covered(lo, hi, spans):
        return sum(max(0, min(hi, b) - max(lo, a)) for a, b in spans) == hi - lo

    for a, b, kind, _ in items:
        if kind == 7 and not covered(a, b, banks):
            raise ValueError('Conventional memory outside FDT RAM')
    result = dict(bank_bytes=sum(b-a for a, b in banks), framebuffer=None)
    if display == ['GOP unavailable']:
        return result
    m = re.fullmatch(r'mode (\d+)/(\d+) (\d+)x(\d+) pitch_px=(\d+) format=([01])\n'
                     r'base=0x([0-9a-fA-F]+) bytes=(\d+)', '\n'.join(display))
    if not m:
        raise ValueError('Missing or unsupported GOP output')
    index, count, w, h, pitch, fmt = map(int, m.groups()[:6])
    lo, size = int(m[7], 16), int(m[8])
    hi = lo + size
    if index >= count or not min(w, h, lo) or pitch < w or size < pitch*h*4 or hi > 2**64:
        raise ValueError('Invalid GOP geometry')
    spans = [(a, b) for a, b, kind, _ in items if kind in (0, 11)]
    if not covered(lo, hi, spans):
        raise ValueError('GOP requires full reserved or MMIO coverage')
    overlaps = [r['node'] for r in ranges['fixed']
                if int(r['start'], 16) < hi and lo < int(r['end_exclusive'], 16)]
    result['framebuffer'] = dict(base=hex(lo), size=size, width=w, height=h,
                                 pitch_bytes=pitch*4, format=fmt, overlaps=overlaps,
                                 inside_ram=covered(lo, hi, banks))
    return result


if __name__ == '__main__':
    import sys
    path = Path(__file__).with_name('rev07c-reservations.json')
    result = check(Path(sys.argv[1]).read_text(),json.loads(path.read_text()), handoff='--handoff' in sys.argv[2:])
    print(json.dumps(result,indent=2))
    if result['conflicts']:
        sys.exit(2)
