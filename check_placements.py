"""Check supplied physical ranges against REV07C constraints without choosing addresses."""
import json
import sys
from pathlib import Path


def bounds(pair):
    a, b = pair
    if type(a) is not int or type(b) is not int or not 0 <= a < b <= 2**64:
        raise ValueError('Expected [start, exclusive end] integer pair')
    return a, b


def check_tables(banks, placements, requests, occupied, unresolved):
    """Judge placements using already validated request and fixed-table snapshots."""
    spans = sorted(map(bounds, banks))
    if not spans or any(x[1] > y[0] for x, y in zip(spans, spans[1:])):
        raise ValueError('Missing or overlapping banks')
    occupied = list(occupied)
    for name, pair in placements.items():
        a, b = bounds(pair)
        if name not in requests:
            raise ValueError('Unexpected region ' + name)
        req = requests[name]
        if b-a != req['bytes'] or a % (req['alignment'] or 1):
            raise ValueError('Size or alignment mismatch: ' + name)
        windows = req['windows_half_open']
        if windows and not any(int(x,16) <= a and b <= int(y,16) for x,y in windows):
            raise ValueError('Outside allocation window: ' + name)
        if not any(x <= a and b <= y for x,y in spans):
            raise ValueError('Outside bank: ' + name)
        for x,y,other in occupied:
            if a < y and x < b:
                raise ValueError(f'Overlap: {name} and {other}')
        occupied.append((a,b,name))
    return dict(checked=len(placements), unresolved=sorted(set(unresolved)-placements.keys()),
                boot_validated=False)


def check(banks, placements):
    root = Path(__file__).parent
    dynamic = json.loads((root/'rev07c-dynamic.json').read_text())
    static = json.loads((root/'rev07c-reservations.json').read_text())
    requests = {r['node']: r for r in dynamic['requests']}
    occupied = [(int(x['start'],16), int(x['end_exclusive'],16), x['node'])
                for x in static['fixed']]
    return check_tables(banks, placements, requests, occupied, static['unresolved'])


if __name__ == '__main__':
    def unique(pairs):
        data = {}
        for key, value in pairs:
            if key in data:
                raise ValueError('Duplicate key')
            data[key] = value
        return data
    try:
        data = json.loads(Path(sys.argv[1]).read_text(), object_pairs_hook=unique)
        result = check(data['banks'], data['placements'])
    except Exception:
        print('invalid_input', file=sys.stderr)
        sys.exit(1)
    print(json.dumps(result, indent=2))
    if result['unresolved']:
        sys.exit(2)
