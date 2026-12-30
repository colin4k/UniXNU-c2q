"""Compare static REV07C timings with observed SurfaceFlinger modes."""
from pathlib import Path
import json
import sys
from board_scan import nodes
from verify_rev07c import select

OBSERVED = {(1440, 3088, 48), (1440, 3088, 60)}


def compare(tree):
    panels = {}
    for path, props in tree.items():
        root, sep, child = path.partition('/qcom,mdss-dsi-display-timings/')
        if not sep or not child or '/' in child:
            continue
        cells = [props.get('qcom,mdss-dsi-panel-' + k, b'')
                 for k in ('width', 'height', 'framerate')]
        if any(len(c) != 4 for c in cells):
            continue
        mode = tuple(int.from_bytes(c, 'big') for c in cells)
        if all(mode):
            panels.setdefault(root, set()).add(mode)
    return {
        'observed': sorted(OBSERVED),
        'matches': sorted(p for p, modes in panels.items() if OBSERVED <= modes),
        'width_1440': {p: sorted(m for m in modes if m[0] == 1440)
                       for p, modes in sorted(panels.items()) if any(m[0] == 1440 for m in modes)},
        'runtime_confirmed': False,
    }


if __name__ == '__main__':
    _, overlay = select(Path(sys.argv[1]))
    print(json.dumps(compare(nodes(overlay)), indent=2))
