"""Compare the CHC and diagnostic trees in normalized interrupt and address cells."""
import struct

GIC = '/soc/interrupt-controller@17a00000'


def core(tree):
    soc, gic = tree['/soc'], tree[GIC]
    timer = tree['/timer'] if '/timer' in tree else tree['/soc/timer']
    for props, expected in [(timer, b'arm,armv8-timer'), (gic, b'arm,gic-v3'),
                            (tree['/psci'], b'arm,psci-1.0')]:
        if expected not in props['compatible'].split(b'\0'):
            raise ValueError('Unexpected platform binding')
    if tree['/psci']['method'] != b'smc\0':
        raise ValueError('Unexpected PSCI conduit')
    ids = []
    for path, cpu in tree.items():
        if path.startswith('/cpus/cpu@') and path.count('/') == 2:
            affinity, = struct.unpack('>Q', cpu['reg'])
            if cpu.get('enable-method') != b'psci\0' or path != f'/cpus/cpu@{affinity:x}':
                raise ValueError('CPU affinity or enable method mismatch')
            ids.append(affinity)
    if len(ids) != 8:
        raise ValueError('Expected eight CPU nodes')
    parent = timer.get('interrupt-parent', soc.get('interrupt-parent', tree['/'].get('interrupt-parent')))
    if not parent or parent != gic['phandle'] or 'interrupts-extended' in timer:
        raise ValueError('Unexpected timer interrupt parent')
    width, = struct.unpack('>I', gic['#interrupt-cells'])
    if width not in (3, 4) or len(timer['interrupts']) != 16 * width:
        raise ValueError('Expected four timer interrupts')
    ppis = []
    for kind, index, flags, *extra in struct.iter_unpack('>'+'I'*width, timer['interrupts']):
        if kind != 1 or index >= 16 or any(extra):
            raise ValueError('Unexpected timer PPI')
        ppis.append([index, flags])
    cells, = struct.unpack('>I', soc['#address-cells'])
    if cells not in (1, 2) or soc['#address-cells'] != soc['#size-cells'] or soc.get('ranges') not in (b'', bytes(12) + bytes.fromhex('ffffffff')):
        raise ValueError('Unsupported SoC mapping')
    windows = [[hex(a), hex(n)] for a,n in struct.iter_unpack('>II' if cells == 1 else '>QQ', gic['reg'])]
    return dict(cpu_affinity=sorted(ids), psci='smc', gic_windows=windows,
                timer_hz=struct.unpack('>I', timer['clock-frequency'])[0], ppi_and_flags=ppis)


if __name__ == '__main__':
    import json
    import os
    import sys
    from pathlib import Path
    from verify_rev07c import merge, select
    print(json.dumps(core(merge(*select(Path(sys.argv[1])), os.getenv('LIBFDT'))), indent=2))
