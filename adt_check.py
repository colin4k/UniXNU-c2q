"""Independent reader for the uncompressed ADT emitted by the pinned UniXNU tools."""
import struct


def read_adt(blob):
    tree = {}
    pos = 0

    def visit(parent, depth):
        nonlocal pos
        if pos+8 > len(blob) or depth>32:
            raise ValueError('Truncated or too deep ADT')
        count, children = struct.unpack_from('<II',blob,pos)
        pos += 8
        props = {}
        for _ in range(count):
            if pos+36>len(blob):
                raise ValueError('Truncated property header')
            raw, size = struct.unpack_from('<32sI',blob,pos)
            pos += 36
            key, sep, pad = raw.partition(b'\0')
            if not key or not sep or any(pad) or pos+size>len(blob):
                raise ValueError('Invalid property')
            key = key.decode('ascii')
            if key in props:
                raise ValueError('Duplicate property')
            props[key] = blob[pos:pos+size]
            pos += (size+3)&~3
        name = props.get('name',b'')
        if len(name)<2 or not name.endswith(b'\0') or b'\0' in name[:-1] or b'/' in name:
            raise ValueError('Invalid node name')
        path = parent+'/'+name[:-1].decode('ascii')
        if path in tree:
            raise ValueError('Duplicate node')
        tree[path] = props
        for _ in range(children):
            visit(path,depth+1)

    visit('',0)
    if pos!=len(blob) or '/device-tree' not in tree:
        raise ValueError('Invalid root or trailing data')
    return tree


def verify_adt(blob, core):
    tree = read_adt(blob)
    root = '/device-tree'

    def expect(path, key, value):
        if tree.get(root+path,{}).get(key)!=value:
            raise ValueError(f'ADT mismatch at {path}/{key}')

    if b'samsung,c2q' not in tree[root]['compatible'].split(b'\0'):
        raise ValueError('c2q compatible absent')
    expect('/chosen','dram-base',struct.pack('<Q',0x40000000))
    expect('/chosen','dram-size',struct.pack('<Q',512<<20))
    expect('/psci','method',b'smc\0')
    cpus = [p for p in tree if p.startswith(root+'/cpus/')]
    if len(cpus)!=8 or len(core['cpu_affinity'])!=8:
        raise ValueError('CPU count mismatch')
    for i,affinity in enumerate(core['cpu_affinity']):
        p = f'/cpus/cpu{i}'
        expect(p,'reg',struct.pack('<I',affinity))
        expect(p,'timebase-frequency',struct.pack('<I',core['timer_hz']))
        expect(p,'state',b'waiting\0' if i else b'running\0')
        expect(p,'cluster-type',struct.pack('<I',ord('E' if i<4 else 'P')))
    devices = [p for p in tree if p.startswith(root+'/arm-io/')]
    if devices!=[root+'/arm-io/intc']:
        raise ValueError('Unexpected enabled peripheral')
    expect('/arm-io/intc','compatible',b'arm,gic-v3\0')
    expect('/arm-io/intc','redistributor-stride',struct.pack('<Q',0x20000))
    child,base,span = struct.unpack('<QQQ',tree[root+'/arm-io']['ranges'])
    expected = bytearray()
    for address,length in core['gic_windows']:
        offset = int(address,16)-base
        size = int(length,16)
        if offset<0 or offset+size>span:
            raise ValueError('GIC outside arm-io')
        expected += struct.pack('<QQ',child+offset,size)
    expect('/arm-io/intc','reg',bytes(expected))
    return len(tree)


def identify_clocks(tree):
    """Check clock inputs only. This does not establish hardware readiness."""
    running = [(path,props) for path,props in tree.items()
               if path.startswith('/device-tree/cpus/') and props.get('state')==b'running\0']
    if len(running)!=1:
        raise ValueError('Expected one running CPU in the c2q test tree')
    path,props = running[0]
    hz = {}
    missing = []
    for field in ('timebase-frequency','bus-frequency','clock-frequency'):
        raw = props.get(field)
        if raw is None:
            missing.append(field)
        elif len(raw) not in (4,8) or not int.from_bytes(raw,'little'):
            raise ValueError('Invalid CPU clock input '+field)
        else:
            hz[field] = int.from_bytes(raw,'little')
    return dict(cpu=path,hz=hz,missing=missing)
