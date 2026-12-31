"""Validate native XNU decrementer fragments and QEMU virt GICv3 samples."""
import hashlib
import struct

CASES = ('irq','irqhold')
# Exact instruction layouts matter for TPIDR_EL1, callback offsets and
# assertion branches. Recheck disassembly before accepting a new toolchain.
ROUTINES = {
    'current_thread': (8,'d7bfe6dae591ff1f2625b203abac6d0c4049f717a76af0ae69292fa870a2dc9d'),
    'ml_get_timebase': (48,'d6ac1ba5d46399973c0a0919aca0477eefdeec6f04c8197d4ef2b98df7698dd4'),
    'ml_get_timer_pending': (12,'6263dd469155951a751362f0ca3d14847e6d6fd31d6dc1e41d66f6f86a1899cd'),
    'ml_get_hwclock': (12,'fd0dd9fefbfab363cbac4739eb12ac083e7d06fcc28a2476146b8fbc2733a75f'),
    'ml_set_decrementer': (44,'efe114bf4fcd371c8da880619d38453095365f73797ece07f28e3ac7ce95a3b4'),
    'ml_get_decrementer': (56,'257cb7d142e221172b09eb45e473dc3e2b1d847932914f1c99d377b2d1b34853'),
}


def routines(objs):
    from xnu_platform import fragment
    data = (objs/'routines.o').read_bytes()
    if '#define ACT_CPUDATAP 472' not in (objs/'assym.s').read_text().splitlines():
        raise ValueError('Unexpected thread layout')
    pieces = {}
    for name,(size,digest) in ROUTINES.items():
        body = fragment(data,'_'+name,0,[(0,size)],0)
        if hashlib.sha256(body).hexdigest()!=digest:
            raise ValueError('Unexpected XNU timer routine '+name)
        pieces[name] = body
    # One page-aligned block. All PC-relative targets are in that page.
    # Preserve the default timebase_validation=0 path. Catch assertions
    # and the omitted debug path with BRK in the inter-function gaps.
    addresses = {'_current_thread':0x60,'_ml_set_decrementer':0x70,
                 '_mach_absolute_time':0xa0,'_timebase_validation':0xd4,'_ml_get_timebase':0xd8}
    block = bytearray(struct.pack('<I',0xd4200000)*(0x108//4))
    for key in ('current_thread','ml_set_decrementer','ml_get_timebase'):
        off = addresses['_'+key]
        body = pieces.pop(key)
        block[off:off+len(body)] = body
    struct.pack_into('<I',block,addresses['_timebase_validation'],0)
    clock = (objs/'rtclock.o').read_bytes()
    for symbol,off,length,digest in (
            ('_setPop',0,96,'d75f07b20701c66cda28d4ac866a28c7dbc955b0b63991e1749a55557b1cea14'),
            ('_mach_absolute_time',0xa0,48,'347de593e0b4e83f820fa70ac10ce660b8b781728e5ea883cc644b5fb8e63903')):
        body = fragment(clock,symbol,off,[(0,length)],3,addresses=addresses)
        if hashlib.sha256(body).hexdigest()!=digest:
            raise ValueError('Unexpected XNU clock routine '+symbol)
        block[off:off+length] = body
    pieces['clock_block'] = bytes(block)
    return pieces


# Both commands use a QEMU counter. Only the second rate matches the board ADT.
RATES = (62500000,19200000)


def check_virt(tree):
    """Check the actual QEMU machine before permitting fixed virt MMIO."""
    root = tree.get('/',{})
    gic = tree.get('/intc@8000000',{})
    timer = tree.get('/timer',{})
    def u32(n):
        return struct.pack('>I',n)
    if (root.get('#address-cells')!=u32(2) or root.get('#size-cells')!=u32(2)
            or gic.get('compatible')!=b'arm,gic-v3\0'
            or gic.get('#interrupt-cells')!=u32(3) or 'interrupt-controller' not in gic
            or gic.get('status',b'okay\0')!=b'okay\0' or len(gic.get('reg',b''))!=32):
        raise ValueError('Expected QEMU virt GICv3')
    dist,dsize,redist,rsize = struct.unpack('>4Q',gic['reg'])
    if dist!=0x08000000 or redist!=0x080a0000 or dsize<0x10000 or rsize<0x20000:
        raise ValueError('Unexpected QEMU GIC windows')
    parent = timer.get('interrupt-parent',root.get('interrupt-parent'))
    interrupts = timer.get('interrupts',b'')
    if (not parent or parent in (bytes(4),u32(0xffffffff)) or len(parent)!=4 or parent!=gic.get('phandle')
            or b'arm,armv8-timer' not in timer.get('compatible',b'').split(b'\0')
            or timer.get('status',b'okay\0')!=b'okay\0' or 'interrupts-extended' in timer
            or len(interrupts)<36 or len(interrupts)%12):
        raise ValueError('Unexpected QEMU timer binding')
    kind,ppi,flags = struct.unpack_from('>III',interrupts,24)
    if (kind,ppi,flags&15)!=(1,11,4):
        raise ValueError('Expected level-high virtual timer PPI 11 (INTID 27)')


def check_machine(command):
    from board_scan import nodes
    from pathlib import Path
    import tempfile
    import subprocess
    dump = command.copy()
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp)/'virt.dtb'
        dump[dump.index('-machine')+1] += ',dumpdtb='+str(path)
        subprocess.run(dump,check=True,timeout=15,capture_output=True)
        check_virt(nodes(path.read_bytes()))


def expected(case,hz):
    from xnu_identify import expected as clocks
    if case not in CASES or hz not in RATES:
        raise ValueError('Unknown timer scenario')
    fields = dict(list(clocks('missinghz').items())[:10])
    held = int(case=='irqhold')
    fields.update(cntfrq=hz,hold=held,period=hz//500,pending=held,early=0,
                  iar1=27,ctl1=5,late1=range(hz),iar2=27,ctl2=5,late2=range(hz),
                  deliveries=2,cpu_decrementer=range(10,hz//500+1),remaining=0,readbacks=2)
    return fields


def verify(text,case,hz):
    from xnu_cold import parse_record
    fields = expected(case,hz)
    for key,value in parse_record(text,fields):
        # Lateness varies with load. An early delivery would wrap to a huge u64.
        limit = fields[key]
        if (value not in limit if isinstance(limit,range) else value!=limit):
            raise ValueError(f'{case} unexpected {key} {value:#x}')


def check_board(core,source):
    """Compare the pinned ArmCpu source with the third timer PPI in the CHC FDT."""
    if core['timer_hz']!=19200000 or core['ppi_and_flags'][2]!=[11,0xff08]:
        raise ValueError('Unexpected board virtual timer')
    intid = 16+core['ppi_and_flags'][2][0]
    for token in (f'kVirtualTimerPpi = {intid};',f'kSgiPpiEnable = 1U | (1U << {intid});',
                  f'if ((id & 0xffffff) == {intid})', 'rtclock_intr (0);'):
        if token not in source:
            raise ValueError('Unexpected ArmCpu timer source '+token)
