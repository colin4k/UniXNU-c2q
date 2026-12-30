"""Prepare freestanding QEMU tests of the XNU platform clock reader."""
from pathlib import Path
import struct
import subprocess
import sys

from adt_check import read_adt, identify_clocks
from xnu_objects import inspect_object

ROOT = Path(__file__).resolve().parent
SAMPLES = {
    'missinghz': (0,0,4),
    'clock32': (76800000,921600000,4),
    'clock64': (96000000,1440000000,8),
    'zerobus': (0,921600000,4),
    'widebus': (0x100000000+96000000,1440000000,8),
    'badwidth': (10000000,15000000,3),
}


def compile_readers(src,work,compile_arm,pe):
    # Exclude only Enter/ExitEntry, which require the kernel allocator.
    tree = (src/'pexpert/gen/device_tree.c').read_text()
    left = tree.index('\nint\nSecureDTEnterEntry(')
    right = tree.index('\nint\nSecureDTIterateEntries(',left)
    (work/'dt_view.c').write_text(tree[:left]+tree[right:])
    ident = (src/'pexpert/arm/pe_identify_machine.c').read_text()
    end = ident.index('extern void     fleh_fiq_generic')
    (work/'id_view.c').write_text(ident[:end]+'\n'+(ROOT/'early/identify.c').read_text())
    # Use XNU's Darwin preprocessor definitions and headers. Emit ELF for
    # these two C units only, so the virt harness can link their functions.
    for module in ('dt_view','id_view'):
        compile_arm(*pe,'-fno-stack-protector','-fno-builtin','-E','-P',module+'.c','-o',module+'.i')
        subprocess.run([sys.executable,'-m','ziglang','cc','-target','aarch64-freestanding-none',
                        '-ffreestanding','-fno-builtin','-fno-stack-protector','-fblocks','-g0','-O2',
                        '-Wno-parentheses-equality','-ffunction-sections','-fdata-sections','-x','c',
                        '-c',module+'.i','-o',module+'.elf.o'],cwd=work,check=True)


def clock_tree(blob,label):
    """Add explicitly synthetic properties to cpu0 in a copy of the known mock ADT."""
    bus,cpu,width = SAMPLES[label]
    tree = read_adt(blob)
    clocks = identify_clocks(tree)
    if (clocks['cpu']!='/device-tree/cpus/cpu0' or clocks['hz']!={'timebase-frequency':19200000}
            or clocks['missing']!=['bus-frequency','clock-frequency'] or len(blob)!=13680):
        raise ValueError('Unexpected upstream clock input')
    if label=='missinghz':
        return blob
    node = tree[clocks['cpu']]
    def prop(k,v):
        return struct.pack('<32sI',k.encode(),len(v))+v+bytes(-len(v)%4)
    raw = struct.pack('<II',len(node),0)+b''.join(prop(k,v) for k,v in node.items())
    if blob.count(raw)!=1:
        raise ValueError('Boot CPU not unique')
    extra = b''.join(prop(k,v.to_bytes(width,'little')) for k,v in
                     [('bus-frequency',bus),('clock-frequency',cpu)])
    updated = blob.replace(raw,struct.pack('<I',len(node)+2)+raw[4:]+extra)
    node.update({'bus-frequency':bus.to_bytes(width,'little'),'clock-frequency':cpu.to_bytes(width,'little')})
    if len(updated)>16384 or read_adt(updated)!=tree:
        raise ValueError('Unexpected ADT changes')
    return updated


def assembly_helpers(objs):
    from xnu_platform import fragment
    key,body,off,rel = inspect_object((objs/'strncmp.o').read_bytes(),'_strncmp')
    if key!=b'__text' or off!=16 or rel or len(body)>1024:
        raise ValueError('Unexpected strncmp')
    cmp = fragment((objs/'strings.o').read_bytes(),'_strcmp',0,[(0,0x34)],0)
    return {'strcmp':cmp,'strncmp':body}


def expected(label):
    """Independent serial oracle. Only the two positive controls may run XNU identification."""
    from xnu_platform import BASE
    bus,cpu,width = SAMPLES[label]
    timer = 19200000
    size = 13680 if label=='missinghz' else 13680+2*(36+((width+3)&~3))
    if width not in (4,8):
        bus = cpu = 0
    called = label in ('clock32','clock64')
    fields = dict(args=BASE+0x3b000,tree=BASE+0xc000,length=size,cpus=8,running=1,
                  index=0,timer=timer,bus=bus,cpu=cpu,soc_base=0x17000000,called=int(called))
    values = dict(timebase=timer,dec_rate=timer,bus_hz=bus,cpu_hz=cpu,
                  bus_rate=bus,cpu_rate=cpu,cpu_num=2*cpu//bus if called else 0,
                  cpu_den=2,dec_num=1,dec_den=bus//timer,bus_min=bus,bus_max=bus,
                  cpu_min=cpu,cpu_max=cpu)
    fields.update(values if called else dict.fromkeys(values,0))
    return fields


def verify(text,label):
    from xnu_cold import parse_record
    fields = expected(label)
    for key,value in parse_record(text,fields):
        if value!=fields[key]:
            raise ValueError(f'{label} unexpected {key} {value:#x}, expected {fields[key]:#x}')
