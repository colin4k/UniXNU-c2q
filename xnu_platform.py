"""Fixed-layout QEMU experiment for XNU's static Mach-O path. No device inputs."""
import struct
from adt_check import identify_clocks, read_adt
from xnu_objects import metadata, inspect_object
from xnu_cold import OBJS, OUT, arguments, vm_setup

LINK = 0xfffffff007004000
BASE = 0xfffffff008000000
GOT = 0x3d000
STARTS = 0x3e000
POINTERS = 0x3e100
INIT = 0x38780
OBSERVER = 0x39a00
PIXEL = b'BBBBBBBBGGGGGGGGRRRRRRRR\0'
ADDRESSES = {
    '_arm_set_kernel_tbi':0x39000, '_memcpy':0x39110, '_strlen':0x393c0,
    '_cpu_data_init':0x39480, '_PE_init_platform':0x39580, '_SecureDTInit':0x39680,
    '_strlcpy':0x39800, '_ml_page_protection_type':0x39900, '_pe_identify_machine':OBSERVER,
    '_vm_kernel_slide':0x3a000, '_static_kernelcache':0x3a008,
    '_BootArgs':0x3a010, '_page_protection_type':0x3a018, '_RTClockData':0x3a020,
    '_DTRootNode':0x3a040, '_DTSize':0x3a048, '_DTEnd':0x3a050, '_DTInitialized':0x3a058,
    '_PE_state':0x3a100, 'l_.str.17':0x3a300,
    '_const_boot_args':0x3b000, '_percpu_slot_cpu_data':0x3c000,
    '__mh_execute_header':0, 'section$start$__TEXT$__thread_starts':STARTS,
}
INDIRECT = ('__mh_execute_header','section$start$__TEXT$__thread_starts',
            'section$end$__TEXT$__thread_starts','_vm_kernel_slide','_percpu_slot_cpu_data','_RTClockData')


def patch(op, kind, pc, target):
    """Resolve branch, ADRP, ADD and scaled load/store operands for this layout."""
    if kind==0x2d and op in (0x94000000,0x14000000):
        delta = target-pc
        if delta%4==0 and -(1<<27)<=delta<(1<<27):
            return op | ((delta//4)&0x3ffffff)
    if kind in (0x3d,0x5d) and op&0xffffffe0==0x90000000:
        pages = (target>>12)-(pc>>12)
        if -(1<<20)<=pages<(1<<20):
            return op | (pages&3)<<29 | ((pages>>2)&0x7ffff)<<5
    if kind in (0x4c,0x6c):
        form = op&0xfffffc00
        if kind==0x6c and form!=0xf9400000:
            raise ValueError('Unexpected GOT load')
        scales = {0x91000000:1,0x39000000:1,0xb9000000:4,0xb9400000:4,
                  0xf9000000:8,0xf9400000:8}
        if form in scales and target%scales[form]==0:
            return op | (((target&4095)//scales[form])<<10)
    raise ValueError(f'Unexpected relocation at {pc:#x}: {op:#x} {kind:#x}')


def fragment(data,name,at,ranges,count,*,addresses=None):
    """Preserve intra-function distances. Unused paths contain diagnostic traps."""
    targets = ADDRESSES if addresses is None else addresses
    key,code,begin,_ = inspect_object(data,name,private=name=='_arm_init')
    sec,syms = metadata(data)
    table,n = sec[0][-2:]
    if key!=b'__text' or table+8*n>len(data) or begin+ranges[-1][1]>len(code):
        raise ValueError('Unexpected text layout for '+name)
    buf = bytearray(struct.pack('<I',0xd4200000)*(ranges[-1][1]//4))
    for left,right in ranges:
        buf[left:right] = code[begin+left:begin+right]
    seen = set()
    pending = None
    for i in range(n):
        offset,info = struct.unpack_from('<II',data,table+8*i)
        offset -= begin
        if not any(left<=offset<right for left,right in ranges):
            continue
        kind,idx = info>>24,info&0xffffff
        if kind==0xa4:
            if pending or name!='_PE_init_platform' or offset not in (0xc8,0xcc) or idx!=0x98:
                raise ValueError('Unexpected addend')
            pending = (offset,idx)
            continue
        if idx>=len(syms) or offset%4 or offset in seen:
            raise ValueError('Invalid platform relocation')
        sym = syms[idx][0]
        if addresses is None and kind in (0x5d,0x6c) and sym in INDIRECT:
            target = GOT+8*INDIRECT.index(sym)
        elif kind not in (0x5d,0x6c) and sym in targets:
            target = targets[sym]
        else:
            raise ValueError('Unexpected symbol '+sym)
        if pending:
            if pending[0]!=offset or sym!='_PE_state':
                raise ValueError('Incorrect ADDEND pair')
            target += pending[1]
            pending = None
        op, = struct.unpack_from('<I',buf,offset)
        struct.pack_into('<I',buf,offset,patch(op,kind,at+offset,target))
        seen.add(offset)
    if pending or len(seen)!=count:
        raise ValueError('Missing relocation for '+name)
    return bytes(buf)


def pointers():
    # Two plain test data references, eight bytes apart, at a four-byte stride.
    def encode(addr):
        return (addr&((1<<43)-1)) | ((addr>>56)<<43)
    return struct.pack('<QQ',encode(LINK+0x9000)|(2<<51),encode(LINK+0xc000))


def got(chain):
    targets = dict(ADDRESSES)
    targets[INDIRECT[2]] = STARTS+(8 if chain else 0)
    return struct.pack('<6Q',*(BASE+targets[n] for n in INDIRECT))


def platform_args(tree,identify=False):
    buf = bytearray(arguments(tree,identify=identify))
    struct.pack_into('<Q',buf,8,BASE)
    struct.pack_into('<Q',buf,96,BASE+0xc000)
    buf[108:116] = b'c2q-lab\0'
    return bytes(buf)


def build_fragments(tree):
    clocks = identify_clocks(read_adt(tree))
    if clocks['missing']:
        print('Base platform samples stop before pe_identify_machine. Missing ADT properties on',
              clocks['cpu'],', '.join(clocks['missing']))

    def read(name):
        return (OBJS/(name+'.o')).read_bytes()
    pieces = {}
    pieces[INIT] = fragment(read('arm_init'),'_arm_init',INIT,[(0,0xf4),(0x578,0x5c0)],20)
    pieces[0x39000] = vm_setup(read('arm_vm_init'))
    for obj,sym,start in [('bcopy','_memcpy',0x39100),('strnlen','_strlen',0x39300)]:
        key,text,entry,relo = inspect_object(read(obj),sym)
        if key!=b'__text' or relo or start+entry!=ADDRESSES[sym]:
            raise ValueError('Unexpected standalone function '+sym)
        pieces[start] = text
    # The vm_initialized=true path and the fileset path are outside this fixture.
    for obj,sym,ranges,n in [('cpu','_cpu_data_init',[(0,0xdc)],2),
                             ('pe','_PE_init_platform',[(0,0x24),(0x40,0xe4)],14),
                             ('dt_init','_SecureDTInit',[(0,0x38)],8),
                             ('strings','_strlcpy',[(0,0x70)],3),
                             ('routines','_ml_page_protection_type',[(0,8)],0)]:
        at = ADDRESSES[sym]
        pieces[at] = fragment(read(obj),sym,at,ranges,n)
    if PIXEL not in read('pe'):
        raise ValueError('Unexpected PE pixel format')
    lines = []
    end = INIT
    for at,blob in sorted(pieces.items()):
        if at<end or at+len(blob)>OBSERVER:
            raise ValueError('Platform text overlap')
        lines.append(f'.org {at:#x}')
        if at==ADDRESSES['_SecureDTInit']:
            lines.extend(['#ifdef TEST_IDENTIFY','b SecureDTInit','#else'])
        lines += ['.byte '+','.join(map(str,blob[i:i+32])) for i in range(0,len(blob),32)]
        if at==ADDRESSES['_SecureDTInit']:
            lines.append('#endif')
        end = at+len(blob)
    (OUT/'platform.inc').write_text('\n'.join(lines)+'\n')


def expected(chain):
    a,b = (BASE+0x9000,BASE+0xc000) if chain else struct.unpack('<QQ',pointers())
    return dict(identify_arg=BASE+0x3b000, slide=BASE-LINK, static_chain=int(chain),
                ref_args=a, ref_tree=b, boot_args=BASE+0x3b000, compared=1152,
                cpu_flags=0, signal=0x80000000, rtc_pop=0xffffffffffffffff,
                clock=BASE+0x3a020, sleep_token=0x50535553, pmap_cpu=0xffffffff,
                initialized=1, pe_tree=BASE+0xc000, pe_size=13680, pe_args=BASE+0x3b000,
                pixel_bytes=25, root=BASE+0xc000, end=BASE+0xc000+13680, size=13680,
                dt_initialized=1, call_return=BASE+0x39664, sctlr=0x3454593d, protection=0)


def verify_platform(text, chain):
    from xnu_cold import parse_record
    fields = expected(chain)
    for name,value in parse_record(text,fields):
        if value!=fields[name]:
            raise ValueError(f'Unexpected {name} in platform record: {value:#x}')
