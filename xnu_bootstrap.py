"""Exercise only __start through the two bootstrap mappings, never enable the MMU."""
import struct
from xnu_objects import metadata, inspect_object

PAGE = 4096
BLOCK = 2 << 20
POOL = 28 * PAGE
VIRT = 0xfffffff000000000


def relocate(data, base, text, pool, *, cold=False):
    """Resolve only the PAGE21/PAGEOFF12 records on the first CPU's tested path."""
    sections, syms = metadata(data)
    key, raw, entry, count = inspect_object(data,'__start')
    if key!=b'__text' or not count or not raw:
        raise ValueError('Expected relocatable entry text')
    symbols = {name:value for name,typ,idx,value in syms if idx==1 and typ in (14,15)}
    first, stop = symbols['_start_first_cpu'], symbols['common_start']
    vector = symbols['_LowExceptionVectorBase']
    if not (0<=entry<PAGE and vector==PAGE and vector<first<stop<len(raw)):
        raise ValueError('Unexpected entry layout')
    branch = struct.unpack_from('<I',raw,entry)[0]
    if branch != 0x14000000 | ((first-entry)//4):
        raise ValueError('Wrong primary CPU entry branch')
    targets = {'_LowExceptionVectorBase':text+vector, '_bootstrap_pagetables':pool,
               '_excepstack_top':base+0x32000, '_intstack_top':base+0x36000,
               '_arm_init':base+0x38780, '__mh_execute_header':base}
    expected = {(n,k) for n in targets for k in (3,4) if k==3 or n!='_bootstrap_pagetables'}
    end = stop
    if cold:
        # Include common_start through the cold return. The warm branch is never entered.
        end = symbols['arm_init_tramp']-20
        if not stop<end<len(raw) or raw[end-4:end]!=struct.pack('<I',0xd65f03c0):
            raise ValueError('Unexpected cold return')
        extra = {'_sysreg_restore':base+0xa000, '_set_mmu_ttb':base+0x8000,
                 '_ExceptionVectorsBase':base+0xb000, '_cpu_ttep':base+0xa008}
        expected.update((n,k) for n in extra if n!='_set_mmu_ttb' for k in (3,4))
        expected.add(('_set_mmu_ttb',2))
        targets.update(extra)
    code = bytearray(raw)
    _,_,addr,_,_,_,table,n = sections[0]
    if addr or n!=count or table+8*n>len(data):
        raise ValueError('Invalid relocation table')
    for i in range(n):
        off,info = struct.unpack_from('<II',data,table+8*i)
        if not first<=off<end:
            continue
        index, kind = info&0xffffff, info>>28
        if off%4 or index>=len(syms) or ((info>>24)&15)!=(13 if kind in (2,3) else 12):
            raise ValueError('Invalid ARM64 relocation')
        name = syms[index][0]
        if (name,kind) not in expected:
            raise ValueError('Unexpected entry relocation '+name)
        expected.remove((name,kind))
        op, = struct.unpack_from('<I',code,off)
        if kind==2 and op==0x94000000:
            delta = targets[name]-(text+off)
            if delta%4 or not -(1<<27)<=delta<(1<<27):
                raise ValueError('BRANCH26 range')
            op |= (delta//4)&0x3ffffff
        elif kind==3 and (op&0xffffffe0)==0x90000000:
            pages = (targets[name]>>12) - ((text+off)>>12)
            if not -(1<<20)<=pages<(1<<20):
                raise ValueError('PAGE21 range')
            op |= (pages&3)<<29 | ((pages>>2)&0x7ffff)<<5
        elif kind==4 and (op&0xfffffc00)==0x91000000:
            op |= (targets[name]&4095)<<10
        else:
            raise ValueError('Unexpected relocation opcode or addend')
        struct.pack_into('<I',code,off,op)
    if expected:
        raise ValueError('Missing startup relocations')
    return bytes(code),entry,stop,targets


def expected_tables(base,size,pool,virt=VIRT):
    """Independent reference for the 4 KiB L1 roots and 2 MiB L2 blocks."""
    image = bytearray(POOL)
    free = 2*PAGE
    for root,va in ((0,base),(PAGE,virt)):
        for delta in range(0,size,BLOCK):
            slot = root+(((va+delta)>>30)&255)*8
            pointer, = struct.unpack_from('<Q',image,slot)
            if not pointer:
                if free==POOL:
                    return image,True
                pointer = pool+free+3
                struct.pack_into('<Q',image,slot,pointer)
                free += PAGE
            leaf = pointer-3-pool+(((va+delta)>>21)&511)*8
            struct.pack_into('<Q',image,leaf,(base+delta)|0x601)
    return image,False


def simulate(data,mib,base=0x40000000):
    import unicorn as uc
    from unicorn import arm64_const as reg
    if mib not in (512,6144,8192,12288,14336) or base not in (0x40000000,0x180000000,0x180200000):
        raise ValueError('Only fixed virtual test layouts are supported')
    text, args, pool = base+0x4000,base+0x9000,base+0x10000
    code,entry,stop,targets = relocate(data,base,text,pool)
    size = mib<<20
    virt = VIRT+(base % (1<<30))
    expected,exhausted = expected_tables(base,size,pool,virt)
    cpu = uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
    # The object reads only the flags of this synthetic non-cache Mach header.
    cpu.mem_map(base,PAGE,uc.UC_PROT_READ)
    cpu.mem_write(base,struct.pack('<8I',0xfeedfacf,0x100000c,0,2,0,0,0,0))
    cpu.mem_map(text,3*PAGE,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
    cpu.mem_write(text,code)
    cpu.mem_map(args,PAGE,uc.UC_PROT_READ)
    boot = bytearray(1152)
    struct.pack_into('<HH4xQQQQ',boot,0,2,2,virt,base,size,base+0x40000)
    struct.pack_into('<Q',boot,1136,0x42)
    cpu.mem_write(args,bytes(boot))
    cpu.mem_map(pool,POOL,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    cpu.mem_write(pool,b'\xa5'*POOL)
    cpu.reg_write(reg.UC_ARM64_REG_X0,args)
    cpu.emu_start(text+entry,text+stop,count=100000)
    pc = cpu.reg_read(reg.UC_ARM64_REG_PC)
    if exhausted:
        # Confirm the pinned branch-to-self guard immediately before the DSB.
        if pc!=text+stop-12 or cpu.mem_read(pc,4)!=struct.pack('<I',0x14000000):
            raise ValueError('Missing bootstrap exhaustion guard')
    elif pc!=text+stop:
        raise ValueError('Did not reach common_start')
    if cpu.mem_read(pool,POOL)!=expected:
        raise ValueError('Bootstrap page tables differ from reference')
    if (cpu.reg_read(reg.UC_ARM64_REG_VBAR_EL1)!=targets['_LowExceptionVectorBase'] or
            cpu.reg_read(reg.UC_ARM64_REG_SP_EL1)!=virt+targets['_excepstack_top']-base or
            cpu.reg_read(reg.UC_ARM64_REG_SP)!=virt+targets['_intstack_top']-base):
        raise ValueError('Unexpected vector or early stack address')
    for number,value in ((20,args),(22,virt),(23,base),(24,size),(25,pool),(26,0x42),
                         (30,virt+targets['_arm_init']-base)):
        if cpu.reg_read(getattr(reg,'UC_ARM64_REG_X'+str(number)))!=value:
            raise ValueError(f'Unexpected x{number}')
    return 'pool guard OK' if exhausted else 'identity and KVA tables OK'
