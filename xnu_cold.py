"""Package the pinned XNU cold path and our diagnostic endpoint as a QEMU-only ELF."""
from pathlib import Path
import re
import struct
import subprocess
import sys
import build_manifest
from xnu_bootstrap import PAGE, POOL, VIRT, relocate
from xnu_objects import inspect_object, metadata

ROOT = Path(__file__).resolve().parent
OBJS = ROOT/'out/xnu-objects'
OUT = ROOT/'out/virt'
RAM = 0x40000000
SIZE = 512 << 20
IDENTIFY_TOP = RAM + 0x80000  # shared by the boot arguments and linker guard


def read_constants(data):
    key, section, offset, relocs = inspect_object(data,'_boot_constants')
    if key!=b'__const' or offset or relocs or len(section)!=16:
        raise ValueError('Unexpected boot constant section')
    tcr,sctlr = struct.unpack('<QQ',section)
    if (tcr,sctlr)!=(0x22a51a251a,0x3454593d):
        raise ValueError('Unexpected pinned ARM64 control registers')
    return tcr,sctlr


def helper(data):
    key, section, off, _ = inspect_object(data,'_set_mmu_ttb')
    sections,syms = metadata(data)
    end = next(v for n,t,i,v in syms if n=='_set_aux_control' and t==15 and i==1)
    if key!=b'__text' or end-off!=16 or off%4:
        raise ValueError('Unexpected TTBR0 helper layout')
    table,n = sections[0][-2:]
    if table+8*n>len(data) or any(off<=struct.unpack_from('<I',data,table+i*8)[0]<end
                                  for i in range(n)):
        raise ValueError('TTBR0 helper has relocations')
    body = section[off:end]
    if body!=struct.pack('<4I',0xd5033b9f,0xd5182000,0xd5033fdf,0xd65f03c0):
        raise ValueError('Unexpected TTBR0 helper')
    return body


def vm_setup(data):
    """Match the C table allocation to genassym and the pinned TBI configuration."""
    _,syms = metadata(data)
    addresses = {name:(idx,v) for name,typ,idx,v in syms if typ==15}
    section,first = addresses['_bootstrap_pagetables']
    if first%PAGE or addresses['_avail_end']!=(section,first+POOL):
        raise ValueError('Inconsistent bootstrap pool in arm_vm_init.o')
    key,text,start,_ = inspect_object(data,'_arm_set_kernel_tbi')
    if (key!=b'__text' or addresses['_arm_vm_init']!=(1,start+4) or
            text[start:start+4]!=struct.pack('<I',0xd65f03c0)):
        raise ValueError('Expected the pinned no-op arm_set_kernel_tbi')
    return text[start:start+4]


def init_prefix(data):
    """Stop at the first call in the pinned private-external _arm_init symbol."""
    key, section, off, _ = inspect_object(data,'_arm_init',private=True)
    sections,syms = metadata(data)
    table,n = sections[0][-2:]
    if key!=b'__text' or table+8*n>len(data) or off%4:
        raise ValueError('Invalid arm_init layout')
    records = []
    for i in range(n):
        site,info = struct.unpack_from('<II',data,table+i*8)
        if off<=site<=off+40:
            idx = info&0xffffff
            if idx>=len(syms):
                raise ValueError('Invalid arm_init symbol index')
            records.append((site-off,info>>24,syms[idx][0]))
    if records!=[(40,0x2d,'_arm_set_kernel_tbi')] or section[off+40:off+44]!=struct.pack('<I',0x94000000):
        raise ValueError('Unexpected first arm_init call')
    # cold.S resolves the BL to the compiler-generated arm_set_kernel_tbi.
    return section[off:off+40]


def arguments(tree,identify=False):
    if len(tree) not in ((13680,13760,13768) if identify else (13680,)):
        raise ValueError('Expected the pinned 512 MiB mock tree')
    args = bytearray(1152)
    struct.pack_into('<HH4xQQQQ',args,0,2,2,VIRT,RAM,SIZE,IDENTIFY_TOP if identify else RAM+0x40000)
    struct.pack_into('<QI',args,96,VIRT+0xc000,len(tree))
    struct.pack_into('<QQ',args,1136,0x42,SIZE)
    return bytes(args)


def expected_values(tree, fault):
    # The serial record includes two address translations, one failed
    # translation and the observed state at the first C call boundary.
    total = 0
    for byte in tree:
        total = (total*33+byte)&0xffffffffffffffff
    tcr,sctlr = read_constants((OBJS/'registers.o').read_bytes())
    return dict(args=VIRT+0x9000,init=VIRT+0x38780,sctlr=sctlr,tcr=tcr,
                ttbr0=RAM+0x10000,ttbr1=RAM+0x11000,mair=0x0c0804ff00bb44ff,
                vbar=VIRT+0xb000,sp=VIRT+0x36000-192,
                args_pa=RAM+0x9000,init_pa=RAM+0x38000,virt=VIRT,phys=RAM,size=SIZE,
                tree=VIRT+0xc000,length=len(tree),first=int.from_bytes(tree[:8],'little'),
                last=int.from_bytes(tree[-8:],'little'),compared=len(tree),outside=13,
                esr=0x96000006 if fault else 0,far=VIRT+SIZE if fault else 0,
                elr=VIRT+0x38900 if fault else 0,checksum=total,call_return=VIRT+0x387ac)


def parse_record(text, expected):
    lines = text.splitlines()
    if (len(lines)!=len(expected)+1 or lines[-1]!='COLD END' or
            any(not re.fullmatch('[a-f0-9]{16}',line) for line in lines[:-1])):
        raise ValueError('Incomplete cold boot record: '+text[-250:])
    return zip(expected,(int(line,16) for line in lines[:-1]))


def verify(text, fault):
    tree = (ROOT/'out/integration/mock.adt').read_bytes()
    expected = expected_values(tree,fault)
    for name,value in parse_record(text,expected):
        if name in ('args_pa','init_pa'):
            value &= 0x0000fffffffff001  # PA page and PAR_EL1.F
        if name=='outside':
            value &= 0x7f  # PAR_EL1.F plus the translation fault status
        if value!=expected[name]:
            raise ValueError(f'Unexpected {name} in cold boot record: {value:#x}')


def build(platform=False,identify=False,timer=False,queue=False,context=False):
    queue = queue or context
    timer = timer or queue
    identify = identify or timer
    platform = platform or identify
    build_manifest.begin('cold', {'platform':platform, 'identify':identify, 'timer':timer,
                                  'queue':queue, 'context':context})
    OUT.mkdir(parents=True,exist_ok=True)
    text,entry,_,targets = relocate((OBJS/'start.o').read_bytes(),RAM,RAM+0x4000,
                                    RAM+0x10000,cold=True)
    tcr,_ = read_constants((OBJS/'registers.o').read_bytes())
    tree = (ROOT/'out/integration/mock.adt').read_bytes()
    fragments = {'start':text, 'tree':tree, 'args':arguments(tree),
                 'ttb':helper((OBJS/'machine.o').read_bytes())}
    fragments['tbi'] = vm_setup((OBJS/'arm_vm_init.o').read_bytes())
    fragments['init'] = init_prefix((OBJS/'arm_init.o').read_bytes())
    if targets['_arm_init']!=RAM+0x38780 or len(text)>4*PAGE:
        raise ValueError('Unexpected startup addresses')
    labels = [('cold',VIRT,[]),('coldfault',VIRT,['-DTEST_COLD_FAULT'])]
    if platform:
        import xnu_platform as lab
        lab.build_fragments(tree)
        fragments.update(platform_args=lab.platform_args(tree),got_chain=lab.got(True),
                         got_empty=lab.got(False),references=lab.pointers())
        labels.extend([('platform',lab.BASE,['-DTEST_PLATFORM','-DTEST_CHAIN']),
                       ('platformempty',lab.BASE,['-DTEST_PLATFORM'])])
    # Zig 0.13 may cache assembly without tracking changes to included .inc
    # files. Feed it one complete source, including the newly generated tree.
    source = (ROOT/'early/cold.S').read_text()
    if platform:
        for name in ('platform.S','platform_data.S'):
            source = source.replace(f'#include "{name}"',(ROOT/'early'/name).read_text())
        source = source.replace('#include "platform.inc"',(OUT/'platform.inc').read_text())
    if identify:
        import xnu_identify as ident
        source = source.replace('#include "identify.S"',(ROOT/'early/identify.S').read_text())
        fragments.update(ident.assembly_helpers(OBJS))
        labels.extend((name,lab.BASE,['-DTEST_PLATFORM','-DTEST_CHAIN','-DTEST_IDENTIFY'])
                      for name in ident.SAMPLES)
        (OUT/'identify.ld').write_text("""ENTRY(_start)
SECTIONS {
    . = 0x40000000;
    .text : { *(.text) *(.text.*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) *(__DATA*) }
    .bss : { *(.bss*) *(COMMON) }
    ASSERT(. <= %s, "identify image overflow")
}
""" % hex(IDENTIFY_TOP))
    if timer:
        import xnu_timer as irq
        source = source.replace('#include "timer.S"',(ROOT/'early/timer.S').read_text())
        fragments.update(irq.routines(OBJS))
        for name in irq.CASES:
            flags = ['-DTEST_PLATFORM','-DTEST_CHAIN','-DTEST_IDENTIFY','-DTEST_TIMER']
            if name=='irqhold':
                flags.append('-DTEST_HOLD')
            labels.append((name,lab.BASE,flags))
    if queue:
        import xnu_queue
        source = source.replace('#include "queue.S"',(ROOT/'early/queue.S').read_text())
        for name in xnu_queue.CASES:
            flags = ['-DTEST_PLATFORM','-DTEST_CHAIN','-DTEST_IDENTIFY','-DTEST_TIMER','-DTEST_QUEUE']
            if name=='irqcancel':
                flags.append('-DTEST_CANCEL')
            if name=='irqrun':
                flags.append('-DTEST_RUNNING')
            labels.append((name,lab.BASE,flags))
    if context:
        import xnu_context as ctx
        import xnu_smp
        xnu_smp.build()
        source = source.replace('#include "context.S"',(ROOT/'early/context.S').read_text())
        fragments.update(ctx.routines((OBJS/'cswitch.o').read_bytes()))
        for name in ctx.CASES:
            flags = ['-DTEST_PLATFORM','-DTEST_CHAIN','-DTEST_IDENTIFY','-DTEST_TIMER',
                     '-DTEST_QUEUE','-DTEST_CONTEXT']
            flags.append(f'-DCTX_MODE={ctx.CASES.index(name)}')
            if name in ctx.KWORKERS:
                flags.append('-DTEST_KWORKER')
            if name in ('ctxktask','ctxktaskvm',*ctx.KWORKERS):
                flags.append('-DTEST_KTASK')
            if name in ctx.BOOT:
                flags.append('-DTEST_VMBOOT')
            if name in ctx.PMAP:
                flags.append('-DTEST_PMAP')
            if name in ctx.RESIDENT:
                flags.append('-DTEST_RESIDENT')
            if name in ctx.VM_CASES:
                flags.append('-DTEST_VM')
            if name in ctx.IRQ_IPC + ctx.DUAL[2:] + ctx.CHAIN[2:] + ctx.IRQ_CONTENTION:
                flags.append('-DTEST_IPC_IRQ')
            if name in ctx.DEADLINES:
                flags.append('-DTEST_DEADLINES')
            if name=='ctxidle' or name in ctx.DEADLINES:
                flags.append('-DTEST_IDLE')
            if name in ('ctxirq','ctxwaking','ctxslice','ctxwake','ctxequal'):
                flags.append('-DTEST_PREEMPT')
            labels.append((name,lab.BASE,flags))
    # Keep the ELF headers out of QEMU's address space and all code in virt RAM.
    (OUT/'cold.ld').write_text(f'ENTRY(_start)\nSECTIONS {{ . = {RAM:#x}; .text : {{ *(.text) }} }}\n')
    zig = [sys.executable,'-m','ziglang']
    outputs = []
    for label,virt,flags in labels:
        inputs = fragments.copy()
        script,extra = OUT/'cold.ld',[]
        if '-DTEST_IDENTIFY' in flags:
            sample = 'missinghz' if '-DTEST_TIMER' in flags else label
            active = ident.clock_tree(tree,sample)
            inputs.update(tree=active,platform_args=lab.platform_args(active,identify=True))
            script = OUT/'identify.ld'
            extra = [OBJS/'dt_view.elf.o',OBJS/'id_view.elf.o']
        if '-DTEST_QUEUE' in flags:
            unit = 'switchcalls.elf.o' if '-DTEST_CONTEXT' in flags else 'callouts.elf.o'
            extra.extend([OBJS/unit,OBJS/'heap.elf.o'])
        if '-DTEST_RESIDENT' in flags:
            extra.append(OBJS/'resident.elf.o')
        if '-DTEST_PMAP' in flags:
            extra.append(OBJS/'pmap.elf.o')
        if '-DTEST_VMBOOT' in flags:
            extra.append(OBJS/'vmboot.elf.o')
        if '-DTEST_KWORKER' in flags:
            extra.append(OBJS/'kthread.elf.o')
        if '-DTEST_KTASK' in flags:
            extra.extend([OBJS/'taskboot.elf.o',OBJS/'proclayout.elf.o'])
        variant = source
        for key,data in inputs.items():
            rows = ['.byte '+','.join(map(str,data[i:i+32])) for i in range(0,len(data),32)]
            variant = variant.replace(f'#include "{key}.inc"','\n'.join(rows))
        asm = OUT/(label+'_source.S')
        asm.write_text(variant)
        subprocess.run([*zig,'cc','-target','aarch64-freestanding-none','-g0','-DQEMU_VIRT_ONLY',
                        f'-DENTRY_OFFSET={entry}',f'-DTCR_BOOT={tcr}',f'-DKVA={virt}',f'-DRAM={RAM}',
                        *flags,'-c',asm,'-o',OUT/(label+'.o')],check=True)
        subprocess.run([*zig,'ld.lld','-T',script,'-e','_start',OUT/(label+'.o'),*extra,
                        '-o',OUT/(label+'.elf')],check=True)
        elf = (OUT/(label+'.elf')).read_bytes()
        if elf.count(inputs['tree'])!=1 or text not in elf:
            raise ValueError(f'Stale tree or entry in {label}.elf')
        outputs.append('out/virt/'+label+'.elf')
    build_manifest.finish('cold', outputs)


if __name__=='__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--platform',action='store_true')
    parser.add_argument('--identify',action='store_true')
    parser.add_argument('--timer',action='store_true')
    parser.add_argument('--queue',action='store_true')
    parser.add_argument('--context',action='store_true')
    args = parser.parse_args()
    try:
        build(args.platform,args.identify,args.timer,args.queue,args.context)
    except build_manifest.StaleBuild as exc:
        print(exc,file=sys.stderr)
        sys.exit(1)
