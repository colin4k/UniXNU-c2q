"""Build the pinned XNU ARM64 entry object in a private Linux build directory."""
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

BOOT = {'BA_VIRT_BASE':8, 'BA_PHYS_BASE':16, 'BA_MEM_SIZE':24,
        'BA_TOP_OF_KERNEL_DATA':32, 'BA_BOOT_FLAGS':1136}


def definitions(assembly):
    # Clang may render a single ASCII digit as its character code in .byte.
    lines = assembly.splitlines()
    result = {}
    for i, line in enumerate(lines):
        if not line.startswith('DEFINITION__define__'):
            continue
        label = re.fullmatch(r'DEFINITION__define__(\w+):', line)
        value = re.fullmatch(r'\s*\.(?:ascii\s+"([#$]?-?\d+)"|byte\s+(\d+))\s*',
                             lines[i+1] if i+1<len(lines) else '')
        if not label or not value or label[1] in result:
            raise ValueError('Invalid generated definition '+line)
        number = value[1].lstrip('#$') if value[1] else chr(int(value[2]))
        if not re.fullmatch('-?[0-9]+',number):
            raise ValueError('Invalid generated constant '+line)
        result[label[1]] = int(number)
    return result


def configure(src, work):
    tools = src/'SETUP/config'
    host = work/'SETUP/config'
    host.mkdir(parents=True)
    def run(*args):
        subprocess.run(args, cwd=host, check=True)
    run('bison','-y','-d','-o','parser.c',tools/'parser.y')
    run('flex','--header-file=lexer.yy.h','-o','lexer.yy.c',tools/'lexer.l')
    run('cc','-I.',f'-I{tools}','-DYY_NO_INPUT','parser.c','lexer.yy.c',
        *sorted(tools.glob('*.c')),'-o','config')
    env = dict(os.environ, OBJROOT=str(work), SRCROOT=str(src), SOURCE=str(src/'osfmk'))
    subprocess.run(['tcsh','-f',tools/'doconf','-cpu','ARM64','-soc','bcm2837',
                    '-platform','iPhoneOS','-d',work,'-m',src/'config','-s',src/'osfmk/conf',
                    '-config','DEVELOPMENT'],check=True,cwd=work,env=env)
    flags = next(x for x in (work/'Makefile').read_text().splitlines()
                 if x.startswith('export CONFIG_DEFINES = '))
    return shlex.split(flags.split('=',1)[1])


def build(src, upstream, out, ctx):
    from xnu_bootstrap import simulate, POOL
    if ctx.config.get('XNU_NATIVE_ARCH_TIMER') is not True or ctx.config.get('XNU_ARM64_16K_PAGES'):
        raise ValueError('Expected c2q 4K native timer profile')
    with tempfile.TemporaryDirectory(dir=out) as td:
        work = Path(td)
        options = configure(src,work)
        (work/'san').mkdir()
        for folder in ('memory','coverage'):
            for header in (src/'san'/folder).glob('*.h'):
                shutil.copyfile(header,work/'san'/header.name)
        shutil.copyfile(upstream/'scripts/linux/TargetConditionals.h',work/'TargetConditionals.h')
        dirs = ['osfmk','pexpert','bsd','libkern','iokit','EXTERNAL_HEADERS','.','osfmk/libsa','security']
        # makedefs/MakeInc.def and UniXNU's iPhoneOS 4K configuration.
        flags = '''-target aarch64-ios.17.0-none -ffreestanding -nostdinc -fblocks -DAPPLE
            -DKERNEL -DKERNEL_PRIVATE -DXNU_KERNEL_PRIVATE -DPRIVATE -D__MACHO__=1
            -Dvolatile=__volatile -DXNU_KERN_EVENT_DATA_IS_VLA -DCURRENT_MACHINE_CONFIG_LC=bcm2837
            -DARM64_BOARD_CONFIG_BCM2837 -Darm64 -DARM64 -D__ARM64__ -DLP64 -DPAGE_SIZE_FIXED
            -DVM_KERNEL_LINK_ADDRESS=0xfffffff007004000 -UARM_LARGE_MEMORY -momit-leaf-frame-pointer
            -fno-strict-aliasing -D__API__=v4 -mkernel -include meta_features.h -I. -g0'''.split()
        def compile_arm(*args):
            subprocess.run([sys.executable,'-m','ziglang','cc',*flags,*options,
                            *(f'-I{src/d}' for d in dirs),*args],cwd=work,check=True)
        arm = src/'osfmk/arm64'
        kernel = ['-DMACH_KERNEL_PRIVATE','-DMACH_KERNEL','-DXNU_NATIVE_PAN=0',
                  '-DXNU_BOOT_PROGRESS=0','-O2']
        compile_arm(*kernel,'-S',arm/'genassym.c','-o','gen.s')
        defs = definitions((work/'gen.s').read_text())
        required = dict(BOOT, SR_RESTORE_TCR_EL1=0, PGBYTES=4096, PGSHIFT=12, BOOTSTRAP_TABLE_BYTES=POOL)
        if len(defs)!=138 or any(defs.get(k)!=v for k,v in required.items()):
            raise ValueError('Unexpected ARM64 genassym output')
        (work/'assym.s').write_text(''.join(f'#define {k}{suffix} {v}\n'
                    for k,v in defs.items() for suffix in ('','_NUM')))
        (work/'entry.S').write_text('#include <arm64/start.s>\n'
            '#if ARM_PGSHIFT != 12 || !XNU_NATIVE_ARCH_TIMER\n#error Unexpected profile\n#endif\n')
        compile_arm('-DASSEMBLER','-DXNU_NATIVE_ARCH_TIMER=1','-c','entry.S','-o','start.o')
        compile_arm('-DASSEMBLER','-x','assembler-with-cpp','-c',
                    arm/'machine_routines_asm.s','-o','machine.o')
        compile_arm('-DASSEMBLER','-x','assembler-with-cpp','-c',arm/'cswitch.s','-o','cswitch.o')
        (work/'registers.c').write_text('#include <arm64/proc_reg.h>\n'
            'const unsigned long long boot_constants[] = {TCR_EL1_BOOT, SCTLR_EL1_DEFAULT};\n')
        compile_arm(*kernel,'-c','registers.c','-o','registers.o')
        compile_arm(*kernel,'-c',src/'osfmk/arm/arm_init.c','-o','arm_init.o')
        compile_arm(*kernel,'-c',arm/'arm_vm_init.c','-o','arm_vm_init.o')
        compile_arm(*kernel,'-c',Path(__file__).resolve().parent/'early/platform_layout.c',
                    '-o','platform_layout.o')
        for path,name in ((arm/'cpu.c','cpu.o'),(arm/'machine_routines.c','routines.o'),
                          (src/'osfmk/arm/rtclock.c','rtclock.o'),
                          (src/'osfmk/device/subrs.c','strings.o')):
            compile_arm(*kernel,'-c',path,'-o',name)
        pe = ['-DPEXPERT_KERNEL_PRIVATE','-DXNU_NATIVE_PAN=0','-DXNU_BOOT_PROGRESS=0','-O2']
        compile_arm(*pe,'-c',src/'pexpert/arm/pe_init.c','-o','pe.o')
        # Later iterator code uses allocator type builtins absent from stock Clang.
        # Retain internal variables for the observer without changing SecureDTInit.
        tree = (src/'pexpert/gen/device_tree.c').read_text()
        marker = 'DTInitialized = (DTRootNode != 0);\n}'
        if tree.count(marker)!=1:
            raise ValueError('Unexpected device_tree.c')
        (work/'dt_init.c').write_text(tree[:tree.index(marker)+len(marker)] +
            '\n__attribute__((used)) static const void *retain[] = {&DTSize,&DTEnd,&DTInitialized};\n')
        compile_arm(*pe,'-c','dt_init.c','-o','dt_init.o')
        from xnu_identify import compile_readers
        compile_readers(src,work,compile_arm,pe)
        # Stable relative source path for the nine new objects: avoids embedding
        # the temporary checkout directory in __FILE__ strings (bootargs.o).
        src_alias = work/'xnu-src'
        src_alias.symlink_to(src, target_is_directory=True)
        for path,name,group in (
                ('osfmk/arm/machine_routines_apple.c','machine_routines_apple.o',kernel),
                ('osfmk/kern/debug.c','debug.o',kernel),
                ('osfmk/arm64/loose_ends.c','loose_ends.o',kernel),
                ('osfmk/arm/cpu_common.c','cpu_common.o',kernel),
                ('pexpert/gen/pe_gen.c','pe_gen.o',pe),
                ('pexpert/gen/bootargs.c','bootargs.o',pe),
                ('pexpert/arm/pe_bootargs.c','pe_bootargs.o',pe),
                ('pexpert/arm/pe_identify_machine.c','pe_identify_machine.o',pe)):
            compile_arm(*group,'-c','xnu-src/'+path,'-o',name)
        # Same device_tree.c and crop as dt_view, but a Mach-O object for the linker.
        left = tree.index('\nint\nSecureDTEnterEntry(')
        right = tree.index('\nint\nSecureDTIterateEntries(',left)
        (work/'dt_reader.c').write_text(tree[:left]+tree[right:])
        compile_arm(*pe,'-c','dt_reader.c','-o','dt_reader.o')
        # Static layout checks only; the object is never linked or recorded.
        compile_arm(*kernel,'-c',Path(__file__).resolve().parent/'early/arminit_layout.c',
                    '-o','arminit_layout.o')
        from xnu_queue import compile_queue
        compile_queue(src,work,compile_arm,kernel)
        print('XNU: generated',len(defs),'constants, assembled ARM64 start.o')
        data = (work/'start.o').read_bytes()
        for mib in (512,6144,8192,12288,14336):
            print('XNU entry:',mib,'MiB',simulate(data,mib))
        print('XNU entry: 12 GiB offset bases',simulate(data,12288,base=0x180200000))
        for name in ('assym.s','start.o','machine.o','cswitch.o','registers.o','arm_init.o','arm_vm_init.o',
                     'cpu.o','routines.o','rtclock.o','resident.elf.o','pmap.elf.o','vmboot.elf.o',
                     'proclayout.elf.o','taskboot.elf.o','kthread.elf.o','migration.elf.o','smpwait.elf.o','interlock.elf.o','rearm.elf.o','hotplug.elf.o','switchcalls.elf.o','callouts.elf.o','heap.elf.o','strings.o','pe.o','dt_init.o','dt_view.elf.o','id_view.elf.o'):
            (work/name).replace(out/name)
        for name in ('machine_routines_apple.o','debug.o','pe_gen.o','bootargs.o','pe_bootargs.o',
                     'pe_identify_machine.o','dt_reader.o','loose_ends.o','cpu_common.o'):
            (work/name).replace(out/name)
