"""Boot freestanding and EFI probes separately on QEMU virt, without disks or network."""
import argparse
import build_manifest
import xnu_timer
import xnu_queue
import xnu_context
import os
import re
import subprocess
import sys
import time
import selectors
from pathlib import Path
from check_map import check
from xnu_identify import SAMPLES, verify as verify_identify

ROOT = Path(__file__).resolve().parent


# ESR_EL1 and FAR_EL1 for a synchronous exception at the current EL.
FAULTS = {
    'ro': (0x9600004f, 0x80001000),
    'gap': (0x96000007, 0x80002000),
    'xn': (0x8600000f, 0x80000000),
}


def verify_abort(label, text):
    m = re.search(r'\nMMU OK\nFAULT slot=0*4 esr=([0-9a-f]{16}) offset=[0-9a-f]{16} '
                  r'far_raw=([0-9a-f]{16})\nFAULT END\n\Z', text)
    if not m or tuple(int(v, 16) for v in m.groups()) != FAULTS[label]:
        raise ValueError('Unexpected MMU exception: ' + text[-400:])


def profile(mib, efi=None, display=False, trap=False, split=False, fault=None, badargs=False,
            upstream=False, xnu=False, cold=None, **_):
    """Return the report label and repository-relative image for a scenario."""
    label = 'virt' if not efi else 'ramfb' if display else 'headless'
    if cold is not None:
        label = cold
    if upstream or xnu:
        label = "xnu" if xnu else "upstream"
    if badargs:
        label = "badargs"
    if fault:
        label = fault
    high = mib == 6144 and not (efi or split or trap or fault or badargs)
    if high:
        label = 'high'
    if split:
        label = 'split'
    if trap:
        label = 'trap'
    if efi:
        target = 'out/c2q.efi'
    elif cold is not None:
        target = 'out/virt/'+label+'.elf'
    else:
        target = 'out/virt/'+label+'.bin'
    return label, target


def boot(mib, efi=None, display=False, bios_dir=None, trap=False, split=False, fault=None, badargs=False, upstream=False, xnu=False, cold=None, timer_hz=None, *, trace=None):
    if sum(map(bool, (efi, trap, split, fault, badargs, upstream, xnu, cold))) > 1 or (fault and fault not in FAULTS):
        raise ValueError('Invalid QEMU scenario')
    context = cold in xnu_context.CASES
    queue = context or cold in xnu_queue.CASES
    timer = queue or cold in xnu_timer.CASES
    if (timer and timer_hz not in xnu_timer.RATES) or (not timer and timer_hz is not None):
        raise ValueError('Invalid QEMU counter selection')
    if cold is not None:
        if cold not in ('cold','coldfault','platform','platformempty',*SAMPLES,*xnu_timer.CASES,*xnu_queue.CASES,*xnu_context.CASES) or mib!=512:
            raise ValueError('Unknown XNU cold scenario')
    if upstream or xnu:
        if mib!=512:
            raise ValueError("The mock ADT requires 512 MiB")
    label, target = profile(mib, efi=efi, display=display, trap=trap, split=split, fault=fault,
                            badargs=badargs, upstream=upstream, xnu=xnu, cold=cold)
    image = build_manifest.require([target])[target]
    command = ['qemu-system-aarch64','-machine','virt,acpi=off','-cpu','cortex-a72',
               '-m',str(mib),'-nic','none','-nographic','-monitor','none','-no-reboot']
    if bios_dir:
        command.extend(['-L',bios_dir])
    if timer:
        command[command.index('-machine')+1] += ',gic-version=3'
        command[command.index('-cpu')+1] += f',cntfrq={timer_hz}'
        if queue:
            # Host stalls must not collapse distinct guest deadlines into one IRQ.
            command.extend(['-icount','shift=3,align=off,sleep=off'])
        xnu_timer.check_machine(command)
    if trace is not None:
        path,filters = trace
        command.extend(['-d','exec,nochain','-dfilter',filters,'-D',str(path)])
    if efi:
        command.extend(['-bios',efi,'-kernel',str(image)])
        if display:
            command.extend(['-device','ramfb'])
    elif cold:
        command.extend(['-kernel',str(image)])
    else:
        command.extend(['-kernel',str(image)])
    end = b'VIRT END' if not efi else b'bytes=' if display else b'GOP unavailable'
    if trap or fault:
        end = b'FAULT END'
    if badargs:
        end = b'ARGS REJECTED'
    if cold:
        end = b'COLD END'
    if timer:
        label += f'-{timer_hz}'
    log = bytearray()
    until = time.monotonic()+45
    with subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                          stdin=subprocess.DEVNULL) as child, selectors.DefaultSelector() as sel:
        try:
            sel.register(child.stdout,selectors.EVENT_READ)
            while time.monotonic()<until and len(log)<131072:
                if not sel.select(1):
                    continue
                chunk = os.read(child.stdout.fileno(),4096)
                if not chunk:
                    break
                log.extend(chunk)
                if b"HANDOFF FAILED" in log or (badargs and b"VIRT END" in log):
                    break
                if b"FAULT END" in log and not (trap or fault):
                    break
                if end in log and b'\n' in log[log.index(end):]:
                    break
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
            (ROOT/f'out/{label}-{mib}.log').write_bytes(log)
    text = log.decode(errors='replace').replace('\r','')
    if context:
        xnu_context.verify(text,cold,timer_hz)
        print(label,'XNU thread context and register checks OK')
        return
    if queue:
        xnu_queue.verify(text,cold,timer_hz)
        print(label,'XNU timer interrupt, expiry order and rearm OK')
        return
    if timer:
        xnu_timer.verify(text,cold,timer_hz)
        print(label,'XNU decrementer and two GICv3 timer IRQs OK')
        return
    if cold in SAMPLES:
        verify_identify(text,cold)
        print(cold, 'XNU SecureDT iteration and guarded clock identification OK')
        return
    if cold in ('platform','platformempty'):
        from xnu_platform import verify_platform
        verify_platform(text,cold=='platform')
        print(cold, 'XNU slide, boot arguments, CPU data and SecureDTInit OK')
        return
    if cold:
        from xnu_cold import verify
        verify(text,cold=='coldfault')
        print(label, 'XNU MMU, arm_init prefix, ADT and translation checks OK')
        return
    if trap:
        m = re.fullmatch(r'FAULT slot=0*4 esr=0*f20000c2 offset=([a-f0-9]{16}) far_raw=[a-f0-9]{16}\nFAULT END\n', text)
        if not m:
            raise ValueError(text[-400:])
        offset = int(m[1], 16)
        brk = (0xd4200000 | (0xc2 << 5)).to_bytes(4, 'little')
        if offset % 4 or image.read_bytes()[offset:offset+4] != brk:
            raise ValueError('ELR does not identify the test BRK')
        print('EL1 trap OK', hex(offset))
        return
    banks = [(int(a,16),int(b,16)) for a,b in re.findall(r'^BANK (\w+) (\w+)$',text,re.M)]
    second = {'split': 0x40400000, 'high': 0x180000000}.get(label, 0x40210000)
    if not efi:
        evidence = f"MACHO pc=0000000100000200 phys={second+12*4096:016x}\n"
        expected = 'ARGS REJECTED\n' if badargs else 'MACHO RETURN OK\nMMU OK\n'
        if xnu:
            evidence = 'XNU MEMMOVE OK\n'+evidence
        if upstream or xnu:
            expected = 'UNIXNU ADT OK\n'+expected
        if evidence+expected not in text:
            raise ValueError('Mach-O handoff mismatch: ' + text[-400:])
    if not efi and (f"PAGES 0000000040200000 {second:016x}" not in text.splitlines()
                    or "READBACK OK" not in text.splitlines()):
        raise ValueError("Unexpected page allocation: " + text[-400:])
    if end not in log or banks != [(0x40000000,mib<<20)]:
        raise ValueError((label,banks,text[-400:]))
    if fault:
        verify_abort(fault, text)
    if efi:
        summary = check(text,{'fixed':[], 'unresolved':[]}, handoff=True)
        if not 0 < summary['conventional_pages'] <= mib*256 or 'FDT END' not in text:
            raise ValueError('Invalid EFI map')
        if display:
            match = re.search(r'(\d+)x(\d+) pitch_px=(\d+) format=([01])\nbase=0x([a-f0-9]+) bytes=(\d+)',text)
            if not match or int(match[3])<int(match[1]) or int(match[6])<4*int(match[3])*int(match[2]):
                raise ValueError('Invalid GOP geometry')
    print(label, mib, 'MiB OK')


def scenarios(args):
    """List every boot() call for one command line, in execution order."""
    items = []
    if args.context:
        for rate in xnu_timer.RATES:
            for case in xnu_context.CASES:
                items.append(dict(mib=512, cold=case, timer_hz=rate))
    if args.queue:
        for rate in xnu_timer.RATES:
            for case in xnu_queue.CASES:
                items.append(dict(mib=512, cold=case, timer_hz=rate))
    if args.timer:
        for rate in xnu_timer.RATES:
            for case in xnu_timer.CASES:
                items.append(dict(mib=512, cold=case, timer_hz=rate))
    if args.identify:
        for sample in SAMPLES:
            items.append(dict(mib=512, cold=sample))
    if args.platform:
        items.append(dict(mib=512, cold='platform'))
        items.append(dict(mib=512, cold='platformempty'))
    if args.cold:
        items.append(dict(mib=512, cold='cold'))
        items.append(dict(mib=512, cold='coldfault'))
    if args.xnu:
        items.append(dict(mib=512, xnu=True))
    if args.upstream or args.xnu:
        items.append(dict(mib=512, upstream=True))
    items.append(dict(mib=512, trap=True))
    items.append(dict(mib=512, split=True))
    items.append(dict(mib=512, badargs=True))
    items.append(dict(mib=6144))
    for case in FAULTS:
        items.append(dict(mib=512, fault=case))
    for size in (512,768):
        items.append(dict(mib=size))
        items.append(dict(mib=size, efi=args.efi, display=size==512, bios_dir=args.bios_dir))
    return items


def targets(items):
    result = []
    for item in items:
        target = profile(**item)[1]
        if target not in result:
            result.append(target)
    return result



def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--efi', default=os.getenv('QEMU_EFI','/usr/share/qemu-efi-aarch64/QEMU_EFI.fd'))
    parser.add_argument('--bios-dir')
    parser.add_argument('--upstream', action='store_true')
    parser.add_argument('--xnu', action='store_true')
    parser.add_argument('--cold',action='store_true',help='include XNU cold entry and intentional fault')
    parser.add_argument('--platform',action='store_true',help='include static chain and empty table')
    parser.add_argument('--identify',action='store_true',help='include guarded XNU clock samples')
    parser.add_argument('--timer',action='store_true',help='exercise XNU native timer with GICv3')
    parser.add_argument('--queue',action='store_true',help='exercise XNU callouts and running timers')
    parser.add_argument('--context',action='store_true',help='exercise XNU context switching, ASTs and SMP probes')
    parser.add_argument('--arminit',action='store_true',help='include fixed-layout XNU arm_init chain images')
    return parser


def run(args):
    items = scenarios(args)
    todo = targets(items)
    smp_images = []
    if args.context:
        import xnu_smp
        smp_images = xnu_smp.images()
        todo = smp_images + [target for target in todo if target not in smp_images]
    arm = None
    if args.arminit:
        import xnu_arminit as arm
        extra = [target for target in arm.images() if target not in todo]
        todo = todo + extra
    build_manifest.require(todo)
    if args.context:
        import xnu_smp
        xnu_smp.run()
    for item in items:
        boot(**item)
    if args.arminit:
        arm.run()


if __name__ == '__main__':
    try:
        run(build_parser().parse_args())
    except build_manifest.StaleBuild as exc:
        print(exc,file=sys.stderr)
        sys.exit(1)
