"""Apply the resolved UniXNU plan in a disposable XNU tree and build ARM64 objects."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
SOURCES = {
    'bcopy': '_memmove', 'bzero': '_memset', 'memcmp_zero': '_memcmp_zero_ptr_aligned',
    'strnlen': '_strnlen', 'strncmp': '_strncmp', 'WKdmCompress_4k': '_WKdm_compress_4k',
    'WKdmDecompress_4k': '_WKdm_decompress_4k', 'WKdmData': '_hashLookupTable',
    'lz4_encode_arm64': '_lz4_encode_2gb', 'lz4_decode_arm64': '_lz4_decode_asm',
}


def metadata(data):
    """Read ARM64 section and symbol metadata from a locally built object."""
    if len(data)<32:
        raise ValueError("Truncated object")
    magic, cpu, _, kind, count, size, _, _ = struct.unpack_from('<8I', data)
    if (magic,cpu,kind)!=(0xfeedfacf,0x100000c,1) or size>len(data)-32:
        raise ValueError('Expected ARM64 MH_OBJECT')
    pos = 32
    sections, symtab, target = [], None, None
    for _ in range(count):
        if pos+8>32+size:
            raise ValueError('Truncated load command')
        cmd, n = struct.unpack_from('<II',data,pos)
        if n<8 or pos+n>32+size:
            raise ValueError('Load command bounds')
        if cmd==0x19:
            if n<72:
                raise ValueError('Short segment')
            total, = struct.unpack_from('<I',data,pos+64)
            if n!=72+80*total:
                raise ValueError('Bad section count')
            for i in range(total):
                start = pos+72+80*i
                sections.append(struct.unpack_from('<16s16sQQIIII',data,start))
        elif cmd==0x32 and n>=24:  # LC_BUILD_VERSION
            target = struct.unpack_from('<II',data,pos+8)
        elif cmd==2 and n==24:
            symtab = struct.unpack_from('<4I',data,pos+8)
        pos += n
    if pos!=32+size or not symtab:
        raise ValueError('Missing symbol table')
    if target!=(2,17<<16):
        raise ValueError('Expected iOS deployment target 17.0')
    off, num, strings, length = symtab
    if off+16*num>len(data) or strings+length>len(data):
        raise ValueError('Symbol table bounds')
    symbols = []
    for i in range(num):
        name, typ, idx, _, value = struct.unpack_from('<IBBHQ',data,off+16*i)
        if name>=length:
            raise ValueError('String index bounds')
        end = data.find(b'\0',strings+name,strings+length)
        if end<0:
            raise ValueError('Unterminated symbol')
        symbols.append((data[strings+name:end].decode(),typ,idx,value))
    return sections, symbols


def inspect_object(data, symbol, *, private=False):
    """Read the expected defined external symbol and its owning section."""
    sections, symbols = metadata(data)
    for name,typ,idx,value in symbols:
        if name!=symbol or typ!=(0x1f if private else 0xf) or not 1<=idx<=len(sections):
            continue
        key, _, addr, n, at, _, _, relocs = sections[idx-1]
        if not addr<=value<addr+n or at+n>len(data):
            raise ValueError('Symbol outside section')
        return key.rstrip(b'\0'), data[at:at+n], value-addr, relocs
    raise ValueError('Missing symbol '+symbol)


def exercise(obj, name):
    """Only execute relocation-free text from the five locally built leaf objects."""
    import unicorn as uc
    from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                    UC_ARM64_REG_X30, UC_ARM64_REG_SP, UC_ARM64_REG_PC)
    key, code, offset, relocs = obj
    if key!=b'__text' or relocs or len(code)>4096 or offset%4:
        raise ValueError('Expected self-contained text')
    machine = uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
    machine.mem_map(0x10000,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
    machine.mem_write(0x10000,code)
    machine.mem_map(0x20000,8192,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    def call(*args):
        for reg,val in zip((UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2),args):
            machine.reg_write(reg,val)
        machine.reg_write(UC_ARM64_REG_X30,0x10ffc)
        machine.reg_write(UC_ARM64_REG_SP,0x22000)
        machine.emu_start(0x10000+offset,0x10ffc,count=10000)
        if machine.reg_read(UC_ARM64_REG_PC)!=0x10ffc:
            raise ValueError('No return from '+name)
        return machine.reg_read(UC_ARM64_REG_X0)
    a = 0x20040
    raw = bytes(range(256))
    machine.mem_write(a,raw)
    if name=='bcopy':
        call(a+5,a,190)
        ok = machine.mem_read(a,256)==raw[:5]+raw[:190]+raw[195:]
    elif name=='bzero':
        call(a+3,0xa5,200)
        ok = machine.mem_read(a,256)==raw[:3]+bytes([0xa5])*200+raw[203:]
    elif name=='memcmp_zero':
        machine.mem_write(a,bytes(256))
        ok = call(a,256)==0
        machine.mem_write(a+255,b'x')
        ok = ok and call(a,256)!=0
    elif name=='strnlen':
        machine.mem_write(a+1,b'c2q-boot\0')
        ok = call(a+1,32)==8 and call(a+1,3)==3
    elif name=='strncmp':
        machine.mem_write(a,b'kernel-a\0kernel-b\0')
        ok = call(a,a+9,7)==0 and call(a,a+9,8)&0x80000000
    else:
        raise ValueError(name)
    if not ok:
        raise ValueError('Unexpected result: '+name)


def build(source, status, ctx, entry_upstream=None):
    spec = json.loads((ROOT/'xnu-source.json').read_text())
    if status['board']['os']['xnu_revision']!=spec['ref'] or ctx.config.get('XNU_SHENG_PMGR') is not False:
        raise ValueError('Unexpected XNU revision or PMGR policy')
    plan = [Path(p) for p in status['patch_order']]
    if len(plan)!=63 or [p.name for p in plan[-5:-2]]!=[
            'c2q-bootstrap-capacity.patch','sheng-platform-power.patch','zzz-boot-progress.patch']:
        raise ValueError('Unexpected patch order')
    subprocess.run(['git','init','-q'],cwd=source,check=True)
    for i,path in enumerate(plan,1):
        result = subprocess.run(['git','apply','--verbose',path],cwd=source,capture_output=True,text=True)
        if result.returncode or 'Skipped patch' in result.stderr:
            raise ValueError(f'Patch {i} {path.name}: {result.stderr[-1000:]}')
    print('XNU: applied',len(plan),'patches',flush=True)
    import ziglang
    darwin = Path(ziglang.__file__).parent/'lib/libc/include/any-macos-any'
    cc = [sys.executable,'-m','ziglang','cc','-target','aarch64-ios.17.0-none','-ffreestanding',
          '-g0','-Iosfmk','-Ipexpert','-DARM64_BOARD_CONFIG_BCM2837=1','-c']
    out = ROOT/'out/xnu-objects'
    out.mkdir(exist_ok=True)
    written = []
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        folder = Path(tmp)
        subprocess.run([*cc,'-isystem',darwin,ROOT/'early/xnu_layout.c','-o',folder/'layout.o'],cwd=source,check=True)
        print('ARM64: boot_args layout, MAX_CPUS=8, MAX_CPU_CLUSTERS=2 OK')
        for name,symbol in SOURCES.items():
            obj = folder/(name+'.o')
            subprocess.run([*cc,'-x','assembler-with-cpp',f'osfmk/arm64/{name}.s','-o',obj],cwd=source,check=True)
            info = inspect_object(obj.read_bytes(),symbol)
            if name in ('bcopy','bzero','memcmp_zero','strnlen','strncmp'):
                exercise(info,name)
                print(symbol,'emulation OK')
        if entry_upstream:
            import xnu_entry
            xnu_entry.build(source,entry_upstream,folder,ctx)
            (folder/'assym.s').replace(out/'assym.s')
            written.append('out/xnu-objects/assym.s')
        for obj in folder.glob('*.o'):
            obj.replace(out/obj.name)
            written.append('out/xnu-objects/'+obj.name)
    print('Built',len(SOURCES)+2*int(bool(entry_upstream)),'XNU assembly objects. No linked kernel.')
    return sorted(written)


def embed_move():
    """Emit self-contained text only for the separate, local QEMU integration image."""
    obj = (ROOT/'out/xnu-objects/bcopy.o').read_bytes()
    section = inspect_object(obj,'_memmove')
    exercise(section,'bcopy')
    _, code, offset, _ = section
    lines = ['.section .text.xnu_move,"ax"', '.balign 64']
    for i in range(0,len(code),4):
        if i==offset:
            lines += ['.global xnu_move', '.hidden xnu_move', 'xnu_move:']
        lines.append('.byte '+','.join(map(str,code[i:i+4])))
    (ROOT/'out/virt/xnu_move.S').write_text('\n'.join(lines)+'\n')


if __name__=='__main__':
    embed_move()
