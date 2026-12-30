"""Execute the actual AArch64 PE with synthetic UEFI callbacks. No board emulation."""
import struct
import unittest
try:
    import pefile
    import unicorn as uc
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X30, UC_ARM64_REG_SP
except ImportError:
    uc = None

ERR = 1 << 63


def run(stride=48, missing=False, too_big=False, overflow=False):
    pe = pefile.PE('out/c2q.efi')
    image = pe.OPTIONAL_HEADER
    cpu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    cpu.mem_map(image.ImageBase, image.SizeOfImage)
    cpu.mem_write(image.ImageBase, pe.get_memory_mapped_image())
    cpu.mem_map(0x100000, 0x100000)
    def put(addr, fmt, *values):
        cpu.mem_write(addr, struct.pack('<'+fmt,*values))
    system, console, bs, gop, mode, info = range(0x110000,0x116000,4096)
    output, memory, locate, finish = range(0x100000,0x100010,4)
    put(system+64,'Q',console)
    put(system+96,'Q',bs)
    put(console+8,'Q',output)
    put(bs+56,'Q',memory)
    put(bs+320,'Q',locate)
    put(gop+24,'Q',mode)
    put(mode,'IIQQQQ',2,0,info,36,0x91000000,0x2000000)
    put(info,'IIII4II',0,1440,3088,1,0,0,0,0,1472)
    lines = []

    def hook(machine, pc, size, context):
        a,b,c,d,e = [machine.reg_read(UC_ARM64_REG_X0+i) for i in range(5)]
        status = 0
        if pc == output:
            msg = bytes(cpu.mem_read(b,512)).decode('utf-16le','ignore').split(chr(0))[0]
            lines.append(msg)
        elif pc == memory:
            put(a,'Q',90000 if too_big else stride*3)
            put(c,'Q',42)
            put(d,'Q',stride)
            put(e,'I',1)
            if too_big:
                status = ERR+5
            elif stride >= 40:
                put(b,'I4xQQQQ',7,0x80000000,0,2**63 if overflow else 512,8)
                put(b+stride,'I4xQQQQ',0,0x80200000,0,16,0)
                put(b+2*stride,'I4xQQQQ',7,0x80210000,0,32,ERR)
        elif pc == locate:
            if missing:
                status = ERR+14
            else:
                put(c,'Q',gop)
        else:
            raise AssertionError(hex(pc))
        machine.reg_write(UC_ARM64_REG_X0,status)
    put(output,'III',*[0xd65f03c0]*3)
    cpu.hook_add(uc.UC_HOOK_CODE,hook,begin=output,end=locate)
    cpu.reg_write(UC_ARM64_REG_SP,0x1ff000)
    cpu.reg_write(UC_ARM64_REG_X30,finish)
    cpu.reg_write(UC_ARM64_REG_X0,1)
    cpu.reg_write(UC_ARM64_REG_X0+1,system)
    cpu.emu_start(image.ImageBase+image.AddressOfEntryPoint,finish,count=2000000)
    if cpu.reg_read(uc.arm64_const.UC_ARM64_REG_PC) != finish:
        raise AssertionError('EFI did not return')
    return cpu.reg_read(UC_ARM64_REG_X0), ''.join(lines)


@unittest.skipUnless(uc, 'install unicorn and pefile')
class Runtime(unittest.TestCase):
    def test_map(self):
        for stride in (40,48,64):
            status, log = run(stride)
            self.assertEqual(status,0)
            self.assertIn('END pages=512 largest=512',log)
            self.assertIn('1440x3088 pitch_px=1472',log)

    def test_no_gop(self):
        status,log = run(missing=True)
        self.assertIn('END pages=512',log)
        self.assertEqual(status,ERR+14)

    def test_short_stride(self):
        self.assertEqual(run(32)[0],ERR+33)

    def test_overflow(self):
        self.assertEqual(run(overflow=True)[0],ERR+33)

    def test_large_map(self):
        self.assertEqual(run(too_big=True)[0],ERR+5)
