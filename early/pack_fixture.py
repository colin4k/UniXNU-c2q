"""Wrap our relocation-free AArch64 .text in a small static Mach-O for QEMU."""
import argparse
import struct
from pathlib import Path

BASE = 0x100000000
ENTRY = 512


def pack(code):
    if not code or len(code)%4 or len(code)>4096-ENTRY:
        raise ValueError('Bad fixture code size')

    def segment(name, offset, length, protection):
        return struct.pack('<II16sQQQQIIII', 0x19, 72, name, BASE+offset, 4096,
                           offset, length, protection, protection, 0, 0)

    thread = bytearray(288)
    struct.pack_into('<4I', thread, 0, 5, 288, 6, 68)
    struct.pack_into('<Q', thread, 272, BASE+ENTRY)
    cmds = segment(b'__TEXT', 0, ENTRY+len(code), 5) + segment(b'__DATA', 4096, 8, 3) + thread
    header = struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 2, 3, len(cmds), 1, 0)
    return ((header+cmds).ljust(ENTRY, b'\0')+code).ljust(4096,b'\0')+struct.pack('<Q',0xc2)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', type=Path)
    parser.add_argument('--adt', action='store_true')
    args = parser.parse_args()
    out = Path('out/virt')
    image = Path('out/integration/mock.adt').read_bytes() if args.adt else pack((out/'payload.bin').read_bytes())
    if args.check:
        if args.check.read_bytes().count(image) != 1:
            raise SystemExit(f'{args.check}: embedded fixture mismatch')
        raise SystemExit(0)
    if not args.adt:
        (out/'fixture.macho').write_bytes(image)
    # Zig's assembler cache does not track .incbin inputs. Make the bytes
    # part of the source so a changed fixture always changes the cache key.
    rows = ['.byte '+','.join(map(str, image[i:i+32])) for i in range(0,len(image),32)]
    key = 'adt' if args.adt else 'fixture'
    (out/('adt.S' if args.adt else 'embed.S')).write_text('\n'.join([
        '.section .rodata.fixture,"a"', '.balign 8', '.global fixture_start,fixture_end',
        '.hidden fixture_start,fixture_end', 'fixture_start:', *rows, 'fixture_end:', '']).replace('fixture', key))
