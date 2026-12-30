// Offsets in the QEMU image, not SM8250 addresses.
.org 0x3a000
globals:
    .quad -1,-1,-1,-1
.org 0x3a040
    .quad -1,-1,-1,-1
.org 0x3a100
pe_state:
    .zero 256
.org 0x3a300
pixel:
    .asciz "BBBBBBBBGGGGGGGGRRRRRRRR"
.org 0x3b000
copy:
    .fill 1152,1,0xa5
    .quad 0x12345678
.org 0x3c000
cpu:
    .fill 4096,1,0xa5
.org 0x3d000
#ifdef TEST_CHAIN
#include "got_chain.inc"
#else
#include "got_empty.inc"
#endif
.org 0x3e000
    .long 0,0x3e100
.org 0x3e100
references:
#include "references.inc"
