// QEMU only. Called at the pe_identify_machine boundary. No actual machine probing.
#include "platform.inc"
.org 0x39a00
platform_probe:
#ifdef TEST_IDENTIFY
#include "identify.S"
#else
    mov x24,x30
    adr x25,globals
    ldr x1,[x25]
    ldrb w2,[x25,#8]
    adr x26,references
    ldp x3,x4,[x26]
    ldr x5,[x25,#16]
    ldr w28,[x25,#24]
    adr x26,copy
    cmp x26,x5
    b.ne halt
    adr x18,args
    mov x6,#0
1:  ldrb w7,[x18,x6]
    ldrb w8,[x26,x6]
    cmp w7,w8
    b.ne halt
    add x6,x6,#1
    cmp x6,#1152
    b.lo 1b
    ldr x7,[x26,#1152]
    ldr x8,=0x12345678
    cmp x7,x8
    b.ne halt
    adr x26,cpu
    ldrh w7,[x26,#2]
    ldr w8,[x26,#0x40]
    ldr x9,[x26,#0x100]
    ldr x10,[x26,#0x150]
    ldr w11,[x26,#0x1cc]
    ldr w12,[x26,#0x280]
    adr x26,pe_state
    ldr w13,[x26]
    ldr x14,[x26,#0x98]
    ldr x15,[x26,#0xa8]
    ldr x16,[x26,#0xa0]
    adr x18,pixel
    add x19,x26,#0x38
    mov x17,#0
2:  ldrb w20,[x18,x17]
    ldrb w21,[x19,x17]
    cmp w20,w21
    b.ne halt
    add x17,x17,#1
    cmp x17,#25
    b.lo 2b
    ldr x19,[x25,#0x40]
    ldr x21,[x25,#0x50]
    ldr x22,[x25,#0x48]
    ldr w23,[x25,#0x58]
    mrs x27,sctlr_el1
    b report
#endif
