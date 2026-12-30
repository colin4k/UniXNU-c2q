// Standalone position-independent fixture. No includes shared with the loader.
// ARM64 boot arguments in x0, with the test window already mapped.
.text
payload:
    adr x1,payload
    and x1,x1,#-4096
    add x2,x1,#2,lsl #12
    cmp x0,x2
    b.ne fail
    ldr w2,[x0]
    mov w3,#2
    movk w3,#2,lsl #16
    cmp w2,w3
    b.ne fail
    ldr x2,[x0,#8]
    cmp x2,x1
    b.ne fail
    ldp x3,x4,[x0,#16]
    at s1e1r,x1
    isb
    mrs x7,par_el1
    tbnz x7,#0,fail
    and x7,x7,#0x000ffffffffff000
    cmp x7,x3
    b.ne fail
    tst x3,#4095
    b.ne fail
    cmp x4,#3,lsl #12
    b.ne fail
    ldr x5,[x0,#32]
    add x6,x3,x4
    cmp x5,x6
    b.ne fail
    ldr x6,[x0,#1144]
    cmp x6,x4
    b.lo fail
    ldr w2,[x0,#108]
    mov w3,#0x762d
    cmp w2,w3
    b.ne fail
    ldr x2,[x0,#96]
    add x3,x0,#2048
    cmp x2,x3
    b.ne fail
    ldr w3,[x0,#104]
    cmp w3,#108
    b.ne length_error
    ldp w4,w5,[x2]
    cmp w4,#1
    b.ne fail
    cmp w5,#1
    b.ne fail
    ldr w4,[x2,#100]
    mov w5,#0x6863
    movk w5,#0x736f,lsl #16
    cmp w4,w5
    b.ne fail
    // Check initialized data, both ends of zero-fill and a writable data page.
    add x2,x1,#1,lsl #12
    ldr x3,[x2]
    cmp x3,#0xc2
    b.ne fail
    ldr x3,[x2,#8]
    cbnz x3,fail
    ldrb w3,[x2,#4095]
    cbnz w3,fail
    mov x3,#0x8250
    str x3,[x2,#8]
    mov x0,#0xc2
    ret
length_error:
    mov x0,#0xbad
    ret
fail:
    mov x0,#0
    ret
