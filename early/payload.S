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
    b.eq size_ok
    cmp x4,#7,lsl #12
    b.ne fail
size_ok:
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
    cmp x4,#7,lsl #12
    b.eq upstream_tree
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
    mov x14,#0xc2
    b data_test

// Walk the separate UniXNU fixture in preorder, with a pending-node counter.
// Reject truncated property values and missing or misordered E/P cluster tags.
upstream_tree:
    add x3,x0,#4096
    cmp x2,x3
    b.ne fail
    ldr w3,[x0,#104]
    cmp x3,#4,lsl #12
    b.hi length_error
    add x3,x2,x3
    mov x4,#1
    mov x5,#0
    mov x6,#0
    mov x9,#0x6c63
    movk x9,#0x7375,lsl #16
    movk x9,#0x6574,lsl #32
    movk x9,#0x2d72,lsl #48
    mov w10,#0x7974
    movk w10,#0x6570,lsl #16
next_node:
    sub x7,x3,x2
    cmp x7,#8
    b.lo length_error
    ldp w7,w8,[x2],#8
    cbz w7,fail
    sub x4,x4,#1
    add x4,x4,x8
    add x5,x5,#1
next_prop:
    sub x8,x3,x2
    cmp x8,#36
    b.lo length_error
    ldr w11,[x2,#32]
    add x12,x11,#3
    and x12,x12,#-4
    add x12,x12,#36
    cmp x12,x8
    b.hi length_error
    ldr x13,[x2]
    cmp x13,x9
    b.ne advance
    ldr w13,[x2,#8]
    cmp w13,w10
    b.ne advance
    cmp w11,#4
    b.ne fail
    ldr w13,[x2,#36]
    mov w14,#69
    mov w15,#80
    cmp x6,#4
    csel w14,w14,w15,lo
    cmp w13,w14
    b.ne fail
    add x6,x6,#1
advance:
    add x2,x2,x12
    subs w7,w7,#1
    b.ne next_prop
    cbnz x4,next_node
    cmp x2,x3
    b.ne length_error
    cmp x5,#20
    b.ne fail
    cmp x6,#8
    b.ne fail
    mov x14,#0xad7
data_test:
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
    mov x0,x14
    ret
length_error:
    mov x0,#0xbad
    ret
fail:
    mov x0,#0
    ret
