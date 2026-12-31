// Isolated virt EL1 harness. The timer and identify probes include selected XNU routines.
// The vectors and first-call probe are test code. The arm_init prefix is XNU.
#ifndef QEMU_VIRT_ONLY
#error "Only for QEMU virt"
#endif
.text
header:
    .long 0xfeedfacf,0x100000c,0,2,0,0,0,0
.org 0x1000
.global _start
_start:
    msr daifset,#15
    mrs x0,CurrentEL
    cmp x0,#4
    b.ne halt
    adr x0,args
    b xnu_start+ENTRY_OFFSET
.org 0x4000
xnu_start:
#include "start.inc"
.org 0x8000
ttb:
#include "ttb.inc"
.org 0x9000
args:
#ifdef TEST_PLATFORM
#include "platform_args.inc"
#else
#include "args.inc"
#endif
.org 0xa000
sysregs:
    .quad TCR_BOOT, 0
.org 0xb000
vectors:
    .rept 16
    b trap
    .space 124
    .endr
.org 0xc000
tree:
#include "tree.inc"

// No mapped UART during XNU startup. Collect evidence before switching
// to the identity alias for the diagnostic-only serial epilogue.
#ifdef TEST_PLATFORM
#include "platform.S"
#else
.org 0x38780
init_entry:
#include "init.inc"
    bl set_tbi
    b probe
set_tbi:
#include "tbi.inc"
probe:
    mov x28,x30
    cmp x19,x0
    b.ne halt
    adr x1,init_entry
    ldr x25,[sp,#184]
    cmp x25,x1
    b.ne halt
    mrs x2,sctlr_el1
    mrs x3,tcr_el1
    mrs x4,ttbr0_el1
    mrs x5,ttbr1_el1
    mrs x6,mair_el1
    mrs x7,vbar_el1
    mov x8,sp
    at s1e1r,x0
    isb
    mrs x9,par_el1
    at s1e1r,x1
    isb
    mrs x10,par_el1
    ldr x11,[x0,#8]
    ldr x12,[x0,#16]
    ldr x13,[x0,#24]
    ldr x14,[x0,#96]
    ldr w15,[x0,#104]
    ldr x16,[x14]
    add x17,x14,x15
    ldur x17,[x17,#-8]
    // Prove that all ADT bytes read identically through both mappings.
    sub x18,x14,x11
    add x18,x18,x12
    mov x19,#0
    mov x26,#0
1:  ldrb w20,[x18,x19]
    ldrb w21,[x14,x19]
    cmp w20,w21
    b.ne halt
    add x26,x26,x26,lsl #5
    add x26,x26,x20
    add x19,x19,#1
    cmp x19,x15
    b.lo 1b
    mov x27,x26
    add x20,x11,x13
    at s1e1r,x20
    isb
    mrs x21,par_el1
#ifdef TEST_COLD_FAULT
    b bad_read
.org 0x38900
bad_read:
    ldr xzr,[x20]
    b halt
#else
    mov x22,#0
    mov x23,#0
    mov x24,#0
    b report
#endif
#endif
trap:
    mrs x22,esr_el1
    mrs x23,far_el1
    mrs x24,elr_el1
report:
    adr x25,identity
    ldr x26,=KVA
    sub x25,x25,x26
    mov x26,#RAM
    add x25,x25,x26
    br x25
identity:
    dsb sy
    mrs x25,sctlr_el1
    bic x25,x25,#1
    bic x25,x25,#4
    bic x25,x25,#4096
    msr sctlr_el1,x25
    isb
serial:
    // x0 is free for UART polling after copying the first field.
    mov x20,x27
    mov x29,x28
    mov x27,#0x09000000
    .irp arg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,19,21,22,23,24,20,29
    mov x25,x\arg
    bl hex
    .endr
    adr x25,done
2:  ldrb w26,[x25],#1
    cbz w26,halt
    bl put
    b 2b
halt:
    wfe
    b halt
hex:
    mov x28,x30
    mov x18,#16
3:  ror x25,x25,#60
    and x26,x25,#15
    cmp w26,#10
    b.lo 4f
    add w26,w26,#39
4:  add w26,w26,#48
    bl put
    subs x18,x18,#1
    b.ne 3b
    mov w26,#10
    mov x30,x28
put:
    ldr w0,[x27,#24]
    tbnz w0,#5,put
    str w26,[x27]
    ret
done:
    .asciz "COLD END\n"
    .ltorg

#ifdef TEST_PLATFORM
#include "platform_data.S"
#endif
