// QEMU virt only. AArch64 Image header, entered with the FDT in x0.
.section .text.entry,"ax"
.global _start
_start:
    b start
    .long 0
    .quad 0x80000
    .quad image_size
    .quad 0xa
    .quad 0,0,0
    .ascii "ARM\x64"
    .long 0
start:
    msr daifset, #15
    mrs x1, CurrentEL
    cmp x1, #4
    b.ne 1f
    msr spsel, #1
    adrp x1, stack_top
    add x1,x1,:lo12:stack_top
    mov sp,x1
    adr x1, vectors
    msr vbar_el1,x1
    isb
#ifdef TEST_TRAP
    brk #0xc2
#endif
    bl survey
1:  wfe
    b 1b

// 16 slots of 128 bytes. Fatal diagnostics only, never resume.
.balign 2048
vectors:
    .irp slot,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    mov x0,#\slot
    b fault
    .space 120
    .endr
fault:
    mrs x1,esr_el1
    mrs x2,elr_el1
    mrs x3,far_el1
    adr x4,_start
    sub x2,x2,x4
    adrp x5,stack_top
    add x5,x5,:lo12:stack_top
    mov sp,x5
    bl report_fault
2:  wfe
    b 2b
