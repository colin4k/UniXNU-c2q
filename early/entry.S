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
    adrp x1, stack_top
    add x1,x1,:lo12:stack_top
    mov sp,x1
    bl survey
1:  wfe
    b 1b
