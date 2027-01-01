// QEMU virt only. PSCI starts secondary CPUs with the context cookie in x0.
#ifndef QEMU_VIRT_ONLY
#error QEMU only
#endif
.section .text.entry,"ax"
.global _start, secondary
_start:
    mov x0,#0xc200
secondary:
    msr daifset,#15
    mrs x1,CurrentEL
    cmp x1,#8
    b.ne at_el1
    // virt,virtualization=on starts in EL2 and advertises PSCI over SMC.
    mov x2,#(1<<31)
    msr hcr_el2,x2
    msr cptr_el2,xzr
    mov x2,#3
    msr cnthctl_el2,x2
    msr cntvoff_el2,xzr
    mov x2,#15
    msr icc_sre_el2,x2
    isb
    mov x2,#0x3c5
    msr spsr_el2,x2
    adr x2,at_el1
    msr elr_el2,x2
    eret
at_el1:
    msr spsel,#1
    mrs x2,mpidr_el1
    and x2,x2,#0xff
    cmp x2,#CPU_COUNT
    b.hs halt
    adr x3,boot_stacks
    add x3,x3,#4096
    add x3,x3,x2,lsl #12
    mov sp,x3
    adr x3,vectors
    msr vbar_el1,x3
    mov x3,#(3<<20)
    msr cpacr_el1,x3
    isb
    bl install_cpu
halt:
    wfe
    b halt

.global psci_call
psci_call:
    cbnz x4,1f
    hvc #0
    ret
1:  smc #0
    ret

.balign 2048
vectors:
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .if \n == 5
    b irq
    .else
    mov x0,#(0xf00+\n)
    b smp_fail
    .endif
    .space 120
    .endr
irq:
    stp x0,x1,[sp,#-176]!
    stp x2,x3,[sp,#16]
    stp x4,x5,[sp,#32]
    stp x6,x7,[sp,#48]
    stp x8,x9,[sp,#64]
    stp x10,x11,[sp,#80]
    stp x12,x13,[sp,#96]
    stp x14,x15,[sp,#112]
    stp x16,x17,[sp,#128]
    stp x18,x30,[sp,#144]
    mrs x0,elr_el1
    mrs x1,spsr_el1
    stp x0,x1,[sp,#160]
    mrs x0,icc_iar1_el1
    mov x1,sp  // Saved exception frame for the interrupted thread
#ifdef STREAM
    bl stream_irq
#elif defined(TIMESLICE)
    bl receive_timer
#else
    bl receive_sgi
#endif
    ldp x0,x1,[sp,#160]
    msr elr_el1,x0
    msr spsr_el1,x1
    ldp x18,x30,[sp,#144]
    ldp x16,x17,[sp,#128]
    ldp x14,x15,[sp,#112]
    ldp x12,x13,[sp,#96]
    ldp x10,x11,[sp,#80]
    ldp x8,x9,[sp,#64]
    ldp x6,x7,[sp,#48]
    ldp x4,x5,[sp,#32]
    ldp x2,x3,[sp,#16]
    ldp x0,x1,[sp],#176
    eret

// All three fragments are checked against the pinned Mach-O objects.
.balign 32
.global machine_load_context
machine_load_context:
#include "smp_load.inc"
.balign 32
.global Switch_context
Switch_context:
#include "smp_switch.inc"
.global current_thread
current_thread:
#include "smp_current.inc"

.section .bss
.balign 4096
boot_stacks:
    .space CPU_COUNT*4096
