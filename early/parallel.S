// Executed on the low-priority thread. No calls or voluntary yields while
// IRQs are enabled. Publish readiness only after establishing the canaries.
#ifndef QEMU_VIRT_ONLY
#error QEMU only
#endif
.text
.balign 16
.global low_compute, loop_begin, loop_end
low_compute:
    str x19,[sp,#-16]!
    mov x19,#0xa519
    mov x16,#0xa516
    mov x5,#0xa505
    mov x4,#1
    mov x7,#3
    cmp xzr,xzr
    msr daifclr,#2
    isb
#ifdef TIMESLICE
    // x0 ticks, x1 release pointer, x2 quantum number, x3 logical job.
    mov x8,#1
    mrs x9,cntvct_el0
    msr cntv_tval_el0,x0
    msr cntv_ctl_el0,x8
    .global timer_enabled
timer_enabled:
    isb
#else
    stlr x2,[x0]
#endif
loop_begin:
    add x4,x4,#1
    // Split the translation blocks to exercise multiple IRQ return PCs.
    b 1f
1:  add x7,x7,#3
    b 2f
2:  ldar x6,[x1]
    b 3f
3:  sub x6,x6,x2
    b 4f
4:  cbnz x6,loop_begin
loop_end:
    msr daifset,#2
    isb
    b.ne broken
    mov x8,#0xa519
    cmp x19,x8
    b.ne broken
    mov x8,#0xa516
    cmp x16,x8
    b.ne broken
    mov x8,#0xa505
    cmp x5,x8
    b.ne broken
    add x8,x4,x4,lsl #1
    cmp x7,x8
    b.ne broken
    mov x0,x4
    ldr x19,[sp],#16
    ret
broken:
    mov x0,#0x7100
    b smp_fail
