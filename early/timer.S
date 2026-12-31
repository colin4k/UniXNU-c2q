// Single-core QEMU virt only. The host checks these windows in the virt FDT.
// No phone MMIO. Start at the identity alias after the ADT observer returns.
#ifndef QEMU_VIRT_ONLY
#error QEMU only
#endif
.section .text.timer,"ax"
.balign 2048
irq_vectors:
    .irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
#ifdef TEST_VM
    .if (\n == 0) || (\n == 4)
    b probe_abort
    .elseif \n == 5
#else
    .if \n == 5
#endif
    b timer_irq
    .else
    b timer_failed
    .endif
    .space 124
    .endr

// Relocated XNU setPop, mach_absolute_time and their native dependencies.
.balign 4096
set_pop:
#include "clock_block.inc"
// The assertion targets in get_dec (+0x38/0x50) terminate this test.
timer_pending:
#include "ml_get_timer_pending.inc"
read_clock:
#include "ml_get_hwclock.inc"
get_dec:
#include "ml_get_decrementer.inc"
    b timer_failed
    .space 20
    b timer_failed

timer_identity:
#ifndef TEST_VM
    dsb sy
    mrs x0,sctlr_el1
    bic x0,x0,#1
    bic x0,x0,#4
    bic x0,x0,#4096
    msr sctlr_el1,x0
    isb
#endif
    msr spsel,#1
    adr x0,timer_stack_top
    mov sp,x0
    adr x0,irq_vectors
    msr vbar_el1,x0
    isb
    adr x19,results
    ldr x0,[x19,#80]          // missinghz must have stopped before identification
    cbnz x0,timer_failed
    adr x20,cpu
    adr x0,timer_thread
    str x20,[x0,#0x1d8]
    str xzr,[x20,#0x50]       // no sleep offset on this CPU
    stp xzr,xzr,[x20,#0x68]   // select native get/set, no callbacks
    msr tpidr_el1,x0
    isb
    mrs x21,cntfrq_el0
#ifdef TEST_VM
    // Keep the bootstrap aliases live. GIC and UART have no MMIO mappings.
    b queue_main
#endif
    str x21,[x19,#80]
    mov x0,#500
    udiv x22,x21,x0           // 2 ms in guest ticks
    cbz x22,timer_failed
    str x22,[x19,#96]
    mov x23,#0x08000000       // GICD
    mov x24,#0x080a0000       // first GICR
    mov x25,#0x080b0000       // SGI/PPI frame
    mov w26,#(1<<27)
    msr cntv_ctl_el0,xzr
    isb
    // Check the two saturation branches while delivery is disabled.
    mov x0,#0
    bl set_pop
    cmp w0,#10
    b.ne timer_failed
    ldr w1,[x20,#0x64]
    cmp w1,w0
    b.ne timer_failed
    mov x0,#-1
    bl set_pop
    mov w1,#0x7fffffff
    cmp w0,w1
    b.ne timer_failed
    ldr w1,[x20,#0x64]
    cmp w1,w0
    b.ne timer_failed
    mov x0,#1
    msr icc_sre_el1,x0
    isb
    ldr w0,[x24,#0x14]
    bic w0,w0,#2
    str w0,[x24,#0x14]
    mov w1,#0x100000
1:  ldr w0,[x24,#0x14]
    tbz w0,#2,2f
    subs w1,w1,#1
    b.ne 1b
    b timer_failed
2:  str w26,[x25,#0x180]      // disable PPI during setup
    str w26,[x25,#0x280]
    ldr w0,[x25,#0x80]
    orr w0,w0,w26
    str w0,[x25,#0x80]        // Group 1
    mov w0,#0x60
    strb w0,[x25,#0x41b]
    mov w0,#0x12              // ARE_NS, EnableGrp1NS
    str w0,[x23]
    dsb sy
    mov x0,#0xff
    msr icc_pmr_el1,x0
    msr icc_ctlr_el1,xzr     // EOImode 0
    mov x0,#1
    msr icc_igrpen1_el1,x0
    isb
#ifdef TEST_HOLD
    str x0,[x19,#88]
#else
    str w26,[x25,#0x100]
#endif
    dsb sy
#ifdef TEST_QUEUE
    b queue_main
#include "queue.S"
#else
    mov x27,#1
arm_again:
    bl read_clock
    mov x28,x0
    add x0,x28,x22
    bl set_pop
    mov w14,w0
    cmp x14,#10
    b.lo timer_failed
    cmp x14,x22
    b.hi timer_failed
    // rtcPop must match the requested deadline unless clamped to 10 ticks.
    ldr x13,[x20,#0x100]
    add x0,x28,x22
    cmp x13,x0
    b.lo timer_failed
    b.eq 4f
    cmp x14,#10
    b.ne timer_failed
4:
    mov x0,#3                // ENABLE + IMASK for defined TVAL reads
    msr cntv_ctl_el0,x0
    isb
    mrs x9,cntv_cval_el0
    cmp x9,x13
    b.lo timer_failed
    sub x10,x9,x14
    cmp x10,x28
    b.lo timer_failed
    bl get_dec
    mov w11,w0
    bl read_clock
    cmp x10,x0
    b.hi timer_failed
    // TVAL is signed and may already be negative on a busy host.
    sub x12,x9,w11,sxtw
    cmp x12,x10
    b.lo timer_failed
    cmp x12,x0
    b.hi timer_failed
    str x27,[x19,#192]
    ldr w0,[x20,#0x64]
    cmp w0,w14
    b.ne timer_failed
    str x0,[x19,#176]
    add x28,x9,x21           // timeout one guest second after deadline
    mov x0,#1
    msr cntv_ctl_el0,x0
    isb
    msr daifclr,#2
    isb
#ifdef TEST_HOLD
    cmp x27,#1
    b.ne wait_irq
3:  bl read_clock
    cmp x0,x28
    b.hs timer_failed
    ldr w0,[x25,#0x200]       // pending while disabled, CPU IRQ unmasked
    tbz w0,#27,3b
    bl timer_pending
    cbz w0,timer_failed
    str x0,[x19,#104]
    ldr x0,[x19,#168]
    str x0,[x19,#112]
    cbnz x0,timer_failed
    str w26,[x25,#0x100]
    dsb sy
#endif
wait_irq:
    bl read_clock
    cmp x0,x28
    b.hs timer_failed
    ldr x0,[x19,#168]
    cmp x0,x27
    b.lo wait_irq
    msr daifset,#2
    isb
    cmp x27,#2
    b.eq finished_irq
    add x27,x27,#1
    b arm_again
#endif
finished_irq:
    ldr w0,[x25,#0x200]
    ldr w1,[x25,#0x300]
    orr w0,w0,w1
    ubfx x0,x0,#27,#1
    str x0,[x19,#184]
    b timer_done

// Preserve all scratch registers touched by the handler. x19 is the stable
// results pointer while IRQs are enabled. Record IAR, CTL and lateness twice.
timer_irq:
#ifdef TEST_QUEUE
    b queue_irq
#else
    stp x0,x1,[sp,#-64]!
    stp x2,x3,[sp,#16]
    stp x4,x5,[sp,#32]
    stp x8,x30,[sp,#48]
    bl timer_pending
    cbz w0,timer_failed
    mrs x0,icc_iar1_el1
    and x0,x0,#0xffffff
    cmp x0,#27
    b.ne timer_failed
    mrs x1,cntv_ctl_el0
    mrs x2,cntvct_el0
    mrs x3,cntv_cval_el0
    sub x2,x2,x3
    msr cntv_ctl_el0,xzr
    isb
    dsb sy
    msr icc_eoir1_el1,x0
    isb
    ldr x4,[x19,#168]
    cmp x4,#2
    b.hs timer_failed
    mov x5,#24
    madd x5,x4,x5,x19
    stp x0,x1,[x5,#120]
    str x2,[x5,#136]
    add x4,x4,#1
    str x4,[x19,#168]
    ldp x4,x5,[sp,#32]
    ldp x2,x3,[sp,#16]
    ldp x8,x30,[sp,#48]
    ldp x0,x1,[sp],#64
    eret
#endif
timer_failed:
    msr daifset,#15
    mov x0,#0xbad
    mrs x1,esr_el1
    mrs x2,elr_el1
#ifdef TEST_VM
    b identity
#else
    b serial
#endif
.section .bss.timer,"aw",%nobits
.balign 16
timer_thread:
    .space 512
    .space 4096
timer_stack_top:
.text
