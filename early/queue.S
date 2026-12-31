// IRQs interrupt only the polling loop below. All C calls outside this
// loop run masked. No SIMD/FP state is live across these interrupts.
.global setPop, current_thread, mach_absolute_time
.set setPop, set_pop
.set current_thread, set_pop+0x60
.set mach_absolute_time, set_pop+0xa0
.global queue_failed, __queue_element_linkage_invalid
queue_failed:
__queue_element_linkage_invalid:
    b timer_failed

#ifdef TEST_CONTEXT
#include "context.S"
#else
queue_main:
    mov x0,x21
#ifdef TEST_RUNNING
    mov w1,#2
    mov x27,#3
#elif defined(TEST_CANCEL)
    mov w1,#1
    mov x27,#2
#else
    mov w1,#0
    mov x27,#2
#endif
    bl queue_start
    bl read_clock
    add x28,x0,x21
    mov x0,#1
    msr cntv_ctl_el0,x0
    isb
    msr daifclr,#2
    isb
1:  bl read_clock
    cmp x0,x28
    b.hs timer_failed
    ldr x0,[x19,#120]
    cmp x0,x27
    b.lo 1b
    msr daifset,#2
    isb
    b finished_irq

queue_irq:
    stp x0,x1,[sp,#-160]!
    stp x2,x3,[sp,#16]
    stp x4,x5,[sp,#32]
    stp x6,x7,[sp,#48]
    stp x8,x9,[sp,#64]
    stp x10,x11,[sp,#80]
    stp x12,x13,[sp,#96]
    stp x14,x15,[sp,#112]
    stp x16,x17,[sp,#128]
    stp x18,x30,[sp,#144]
    bl timer_pending
    cbz w0,timer_failed
    mrs x0,icc_iar1_el1
    and x0,x0,#0xffffff
    msr cntv_ctl_el0,xzr
    isb
    // XNU handles expiry and programs the next TVAL through setPop.
    bl queue_dispatch
    dsb sy
    mov x0,#27
    msr icc_eoir1_el1,x0
    isb
    ldr x0,[x19,#120]
    cmp x0,x27
    b.hs 2f
    mov x0,#1
    msr cntv_ctl_el0,x0
    isb
2:  ldp x18,x30,[sp,#144]
    ldp x16,x17,[sp,#128]
    ldp x14,x15,[sp,#112]
    ldp x12,x13,[sp,#96]
    ldp x10,x11,[sp,#80]
    ldp x8,x9,[sp,#64]
    ldp x6,x7,[sp,#48]
    ldp x4,x5,[sp,#32]
    ldp x2,x3,[sp,#16]
    ldp x0,x1,[sp],#160
    eret
#endif
