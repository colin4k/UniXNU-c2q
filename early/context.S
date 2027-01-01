// QEMU EL1 only. No extension of the register set to full user SIMD state.
// Freestanding aggregate initialization for timer_call_setup.
.global memset
memset:
    mov x3,x0
    cbz x2,2f
1:  strb w1,[x3],#1
    subs x2,x2,#1
    b.ne 1b
2:  ret
// The kernel headers lower the thread template copy to memmove.
.global memmove
memmove:
    cmp x0,x1
    b.ls 3f
    cbz x2,2f
1:  sub x2,x2,#1
    ldrb w4,[x1,x2]
    strb w4,[x0,x2]
    cbnz x2,1b
2:  ret
3:
    mov x3,x0
    cbz x2,2f
1:  ldrb w4,[x1],#1
    strb w4,[x3],#1
    subs x2,x2,#1
    b.ne 1b
2:  ret
.balign 16
load_first:
#include "machine_load_context.inc"
.balign 32
.global Switch_context
Switch_context:
swap_threads:
#include "Switch_context.inc"

// XNU packs queue heads relative to the minimum kernel address. Run the
// resident unit via the high alias and keep the saved LR on the caller alias.
.global resident_call
resident_call:
#ifdef TEST_RESIDENT
    ldr x2,=KVA
    mov x4,#RAM
    sub x2,x2,x4
    adr x3,resident_dispatch
    add x3,x3,x2
    br x3
.global resident_failed
resident_failed:
    adr x9,timer_failed
    ldr x10,=KVA
    sub x9,x9,x10
    mov x10,#RAM
    add x9,x9,x10
    br x9
#else
    b timer_failed
#endif

// Execute pmap code on the identity alias. Its reverse mappings store
// kernel virtual pointers to the page-table pages via phystokv.
.global pm_call
pm_call:
#ifdef TEST_PMAP
    ldr x3,=KVA
    mov x4,#RAM
    sub x3,x3,x4
    b pm_dispatch
#else
    b timer_failed
#endif

.global kthread_call
kthread_call:
#ifdef TEST_KWORKER
    b kthread_dispatch
#else
    b timer_failed
#endif

// Run the IPC namespace code at the same alias as taskboot.
.global ipc_call
ipc_call:
#ifdef TEST_KWORKER
    // Preserve x5, the optional clock shared with the scheduler.
    ldr x8,=KVA
    mov x7,#RAM
    sub x8,x8,x7
    adr x6,ipc_dispatch
    add x6,x6,x8
    br x6
#else
    b timer_failed
#endif

// BSD proc and Mach task layout checks use the same high execution alias.
.global taskboot_call
taskboot_call:
#ifdef TEST_KTASK
    ldr x5,=KVA
    mov x4,#RAM
    sub x5,x5,x4
    adr x6,taskboot_dispatch
    add x6,x6,x5
    br x6
#else
    b timer_failed
#endif

.global vmboot_call
vmboot_call:
#ifdef TEST_VMBOOT
    ldr x5,=KVA
    mov x4,#RAM
    sub x5,x5,x4
    adr x3,vmboot_dispatch
    add x3,x3,x5
    br x3
.global memcpy
.set memcpy,memmove
#else
    b timer_failed
#endif

// Only three named probe instructions can recover. The demand-load
// function uses the C calling convention and retries its own LDR once.
.global probe_demand_load
probe_demand_load:
#ifdef TEST_VMBOOT
    ldr x0,[x0]
    ret
#else
    b timer_failed
#endif
.global probe_read_fault, probe_write_fault
probe_read_fault:
#ifdef TEST_VM
    ldr xzr,[x0]
    b timer_failed
probe_write_fault:
    str xzr,[x0]
    b timer_failed
probe_abort:
    mrs x1,esr_el1
    lsr w2,w1,#26
    cmp w2,#0x25                  // data abort from current EL
    b.ne timer_failed
    tst x1,#0x780                 // FnV, EA, CM, S1PTW
    b.ne timer_failed
    mrs x2,far_el1
    cmp x2,x0
    b.ne timer_failed
    mrs x2,elr_el1
#ifdef TEST_VMBOOT
    adr x3,probe_demand_load
    cmp x2,x3
    b.ne 9f
    and w3,w1,#127
    cmp w3,#7                    // EL1 read, L3 translation fault only
    b.ne timer_failed
    mrs x3,spsr_el1
    stp x0,x30,[sp,#-32]!
    stp x2,x3,[sp,#16]
    bl resolve_probe_load
    ldp x2,x3,[sp,#16]
    ldp x0,x30,[sp],#32
    msr spsr_el1,x3
    msr elr_el1,x2
    eret
9:
#endif
    adr x3,probe_read_fault
    adr x4,probe_write_fault
    tst x1,#64
    csel x3,x3,x4,eq
    cmp x2,x3
    b.ne timer_failed
    and x0,x1,#127                // WnR and DFSC, checked by caller
    msr elr_el1,x30
    eret
#else
probe_write_fault:
    b timer_failed
#endif

// Capture the live callee-saved register set without using a C prologue.
.macro sample depth
    sub sp,sp,#160
    stp x19,x20,[sp]
    stp x21,x22,[sp,#16]
    stp x23,x24,[sp,#32]
    stp x25,x26,[sp,#48]
    stp x27,x28,[sp,#64]
    str x29,[sp,#80]
    .irp n,8,9,10,11,12,13,14,15
    str d\n,[sp,#(88+8*(\n-8))]
    .endr
    mrs x3,fpcr
    str x3,[sp,#152]
    mov x1,sp
    mov x2,#\depth
    bl ctx_sample
    ldp x19,x20,[sp]
    ldp x21,x22,[sp,#16]
    ldp x23,x24,[sp,#32]
    ldp x25,x26,[sp,#48]
    ldp x27,x28,[sp,#64]
    ldr x29,[sp,#80]
    .irp n,8,9,10,11,12,13,14,15
    ldr d\n,[sp,#(88+8*(\n-8))]
    .endr
    add sp,sp,#160
.endm

.macro dispatch irq
    mov x0,#\irq
    bl ctx_next
    mov x2,x0
    mov x1,xzr
    mrs x0,tpidr_el1
    bl swap_threads
.endm

queue_main:
    mrs x0,cntfrq_el0
    mov x1,#CTX_MODE
    bl ctx_init
    b load_first

.global ctx_entry
ctx_entry:
    sample 0
#ifdef TEST_PREEMPT
    bl ctx_count
    cmp x0,#2
    b.eq worker_c
    cbnz x0,worker_b
    bl ctx_arm
    b worker_a
#else
#ifdef TEST_IDLE
    bl ctx_count
    cmp w0,#2
    b.ne yield_loop
    bl ctx_arm
    b worker_c
#endif
yield_loop:
    bl ctx_complete
    cbnz w0,ctx_done
    dispatch 0
    sample 0
    b yield_loop
#endif
ctx_done:
    bl ctx_report
#ifdef TEST_IPC_IRQ
    bl ipc_unmap_gic
#endif
#ifdef TEST_VM
    b timer_done
#else
    adr x19,results
    mov x25,#0x080b0000
    b finished_irq
#endif

.macro save_scratch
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
.endm

// The polling loops never yield. Separate PC ranges and condition flags
// make it possible to check which interrupted context was restored.
.macro worker label, number
worker_\label:
    .irp n,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,30
    mov x\n,#(256*\number+\n)
    .endr
    adr x1,ctx_stop
    mov x2,#0
    mov x0,#(\number<<28)
    msr nzcv,x0
    mov x0,#1
    msr cntv_ctl_el0,x0
    isb
    msr daifclr,#2
.global spin_\label
spin_\label:
    add x2,x2,#1
#ifdef TEST_IDLE
    wfi
#endif
.global after_wait_\label
after_wait_\label:
    ldr x0,[x1]
    cbz x0,spin_\label
.global spin_\label\()_end
spin_\label\()_end:
    msr daifset,#2
    isb
    save_scratch
    mrs x0,nzcv
    str x0,[sp,#168]
    mov x0,sp
    bl ctx_completed
    add sp,sp,#176
    cbnz w0,ctx_done
    dispatch 0
    sample 0
#ifdef TEST_DEADLINES
    b worker_c
#else
    b ctx_done
#endif
.endm
worker a,1
worker b,2
worker c,3

// Finite computation, no WFI, shared completion flag or timer polling.
// PPI 27 must interrupt the loop. Check restored flags and the return address
// before comparing the final accumulator in C. Only caller-saved GPRs are live.
.global receiver_work, work_begin, work_end
receiver_work:
    mov x1,#0x20000
    mov x2,#0
    mov x3,#0x5a5a
    mov x4,#0xa0000000
    mov x5,x30
    msr nzcv,x4
    mov x0,#1
    msr cntv_ctl_el0,x0
    isb
    msr daifclr,#2
work_begin:
    add x2,x2,#3
    sub x1,x1,#1
    cbnz x1,work_begin
work_end:
    msr daifset,#2
    isb
    mrs x0,nzcv
    cmp x0,x4
    b.ne timer_failed
    cmp x5,x30
    b.ne timer_failed
    mov x0,#0x5a5a
    cmp x3,x0
    b.ne timer_failed
    mov x0,x2
    ret

// Enter with IRQs masked. Only the timed IPC cases enable the timer here.
// The handler checks that the interrupt actually woke this WFI.
.global ipc_wait_irq, ipc_irq_resume
ipc_wait_irq:
    mov x0,#1
    msr cntv_ctl_el0,x0
    isb
    msr daifclr,#2
    wfi
ipc_irq_resume:
    msr daifset,#2
    isb
    ret

queue_irq:
    save_scratch
    mrs x0,elr_el1
    mrs x1,spsr_el1
    stp x0,x1,[sp,#160]
    bl timer_pending
    cbz w0,timer_failed
    mrs x0,icc_iar1_el1
    and x0,x0,#0xffffff
    msr cntv_ctl_el0,xzr
    isb
    mov x1,sp
    bl ctx_interrupt
    dsb sy
    mov x1,#27
    msr icc_eoir1_el1,x1
    isb
    // ast_taken_kernel may suspend this call chain until a subsequent switch.
    bl ctx_irq_exit
    cbz x0,resume_irq
    sample 176
resume_irq:
    mov x0,sp
    bl ctx_returned
    cbz w0,1f
    mov x0,#1
    msr cntv_ctl_el0,x0
    isb
1:  ldp x0,x1,[sp,#160]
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
