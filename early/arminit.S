// QEMU-only EL1 harness for the arm_init chain. Stops before bl _thread_bootstrap.
// The Mach header, entry, vectors, stop points, snapshot and report are test code.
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
    b.ne dead_loop
    adr x0,args
    b xnu_start+ENTRY_OFFSET
dead_loop:
    wfi
    b dead_loop
.org 0x4000
xnu_start:
#include "start.inc"
.org 0x8000
ttb:
#include "ttb.inc"
.org 0x9000
args:
#include "args.inc"
.org 0xa000
sysregs:
    .quad TCR_BOOT, 0
.org 0xb000
.global arm_vectors
arm_vectors:
    .rept 16
    b trap_entry
    .space 124
    .endr
.org 0xc000
.global arm_tree
arm_tree:
#include "tree.inc"
.org 0xfff8
.global guard_pool_low
guard_pool_low:
    .quad 0x5a5aa5a55a5aa5a5
.org 0x2c000
.global guard_pool_high
guard_pool_high:
    .quad 0x5a5aa5a55a5aa5a5
.org 0x32000
.global guard_excep_bottom
guard_excep_bottom:
    .quad 0x5a5aa5a55a5aa5a5
.org 0x36000
.global guard_int_top
guard_int_top:
    .quad 0x5a5aa5a55a5aa5a5
.org 0x38780
.global arm_init_block
arm_init_block:
#include "arm_block.inc"
.org 0x39400
.global arm_code
arm_code:
#include "code.inc"
.global arm_code_end
arm_code_end:
.org 0x50000
.global arm_window
arm_window:
#include "win.inc"
.org 0x60000
.global report_context
report_context:
    .space 0x100
.org 0x60100
.global guard_report_stack
guard_report_stack:
    .quad 0x5a5aa5a55a5aa5a5
.org 0x60400
.global report_stack_top
report_stack_top:
.org 0x60408
.global guard_line_low
guard_line_low:
    .quad 0x5a5aa5a55a5aa5a5
.org 0x60410
.global line_buffer
line_buffer:
    .space 0x100
.org 0x60510
.global guard_line_high
guard_line_high:
    .quad 0x5a5aa5a55a5aa5a5
.org 0x60518
.global frame_buffer
frame_buffer:
    .space 0xf8
.org 0x60610
.global guard_frame_high
guard_frame_high:
    .quad 0x5a5aa5a55a5aa5a5
.org 0x7c000
.global arm_got
arm_got:
#include "got.inc"
.org 0x7c800
.global arm_empty_table
arm_empty_table:
    .quad 0, 0
.org 0x7c840
.global arm_stop_table
arm_stop_table:
    movz w16,#1
    b stop_entry
    movz w16,#2
    b stop_entry
    movz w16,#3
    b stop_entry
    movz w16,#4
    b stop_entry
    movz w16,#5
    b stop_entry
    movz w16,#6
    b stop_entry
    movz w16,#7
    b stop_entry
.org 0x7c880
trap_entry:
    mrs x10,elr_el1
    mrs x11,esr_el1
    mrs x12,far_el1
    mrs x13,cntkctl_el1
    mrs x18,sp_el0
    mov x9,#8
    b capture_common
.org 0x7c8c0
stop_entry:
    // The stop stubs keep LR and SP intact; kind is in w16.
    mov x9,x16
    mov x18,sp
    mov x10,0
    mov x11,0
    mov x12,0
    mrs x13,cntkctl_el1
capture_common:
    mrs x0,sctlr_el1
    mrs x1,tcr_el1
    mrs x2,ttbr0_el1
    mrs x3,ttbr1_el1
    mrs x4,mair_el1
    mrs x5,vbar_el1
    mrs x6,cpacr_el1
    // Use the identity mapping for the diagnostic report.
    adr x25,identity_entry
    ldr x26,=KVA
    sub x25,x25,x26
    mov x26,#RAM
    add x25,x25,x26
    br x25
identity_entry:
    dsb sy
    mrs x25,sctlr_el1
    bic x25,x25,#1
    bic x25,x25,#4
    bic x25,x25,#4096
    msr sctlr_el1,x25
    isb
    adrp x25,report_context
    add x25,x25,:lo12:report_context
    stp x0,x1,[x25,#0]
    stp x2,x3,[x25,#16]
    stp x4,x5,[x25,#32]
    stp x6,x30,[x25,#48]
    stp x18,x9,[x25,#64]
    stp x10,x11,[x25,#80]
    str x12,[x25,#96]
    str x13,[x25,#104]
    adrp x0,report_stack_top
    add x0,x0,:lo12:report_stack_top
    mov sp,x0
    adrp x0,report_context
    add x0,x0,:lo12:report_context
    bl report_main
    bl report_end
.org 0x7cb00
    .ltorg
.org 0x7cc40
.global report_end
report_end:
    wfi
    b report_end
