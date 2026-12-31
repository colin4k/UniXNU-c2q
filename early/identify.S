// Entry from PE_init_platform, after the shared SecureDTInit call.
    bl identify_probe
#ifdef TEST_TIMER
    adr x0,timer_identity
    ldr x1,=KVA
    sub x0,x0,x1
    mov x1,#RAM
    add x0,x0,x1
    br x0
#include "timer.S"
timer_done:
#endif
    adrp x25,results
    add x25,x25,:lo12:results
    ldp x0,x1,[x25]
    ldp x2,x3,[x25,#16]
    ldp x4,x5,[x25,#32]
    ldp x6,x7,[x25,#48]
    ldp x8,x9,[x25,#64]
    ldp x10,x11,[x25,#80]
    ldp x12,x13,[x25,#96]
    ldp x14,x15,[x25,#112]
    ldp x16,x17,[x25,#128]
    ldp x19,x21,[x25,#144]
    ldp x22,x23,[x25,#160]
    ldp x24,x27,[x25,#176]
    ldr x28,[x25,#192]
#ifdef TEST_VM
    b identity
#elif defined(TEST_TIMER)
    b serial
#else
    b report
#endif
.global _strlcpy, Assert, panic, strcmp, strncmp
_strlcpy:
    b header+0x39800
Assert:
panic:
#ifdef TEST_RESIDENT
    adr x9,panic
    tbnz x9,#63,resident_failed
#endif
#ifdef TEST_QUEUE
    b timer_failed
#endif
    // Never return to XNU after a failed assertion.
    mov x0,#0xdead
    b report
strcmp:
#include "strcmp.inc"
    .balign 16
strncmp_text:
.set strncmp, strncmp_text+16
#include "strncmp.inc"
