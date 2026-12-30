// PL011 address belongs exclusively to QEMU virt. Never use on a phone.
#ifndef QEMU_VIRT_ONLY
#error "No hardware UART backend"
#endif
#include "fdt.h"
static void put(char c) {
    volatile uint32_t *uart=(volatile uint32_t *)0x09000000;
    while (uart[6] & 32) {}
    uart[0]=(unsigned char)c;
}
static void print(const char *s) { while (*s) put(*s++); }
static void hex(uint64_t v) {
    for (int i=60;i>=0;i-=4) put("0123456789abcdef"[(v>>i)&15]);
}
static void bank(uint64_t base, uint64_t size) {
    print("BANK "); hex(base); put(' '); hex(size); put('\n');
}
void survey(const uint8_t *fdt) {
    print("VIRT ARM64 FDT\n");
    if (banks(fdt,8u<<20,0)<=0) { print("INVALID\n"); return; }
    banks(fdt,8u<<20,bank);
    print("VIRT END\n");
}
void report_fault(uint64_t slot, uint64_t esr, uint64_t offset, uint64_t far) {
    print("FAULT slot="); hex(slot);
    print(" esr="); hex(esr);
    print(" offset="); hex(offset);
    print(" far_raw="); hex(far);
    print("\nFAULT END\n");
}
