#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p out/virt
for f in entry.S fdt.c virt.c; do
    python3 -m ziglang cc -target aarch64-freestanding-none -DQEMU_VIRT_ONLY -mstrict-align -mgeneral-regs-only -ffreestanding -fno-stack-protector -fno-builtin -fpie -Os -c early/$f -o out/virt/$f.o
done
python3 -m ziglang ld.lld -T early/image.ld -o out/virt/virt.elf out/virt/entry.S.o out/virt/fdt.c.o out/virt/virt.c.o
python3 -m ziglang objcopy -O binary out/virt/virt.elf out/virt/virt.bin
