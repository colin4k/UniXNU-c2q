#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p out/virt
compile() {
    python3 -m ziglang cc -target aarch64-freestanding-none -DQEMU_VIRT_ONLY -mstrict-align -mgeneral-regs-only -Xclang -target-feature -Xclang -neon -Xclang -target-feature -Xclang -fp-armv8 -ffreestanding -fno-stack-protector -fno-builtin -fpie -Os "$@"
}
for f in entry.S fdt.c pages.c virt.c; do
    compile -c early/$f -o out/virt/$f.o
done
python3 -m ziglang ld.lld -T early/image.ld -o out/virt/virt.elf out/virt/entry.S.o out/virt/fdt.c.o out/virt/virt.c.o out/virt/pages.c.o
python3 -m ziglang objcopy -O binary out/virt/virt.elf out/virt/virt.bin
# Keep the deliberately faulting entry out of the normal image.
python3 -m ziglang cc -target aarch64-freestanding-none -DTEST_TRAP -c early/entry.S -o out/virt/trap.o
python3 -m ziglang ld.lld -T early/image.ld -o out/virt/trap.elf out/virt/trap.o out/virt/fdt.c.o out/virt/virt.c.o out/virt/pages.c.o
python3 -m ziglang objcopy -O binary out/virt/trap.elf out/virt/trap.bin
compile -DTEST_SPLIT -c early/virt.c -o out/virt/split.o
python3 -m ziglang ld.lld -T early/image.ld -o out/virt/split.elf out/virt/entry.S.o out/virt/fdt.c.o out/virt/split.o out/virt/pages.c.o
python3 -m ziglang objcopy -O binary out/virt/split.elf out/virt/split.bin
