#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p out/virt
case "${1:-}" in
    --upstream|--xnu) python3 build_manifest.py begin early "$1" ;;
    *) python3 build_manifest.py begin early ;;
esac
compile() {
    python3 -m ziglang cc -target aarch64-freestanding-none -DQEMU_VIRT_ONLY -mstrict-align -mgeneral-regs-only -Xclang -target-feature -Xclang -neon -Xclang -target-feature -Xclang -fp-armv8 -ffreestanding -fno-stack-protector -fno-builtin -fpie -Os "$@"
}
compile -c early/payload.S -o out/virt/payload.o
python3 -m ziglang objcopy -O binary -j .text out/virt/payload.o out/virt/payload.bin
python3 early/pack_fixture.py
compile -c out/virt/embed.S -o out/virt/embed.S.o
for f in entry.S fdt.c pages.c tables.c mmu.c virt.c macho.c handoff.c; do
    compile -c early/$f -o out/virt/$f.o
done
link_image() {
    python3 -m ziglang ld.lld -T early/image.ld -o out/virt/$1.elf \
        out/virt/$2.o out/virt/fdt.c.o out/virt/$3.o out/virt/pages.c.o \
        out/virt/tables.c.o out/virt/mmu.c.o out/virt/macho.c.o out/virt/${4:-handoff.c}.o out/virt/embed.S.o ${5:-} ${6:-}
    python3 -m ziglang objcopy -O binary out/virt/$1.elf out/virt/$1.bin
    python3 early/pack_fixture.py --check out/virt/$1.bin
}
link_image virt entry.S virt.c
compile -DTEST_TRAP -c early/entry.S -o out/virt/trap.o
link_image trap trap virt.c
for mode in split high ro gap xn; do
    flag=$(printf '%s' "$mode" | tr '[:lower:]' '[:upper:]')
    compile -DTEST_$flag -c early/virt.c -o out/virt/$mode.o
    link_image "$mode" entry.S "$mode"
done
compile -DTEST_BADARGS -c early/handoff.c -o out/virt/badargs.o
link_image badargs entry.S virt.c badargs
if [ "${1:-}" = "--upstream" ] || [ "${1:-}" = "--xnu" ]; then
    python3 early/pack_fixture.py --adt
    compile -c out/virt/adt.S -o out/virt/adt.o
    compile -DUPSTREAM_ADT -c early/handoff.c -o out/virt/upstream.o
    link_image upstream entry.S virt.c upstream out/virt/adt.o
    python3 early/pack_fixture.py --adt --check out/virt/upstream.bin
fi
if [ "${1:-}" = "--xnu" ]; then
    python3 xnu_objects.py
    compile -c out/virt/xnu_move.S -o out/virt/xnu_move.o
    compile -DUPSTREAM_ADT -DTEST_XNU_MOVE -c early/handoff.c -o out/virt/xnu_stage.o
    compile -DTEST_XNU_MOVE -c early/virt.c -o out/virt/xnu_virt.o
    link_image xnu entry.S xnu_virt xnu_stage out/virt/adt.o out/virt/xnu_move.o
    python3 early/pack_fixture.py --adt --check out/virt/xnu.bin
fi
outputs="out/virt/virt.bin out/virt/trap.bin out/virt/split.bin out/virt/high.bin out/virt/ro.bin out/virt/gap.bin out/virt/xn.bin out/virt/badargs.bin"
if [ "${1:-}" = "--upstream" ] || [ "${1:-}" = "--xnu" ]; then
    outputs="$outputs out/virt/upstream.bin"
fi
if [ "${1:-}" = "--xnu" ]; then
    outputs="$outputs out/virt/xnu.bin"
fi
python3 build_manifest.py finish early $outputs
