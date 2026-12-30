#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p out
python3 -m ziglang build-exe probe.zig early/fdt.c -cflags -ffreestanding -- -target aarch64-uefi -O ReleaseSmall -femit-bin=out/c2q.efi
python3 -m unittest -v
