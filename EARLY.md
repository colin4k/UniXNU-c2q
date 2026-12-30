# 0.3 · ARM64 启动交接验证

这轮验证了两个入口读取运行时内存的能力。运行平台为 QEMU virt，CPU 为 Cortex-A72。手机未刷写，未运行 XNU。

## 原厂镜像核对

用 N9860ZCSDHYD1 三份解压镜像执行以下只读检查。结果见 [boot-layout-chc.json](boot-layout-chc.json)。

~~~sh
python3 boot_layout.py out/fw > out/layout.json
diff -u boot-layout-chc.json out/layout.json
~~~

Boot 和 Recovery 均为 v2 头，页长 4096。两份原始 ARM64 Image 的文件长度为 53,231,628 字节，内核头声明的 image_size 为 72,134,656 字节，text_offset 为 0x80000。文件长度和运行时占用不同。两份内核 SHA-256 一致，两份 DTB 段 SHA-256 也一致。Recovery 内的 3,095,161 字节 DTBO 段与独立分区对应前缀一致。AVBf 仅标识页尾结构，未做签名验证。镜像头无法证明三星会向替代程序交付哪些寄存器或内存范围。

## 两个验证入口

- early/entry.S 通过 ARM64 Image 入口保留 x0，使用自己的栈。仅 early/virt.c 访问 QEMU PL011。此地址专属于虚拟机，严禁把 virt.bin 封装成手机镜像。保持 -mstrict-align 和 -mgeneral-regs-only。首次早期测试中，未对齐加载触发 EL1 Data Abort，使用严格对齐后复测通过。
- probe.zig 在已有的 ARM64 UEFI 环境中读取内存图，并从 EFI 配置表查找 FDT。仅输出 BANK 起点与长度，不记录序列号、启动参数或设备标识。缺失 FDT 或 GOP 不影响已有内存图输出。
- 两者共用 early/fdt.c。只读取根下启用的 memory 节点，要求 FDT v17、地址与长度各两单元。拒绝零长度、越界、回绕和截断。仅接收固件提供的可信可读地址，8 MiB 为解析上限，不能证明指针指向的物理区域已映射。BANK 表示声明的 RAM，不能直接作为空闲空间分配。禁止根据 QEMU 结果填入手机内存范围。

## Linux 复测

安装 Python 3.12、主机 C 编译器、device-tree-compiler、qemu-system-arm、qemu-efi-aarch64、seabios。按 [诊断说明](DIAGNOSTICS.md) 安装 Python 依赖，然后执行：

~~~sh
sh early/build.sh
python3 build_board.py
sh build.sh
python3 qemu_check.py --bios-dir /usr/share/seabios
~~~

可用 --efi 指定 QEMU_EFI.fd。脚本不挂载磁盘，不联网，收到完整诊断输出即终止虚拟机。仅私有镜像相关测试需额外准备 [本地固件](HARDWARE.md)。

本地复测使用 QEMU 10.0.13 和 Debian EDK2 2025.02。结果如下，描述符个数会随固件变化。

| 路径 | RAM | FDT 结果（起点、长度） | 其他输出 |
|---|---:|---|---|
| ARM64 直接入口 | 512 MiB | 0x40000000, 0x20000000 | VIRT END |
| EDK2 + ramfb | 512 MiB | 0x40000000, 0x20000000 | 80 个描述符，800×600 GOP |
| ARM64 直接入口 | 768 MiB | 0x40000000, 0x30000000 | VIRT END |
| EDK2 无显示 | 768 MiB | 0x40000000, 0x30000000 | 77 个描述符，按预期无 GOP |

## 真机缺口

[SM-T970 的移植记录](https://github.com/rui12366B/UniXNU-gts7xlwifi/blob/c7e2944c15122790c0bf8bcef392e2e7f3686793/porting.toml) 明确依赖独立 UEFI 工程，未在仓库中提供该固件。c2q 仍需确认三星实际启动交接、实机内存图、安全的日志通道及面板状态。没有这些证据时，继续保留 example=true。诊断 DTB 不作为 QEMU 或手机的启动 DTB。
