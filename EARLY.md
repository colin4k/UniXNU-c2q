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

只做早期构建时，sh early/build.sh 在 out/manifest/early.json 写记录并在编译前核对上游：无参数生成 8 个普通镜像，只依赖早期源文件与早期记录，不依赖 ADT；`--upstream` 还要求有效的 sources 记录与 out/integration/mock.adt；`--xnu` 另外需要 sources 记录中的 bcopy.o 与 xnu_objects.py。发布 early 记录前会再次核对所选上游，若 sources 已失效则先提示重建 sources。sh build.sh 在测试前先发布 efi 记录。旧 out/ 没有 out/manifest/ 记录，升级后需按报错提示先重建一次。这些记录防止误混用旧产物，不防御同时伪造产物和记录；检查通过或 QEMU 通过都不代表完整内核、真机或 iOS 启动。记录格式、报错含义与各阶段重建顺序见 [XNU.md](XNU.md)。

本地复测使用 QEMU 10.0.13 和 Debian EDK2 2025.02。结果如下，描述符个数会随固件变化。

| 路径 | RAM | FDT 结果（起点、长度） | 其他输出 |
|---|---:|---|---|
| ARM64 直接入口 | 512 MiB | 0x40000000, 0x20000000 | VIRT END |
| EDK2 + ramfb | 512 MiB | 0x40000000, 0x20000000 | 80 个描述符，800×600 GOP |
| ARM64 直接入口 | 768 MiB | 0x40000000, 0x30000000 | VIRT END |
| EDK2 无显示 | 768 MiB | 0x40000000, 0x30000000 | 77 个描述符，按预期无 GOP |

## 与 arm_init 链的关系

early/ 目录还包含 early/arminit_layout.c 与 early/arminit.S，它们只用于独立的 arminit 阶段构建固定布局镜像，不参与 early 的八个普通镜像、upstream.bin 或 xnu.bin。因为早期文件按目录扫描登记，改动这两个文件会使 sources、cold、smp、arminit 和 early 记录失效，按 XNU.md 的提示依次重建即可。arm_init 链的环境、边界与结果见 [ARM-INIT.md](ARM-INIT.md)。

## 真机缺口

[SM-T970 的移植记录](https://github.com/rui12366B/UniXNU-gts7xlwifi/blob/c7e2944c15122790c0bf8bcef392e2e7f3686793/porting.toml) 明确依赖独立 UEFI 工程，未在仓库中提供该固件。c2q 仍需确认三星实际启动交接、实机内存图、安全的日志通道及面板状态。没有这些证据时，继续保留 example=true。诊断 DTB 不作为 QEMU 或手机的启动 DTB。

## 交叉检查同一次 EFI 启动的输出

使用 `python3 check_map.py out/ramfb-512.log --handoff`。输入从 MAP 到 GOP 最后一行，允许前置固件横幅。省略选项可继续读取旧版仅含内存图的日志。命令行默认同时列出与 REV07C 静态保留区的交集，仅在设备匹配时才有参考意义。QEMU 测试传入空保留区表。

严格模式要求所有 EFI 类型 7 区间位于 FDT 声明的 RAM 内。对于 GOP 线性 RGB/BGR 模式，按每像素 4 字节核对行跨度和容量，要求完整缓冲区由 EFI 保留或 MMIO 描述符覆盖。该保守条件可能拒绝其他固件分配方式。无 GOP 时只检查内存。静态交集不会授予写权限，boot_validated 始终为 false。

回放 512 MiB virt 样本时，800×600 缓冲区行跨度为 3200 字节，容量 3145728 字节，完整落在类型 0 的描述符内。768 MiB 样本没有 GOP。两者都不能确定 c2q 的物理地址。

## QEMU virt 的 EL1 异常诊断

运行 `sh early/build.sh` 生成正常入口 virt.bin 和独立的故障测试 trap.bin。使用 `python3 qemu_check.py --bios-dir /usr/share/seabios` 复测。仅测试异常入口可运行 `python3 -c 'from qemu_check import boot; boot(512, trap=True)'`。

入口要求 EL1，其他异常级停在等待循环。屏蔽异步异常后设置 SP_EL1 与 2 KiB 对齐的 VBAR_EL1。发生异常时重置栈，通过 virt PL011 输出向量槽、ESR_EL1、相对镜像开头的 ELR_EL1 偏移及 FAR_EL1 原始值，然后停机。只有异常类型和有效位允许时才可解释 FAR。该路径不恢复现场，也不保证串口或内存故障时能输出。

故障镜像在安装向量后执行 BRK #0xc2。测试检查当前 EL 使用 SP_EL1 的同步异常槽 4、ESR 0xf20000c2，并从二进制偏移读取原始指令核对 BRK 编码。正常镜像不插入这个断点。该入口独立于 EFI 应用，不适用于三星实机。

## QEMU virt 早期页分配

直接入口从最多 16 个 FDT 内存段建立单调分配器，以 4096 字节为页，支持按 2 的幂对齐。分配器仅返回地址，QEMU 测试入口负责页面读写，不提供释放或并发访问。跳过 RAM 前 2 MiB、镜像至栈顶的对齐范围、FDT 本体及 FDT 头指向的保留表。最多登记 32 段（含三段自身保护）。表损坏或容量不足时放弃整个池。

仅用于本仓库生成的 QEMU virt 直接启动环境。碰到 reserved-memory 子树、initrd、linux,usable-memory-range 或重叠内存段就停止分配。EFI 路径继续只读取内存图。手机有动态保留区，禁止使用此虚拟机内存布局。

默认 512 和 768 MiB 两组启动中，首个 4 KiB 页起点应为 0x40200000，下一笔 64 KiB 对齐的两页起点为 0x40210000。QEMU 测试同时核对两项。Zig 0.13 编译对齐判断时可能生成 SIMD 指令，实测触发 ESR 0x1fe00000，因此构建脚本显式禁用 NEON 与 FP。通过主机测试可独立验证保留表终止符、重叠、溢出、耗尽和未支持的 FDT 布局。

### 跨段与读写验证

先按物理地址升序登记不重叠的内存段，首次成功分配后冻结段列表。单次请求必须完全落在一个段内。跳到下一段后不再利用前一段余量，失败时保留原游标。仅处理本项目 512 和 768 MiB QEMU virt 测试配置。

执行 `python3 -c 'from qemu_check import boot; boot(512, split=True)'` 可单独复测 split.bin。测试入口将虚拟机原有连续 RAM 在软件中拆分，排除 [0x40201000, 0x40400000)。首笔从 0x40200000 分配一页，下一笔从 0x40400000 分配两页。这个测试不模拟物理总线故障。正常和拆分入口都对三个页面逐字写入地址及其反码，每轮在所有页面写完后读回比对，最后清零。该测试不会运行在 EFI 应用或手机上。

## EL1 地址转换与页面权限

仅在 QEMU virt 单核直接入口启用。运行上面的完整复测命令，或先执行 `sh early/build.sh`，再单独执行 `python3 -c 'from qemu_check import boot; boot(512, fault="ro")'`。EFI 探针不会更改页表。

页分配器提供连续十页用于构建三级页表。TTBR0_EL1 使用 39 位虚拟地址、40 位物理地址和 4 KiB 页。TTBR1 遍历关闭。保持指令和数据缓存关闭。普通内存使用不可缓存属性，PL011 使用 Device-nGnRnE。代码区只读可执行，常量只读不可执行，数据和栈可写不可执行。每种权限独占完整页。页表在启用后不再修改。

测试程序保留自身、栈、UART 和一个测试页的恒等映射。另有三页供 [Mach-O 交接实验](HANDOFF.md) 使用。另将 0x80000000 映射到第一个测试页，0x80001000 映射到第二个测试页。它使用 AT S1E1R 与 PAR_EL1 核对物理页，验证只读页预写值，通过虚拟地址写入后从恒等映射读回，并确认下一页未映射。通过后才打印 MMU OK。

| 独立镜像 | 预期行为 | ESR_EL1 | FAR_EL1 |
|---|---|---|---|
| ro.bin | 写只读页触发权限异常 | 0x9600004f | 0x80001000 |
| gap.bin | 读未映射页触发转换异常 | 0x96000007 | 0x80002000 |
| xn.bin | 在数据页取指触发权限异常 | 0x8600000f | 0x80000000 |

三个用例均须先完成正常转换，再从当前 EL 的同步异常槽 4 输出对应的原因与地址。异常后停止，正常镜像继续至 VIRT END。若 MMU 切换后连向量都无法取指，可向 QEMU 添加 `-d int,mmu` 查看首次异常。早期测试曾因 GOT 保存链接地址而丢失运行时代码映射。当前链接脚本拒绝非空 GOT，并使用隐藏符号进行 PC 相对寻址。

### 高地址验证

用 `python3 -c 'from qemu_check import boot; boot(6144)'` 单独运行 high.bin。该实验需要 64 位主机能为 QEMU 预留 6 GiB 客户机 RAM 地址空间。virt 的内存起点为 1 GiB，终点为 7 GiB。测试人为跳过一段可用内存，将只读测试页放在 0x180000000，页表也由同一个分配器在其后分配。先在关闭 MMU 时写入已知值，再通过虚拟地址 0x80001000 读回，并检查翻译出的完整物理页号。若物理地址被截断成 32 位，验证会失败。

这个测试覆盖 REV07C 相机分配窗口所需的高地址位。0x180000000 为本次虚拟机测试选择的地址，实机相机缓冲区地址依然未知。此处未验证 XNU 页表、缓存一致性、多核 TLB 同步或内核交接。
