# XNU 源码与 ARM64 验证

本实验验证源码补丁、启动参数、设备树传递和 ARM64 启动页表。Unicorn 单独运行 XNU 入口汇编，QEMU 运行集成了 XNU 内存复制函数的测试程序。接收设备树的程序仍是本仓库的 [Mach-O 测试程序](HANDOFF.md)。没有生成可供 SM-N9860 刷写的镜像。

## 在 Linux 上复测

准备 Git、Python 3.12、主机 C 编译器、bison、flex、m4、tcsh、unifdef、device-tree-compiler、qemu-system-arm、qemu-efi-aarch64 和 seabios。在 Python 虚拟环境中，从仓库根目录按顺序执行以下命令。发行版差异见 [EARLY.md](EARLY.md)。

~~~sh
python3 -m pip install ziglang==0.13.0 unicorn==2.1.4 pefile==2024.8.26
python3 build_board.py
python3 diagnostic_sources.py --entry
sh early/build.sh --xnu
sh build.sh
python3 qemu_check.py --xnu --bios-dir /usr/share/seabios
~~~

首次运行需下载 [上游组件](diagnostic-sources.json) 和 [XNU 源码](xnu-source.json)。每次校验压缩包的 SHA-256，在临时目录展开并应用补丁。无需 IPSW、三星固件、手机或解锁操作。生成文件位于 out，勿提交或分发实验镜像。只验证独立函数时可用 `--xnu` 替换第二步的 `--entry`。单独运行 sh build.sh 时，缺少目标文件会跳过对应测试。对比不同版本时请使用干净工作目录，避免复用旧的 out/xnu-objects。

## 补丁依赖

配置 ipados-17.7.11-21H461 固定到 [XNU 10063.141.1](https://github.com/apple-oss-distributions/xnu/tree/d8b80295118ef25ac3a784134bcf95cd8e88109f)。原来解析出的 61 个补丁在第 59 个 zzz-boot-progress.patch 处失败。它依赖 bsd/kern/bsd_init.c 中的 PMGR 条件代码。

参考 [SM-T970 的补丁顺序](https://github.com/rui12366B/UniXNU-gts7xlwifi/blob/main/patches/xnu/before-os.series)，在 SoC 与 OS 两组之间加入 [before-os.series](patches/xnu/before-os.series)，复用上游 sheng-platform-power.patch。c2q 显式保持 CONFIG_XNU_SHENG_PMGR=n。加上 c2q 的页表容量调整后，脚本逐个应用 63 个补丁并检查失败或跳过情况。补丁能应用只证明源码上下文匹配，相关驱动仍需编译和实测。

## 验证结果与边界

| 检查 | 验证内容 |
| --- | --- |
| 启动参数 | [xnu_layout.c](early/xnu_layout.c) 引用打过补丁的 XNU 头文件。逐项检查 13 个字段的宽度和偏移、总长 1,152 字节及版本常量。沿用上游 BCM2837 配置入口，检查 8 核、2 簇及 AMP 宏。这些值只描述编译配置。 |
| 交叉编译 | [xnu_objects.py](xnu_objects.py) 用 Zig 自带的 Clang 编译 10 个独立的 ARM64 汇编文件，检查 Mach-O 类型、iOS 17.0 最低部署目标和导出符号。入口实验另生成 start.o，布局检查另生成 layout.o。WKdm 和 LZ4 仅检查编译产物。 |
| 函数执行 | Unicorn 执行 memmove、memset、memcmp_zero_ptr_aligned、strnlen 和 strncmp。覆盖重叠复制、非对齐填充、尾字节非零、长度截断和限长比较。只接受无重定位的独立代码段。 |
| QEMU | xnu.bin 在开启 MMU 前调用从 bcopy.o 提取的 memmove，检查返回指针并逐字节核对 13,680 字节的 [混合 ADT](UPSTREAM.md)。随后测试程序通过虚拟地址读取只读 ADT，检查节点和 CPU 标签。 |

检查 out/xnu-512.log 中的顺序。应先出现 XNU MEMMOVE OK，再出现 UNIXNU ADT OK、MACHO RETURN OK、MMU OK 和 VIRT END。它们只能证明测试程序完成交接。QEMU 的 512 MiB 测试内存不能用于推断手机的物理内存布局。

## ARM64 入口与启动页表

[xnu_entry.py](xnu_entry.py) 在临时目录构建 XNU SETUP/config 主机工具，用 doconf 生成 DEVELOPMENT、ARM64、BCM2837、iPhoneOS 的配置头。交叉编译未改写的 genassym.c，解析 138 个常量，生成 out/xnu-objects/assym.s。Clang 有时把一个数字输出为单字节字符，如 .byte 56 表示字符 8。脚本校验 5 个 boot_args 偏移、4 KiB 页和表池大小后，再编译 start.s。这里只复现入口所需的构建步骤。

[xnu_bootstrap.py](xnu_bootstrap.py) 检查 __start 到 _start_first_cpu 的分支，仅处理这段执行路径所需的 11 条 PAGE21 和 PAGEOFF12 重定位。异常向量来自目标文件。模拟器为 Mach 头、两种栈顶、页表池与 arm_init 提供测试地址。输入为简化的 boot_args 与非缓存 Mach 头。只有表池可写，前后均未映射。成功路径在 common_start 第一条指令之前停止，未启用 XNU 的 MMU，未执行 arm_init。

每次将表池预填为非零值，随后逐字节核对两个根表、全部 2 MiB 块描述符和空闲区，同时检查 VBAR_EL1、栈指针与参数寄存器。测试声明的窗口大小只参与地址计算，模拟器无需分配对应容量的实际 RAM。

### 为什么调整页表池

上游的 4 KiB 配置预留 16 页。实测 6 GiB 对齐窗口通过，8 GiB 进入容量保护分支。每个二级表覆盖 1 GiB，每条映射在起点未按 GiB 对齐时可能多用一页。要覆盖 12 GiB，恒等映射和内核虚拟映射各需最多 13 页，加上两个根表共 28 页。

[c2q 补丁](patches/xnu/c2q-bootstrap-capacity.patch) 仅在本板的补丁队列中生效。它将 BOOTSTRAP_TABLE_SIZE 调整为 112 KiB，保留上游容量保护。该宏同时决定 arm_vm_init.c 的静态数组大小和 genassym.c 输出的界限。完整内核链接后还需核对新增的 48 KiB 对布局的影响。

| 合成内存窗口 | 执行结果 |
| --- | --- |
| 512 MiB、6 GiB、8 GiB、12 GiB，起点按 GiB 对齐 | 两套映射与独立计算一致 |
| 12 GiB，物理起点 0x180200000，虚拟起点 0xfffffff000200000 | 两套映射均跨越额外的 1 GiB 边界，28 页全部用满 |
| 14 GiB，起点按 GiB 对齐 | 在下一页分配前进入原有自循环保护，未写出表池 |

12 GiB 是容量测试值。安卓 MemTotal、设备标称内存和启动环境可交付的连续物理地址范围含义不同，无法据此推导真机映射。这里也没有验证非连续内存、保留区或其他启动阶段的容量上限。

## 完整内核仍需的工作

入口目标文件仍有 14 个外部符号待解析，包括 _arm_init、_set_mmu_ttb 和 _sysreg_restore。下一步需要核对真实链接布局、系统寄存器配置及切换地址空间后的执行路径。完整构建仍需支持 __builtin_xnu_type_summary 的编译器、migcom、iig 和 Darwin 链接工具。普通 Clang 19 缺少该内建函数。真机启动入口、可用内存和动态保留区仍待确认。保持 board.toml 的 example = true。
