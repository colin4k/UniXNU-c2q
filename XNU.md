# XNU 源码与 ARM64 验证

本实验回答三个问题。上游补丁能否按配置顺序应用，启动参数结构能否与指定版本的 XNU 对齐，XNU 的内存复制函数能否在 QEMU 启动早期传递测试设备树。接收设备树的程序仍是本仓库的 [Mach-O 测试程序](HANDOFF.md)。没有生成可供 SM-N9860 刷写的镜像。

## 在 Linux 上复测

准备 Git、Python 3.12、主机 C 编译器、device-tree-compiler、qemu-system-arm、qemu-efi-aarch64 和 seabios。在 Python 虚拟环境中，从仓库根目录按顺序执行以下命令。发行版差异见 [EARLY.md](EARLY.md)。

~~~sh
python3 -m pip install ziglang==0.13.0 unicorn==2.1.4 pefile==2024.8.26
python3 build_board.py
python3 diagnostic_sources.py --xnu
sh early/build.sh --xnu
sh build.sh
python3 qemu_check.py --xnu --bios-dir /usr/share/seabios
~~~

首次运行需下载 [上游组件](diagnostic-sources.json) 和 [XNU 源码](xnu-source.json)。每次校验压缩包的 SHA-256，在临时目录展开并应用补丁。无需 IPSW、三星固件、手机或解锁操作。生成文件位于 out，勿提交或分发实验镜像。单独运行 sh build.sh 时，缺少目标文件会跳过对应测试。

## 补丁依赖

配置 ipados-17.7.11-21H461 固定到 [XNU 10063.141.1](https://github.com/apple-oss-distributions/xnu/tree/d8b80295118ef25ac3a784134bcf95cd8e88109f)。原来解析出的 61 个补丁在第 59 个 zzz-boot-progress.patch 处失败。它依赖 bsd/kern/bsd_init.c 中的 PMGR 条件代码。

参考 [SM-T970 的补丁顺序](https://github.com/rui12366B/UniXNU-gts7xlwifi/blob/main/patches/xnu/before-os.series)，在 SoC 与 OS 两组之间加入 [before-os.series](patches/xnu/before-os.series)，复用上游 sheng-platform-power.patch。c2q 显式保持 CONFIG_XNU_SHENG_PMGR=n。脚本逐个应用 62 个补丁并检查失败或跳过情况。补丁能应用只证明源码上下文匹配，相关驱动仍需编译和实测。

## 验证结果与边界

| 检查 | 验证内容 |
| --- | --- |
| 启动参数 | [xnu_layout.c](early/xnu_layout.c) 引用打过补丁的 XNU 头文件。逐项检查 13 个字段的宽度和偏移、总长 1,152 字节及版本常量。沿用上游 BCM2837 配置入口，检查 8 核、2 簇及 AMP 宏。这些值只描述编译配置。 |
| 交叉编译 | [xnu_objects.py](xnu_objects.py) 用 Zig 自带的 Clang 编译 10 个 ARM64 汇编文件，检查 Mach-O 类型、iOS 17.0 最低部署目标和导出符号。布局检查另生成 layout.o。WKdm 和 LZ4 仅检查编译产物。 |
| 函数执行 | Unicorn 执行 memmove、memset、memcmp_zero_ptr_aligned、strnlen 和 strncmp。覆盖重叠复制、非对齐填充、尾字节非零、长度截断和限长比较。只接受无重定位的独立代码段。 |
| QEMU | xnu.bin 在开启 MMU 前调用从 bcopy.o 提取的 memmove，检查返回指针并逐字节核对 13,680 字节的 [混合 ADT](UPSTREAM.md)。随后测试程序通过虚拟地址读取只读 ADT，检查节点和 CPU 标签。 |

检查 out/xnu-512.log 中的顺序。应先出现 XNU MEMMOVE OK，再出现 UNIXNU ADT OK、MACHO RETURN OK、MMU OK 和 VIRT END。它们只能证明测试程序完成交接。QEMU 的 512 MiB 测试内存不能用于推断手机的物理内存布局。

## 完整内核仍需的工作

Linux 主机依赖检查通过后，仍需准备支持 __builtin_xnu_type_summary 的编译器、migcom、iig 和 Darwin 链接工具。当前普通 Clang 19 缺少该内建函数。直接编译 start.s 还缺构建过程生成的 assym.s。下一步应由完整构建流程生成偏移量并验证内核入口。同时仍须独立确认真机的启动入口、可用内存及动态保留区。保持 board.toml 的 example = true。
