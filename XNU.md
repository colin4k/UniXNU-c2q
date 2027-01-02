# XNU 源码与 ARM64 验证

本实验验证源码补丁、启动参数、设备树传递和 ARM64 启动页表。Unicorn 单独验证启动页表。QEMU 分别运行 [Mach-O 交接测试](HANDOFF.md) 与使用真实 XNU 启动代码片段的冷启动实验。没有生成可供 SM-N9860 刷写的镜像。

## 在 Linux 上复测

准备 Git、Python 3.12、主机 C 编译器、bison、flex、m4、tcsh、unifdef、device-tree-compiler、qemu-system-arm、qemu-efi-aarch64 和 seabios。在 Python 虚拟环境中，从仓库根目录按顺序执行以下命令。发行版差异见 [EARLY.md](EARLY.md)。

~~~sh
python3 -m pip install ziglang==0.13.0 unicorn==2.1.4 pefile==2024.8.26
python3 build_board.py
python3 diagnostic_sources.py --entry
python3 xnu_cold.py --platform --identify --timer --queue --context
python3 -c "import xnu_arminit; xnu_arminit.build()"
sh early/build.sh --xnu
sh build.sh
python3 qemu_check.py --xnu --cold --platform --identify --timer --queue --context --arminit --bios-dir /usr/share/seabios
~~~

首次运行需下载 [上游组件](diagnostic-sources.json) 和 [XNU 源码](xnu-source.json)。每次校验压缩包的 SHA-256，在临时目录展开并应用补丁。无需 IPSW、三星固件、手机或解锁操作。生成文件位于 out，勿提交或分发实验镜像。只验证独立函数时可用 `--xnu` 替换第二步的 `--entry`，跳过 xnu_cold.py 并去掉最后的 `--cold`、`--platform`、`--identify`、`--timer`、`--queue` 和 `--context`。单独运行 sh build.sh 时，缺少目标文件会跳过对应测试。

### 构建记录与重建

sources、cold、smp、arminit、early、efi 六个阶段各在 out/manifest/<stage>.json 写一份记录，保存有效选项、输入和输出的 SHA-256。构建阶段先作废旧记录并核对上游，编译与既有校验通过、输入未变且本次输出集合完全匹配后才发布；发布前还会按本轮选项重新核对上游记录，上游失效时先列出 sources 重建命令再列出本阶段命令。重复或非法的输出路径、记录文件的读写异常都按构建拒绝处理，不写出本机路径；中断或失败不留下有效记录。通过 diagnostic_sources.py 校验归档后构建时，sources 记录标为 archive；直接运行 upstream_check.py 时，只有两棵源码树的字节与 out/upstream 中 SHA-256 匹配的归档一致才标 archive，否则保守标为 vendored。旧的 out/ 目录没有这些记录，升级后第一次运行会要求重建一次。

运行 qemu_check.py、xnu_smp.py 或 trace_ipc.py 时，先按所选镜像的依赖链核对记录，再启动任何 QEMU、nm 或 dumpdtb 进程。错误首行区分 `Stale build products. Build stopped.` 与 `Stale build products. QEMU was not started.`；每行列出阶段、仓库相对路径和原因（missing、changed、changed during build、requires 等），最后按 sources、cold、smp、arminit、early、efi 的顺序去重列出最小重建命令。命令均在仓库根执行；选择多个 cold 层时取最高一层，`--context` 已包含 SMP 构建，因此不会再单列 SMP 命令。修改 early/ 或导入闭包中的任一模块会使依赖它的阶段失效，需要按提示重建。

这些检查用于防止误混用旧产物、旧对象或不同配置生成的镜像，并不防御同时伪造产物与记录的攻击者。检查通过或 QEMU 场景通过都不代表完整内核、真机或 iOS 启动。

[arm_init 连续执行链](ARM-INIT.md) 单独构建五个固定布局镜像（arminit、arminitargs、arminitmap、arminitreloc、arminittree），属于 arminit 阶段而非 early 镜像。运行 qemu_check.py --arminit 会在原有场景之后依次核对这五例；只覆盖 QEMU virt 单核、512 MiB 测试内存，在 BL _thread_bootstrap 处停止，不验证线程自举、完整内核或手机启动。

上下文构建和回归还包含[多核启动与核间中断](SMP.md)、[跨核唤醒与线程迁移](MIGRATION.md)、[并行调度与跨核抢占](PARALLEL.md)、[定时器抢占与跨核恢复](TIMESLICE.md)、[持续调度与休眠唤醒](STREAM.md)、[多核 WaitQ 事件与超时竞争](SMP-WAIT.md)、[独立锁与提前唤醒](INTERLOCK.md)、[跨核迁移后的定时器重新登记](REARM.md)和[CPU 下线与重新上线](HOTPLUG.md)。每类独立镜像各有 12 组测试，覆盖 PSCI、GICv3、XNU 上下文、多生产者队列、优先级运行队列及抢占恢复。运行 `python3 xnu_smp.py --trace` 可逐核核对指令轨迹。下文单核用例的数量单独统计。

## 补丁依赖

配置 ipados-17.7.11-21H461 固定到 [XNU 10063.141.1](https://github.com/apple-oss-distributions/xnu/tree/d8b80295118ef25ac3a784134bcf95cd8e88109f)。原来解析出的 61 个补丁在第 59 个 zzz-boot-progress.patch 处失败。它依赖 bsd/kern/bsd_init.c 中的 PMGR 条件代码。

参考 [SM-T970 的补丁顺序](https://github.com/rui12366B/UniXNU-gts7xlwifi/blob/main/patches/xnu/before-os.series)，在 SoC 与 OS 两组之间加入 [before-os.series](patches/xnu/before-os.series)，复用上游 sheng-platform-power.patch。c2q 显式保持 CONFIG_XNU_SHENG_PMGR=n。加上 c2q 的页表容量调整后，脚本逐个应用 63 个补丁并检查失败或跳过情况。补丁能应用只证明源码上下文匹配，相关驱动仍需编译和实测。

## 验证结果与边界

| 检查 | 验证内容 |
| --- | --- |
| 启动参数 | [xnu_layout.c](early/xnu_layout.c) 引用打过补丁的 XNU 头文件。逐项检查 13 个字段的宽度和偏移、总长 1,152 字节及版本常量。沿用上游 BCM2837 配置入口，检查 8 核、2 簇及 AMP 宏。这些值只描述编译配置。 |
| 交叉编译 | [xnu_objects.py](xnu_objects.py) 用 Zig 自带的 Clang 编译 10 个独立的 ARM64 汇编文件，检查 Mach-O 类型、iOS 17.0 最低部署目标和导出符号。入口实验还编译 start.s、machine_routines_asm.s、arm_init.c 和 arm_vm_init.c。layout.o 与 registers.o 用于检查结构和提取寄存器常量。WKdm 和 LZ4 仅检查编译产物。 |
| 函数执行 | Unicorn 执行 memmove、memset、memcmp_zero_ptr_aligned、strnlen 和 strncmp。覆盖重叠复制、非对齐填充、尾字节非零、长度截断和限长比较。只接受无重定位的独立代码段。 |
| QEMU | xnu.bin 在开启 MMU 前调用从 bcopy.o 提取的 memmove，检查返回指针并逐字节核对 13,680 字节的 [混合 ADT](UPSTREAM.md)。随后测试程序通过虚拟地址读取只读 ADT，检查节点和 CPU 标签。 |

检查 out/xnu-512.log 中的顺序。应先出现 XNU MEMMOVE OK，再出现 UNIXNU ADT OK、MACHO RETURN OK、MMU OK 和 VIRT END。它们只能证明测试程序完成交接。QEMU 的 512 MiB 测试内存不能用于推断手机的物理内存布局。

## ARM64 入口与启动页表

[xnu_entry.py](xnu_entry.py) 在临时目录构建 XNU SETUP/config 主机工具，用 doconf 生成 DEVELOPMENT、ARM64、BCM2837、iPhoneOS 的配置头。交叉编译未改写的 genassym.c，解析 138 个常量，生成 out/xnu-objects/assym.s。Clang 有时把一个数字输出为单字节字符，如 .byte 56 表示字符 8。脚本校验 5 个 boot_args 偏移、4 KiB 页和表池大小后，再编译 start.s。这里只复现入口所需的构建步骤。

[xnu_bootstrap.py](xnu_bootstrap.py) 检查 __start 到 _start_first_cpu 的分支，仅处理这段执行路径所需的 11 条 PAGE21 和 PAGEOFF12 重定位。异常向量来自目标文件。模拟器为 Mach 头、两种栈顶、页表池与 arm_init 提供测试地址。输入为简化的 boot_args 与非缓存 Mach 头。只有表池可写，前后均未映射。Unicorn 的成功路径在 common_start 第一条指令之前停止，未启用 XNU 的 MMU，未执行 arm_init。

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

## QEMU 冷启动与地址切换

[xnu_cold.py](xnu_cold.py) 为 QEMU virt 的 Cortex-A72 默认生成两个仅用于模拟器的 ELF，指定 `--platform` 后增加两个平台初始化用例，使用 512 MiB RAM、单核和 4 KiB 页表。启动地址、简化的 Mach 头、栈空间、启动参数、异常向量和设备树来自测试环境。构建器检查目标文件、符号、重定位与指令布局，按本实验的固定地址解析冷启动路径。没有对完整内核执行链接。

基础用例 cold 和 coldfault 的执行顺序如下。

1. [测试入口](early/cold.S) 在 EL1 将 boot_args 的物理指针放入 x0，跳到 XNU 的 __start。_start_first_cpu 写入恒等映射和内核虚拟映射。
2. common_start 使用从 proc_reg.h 编译得到的 TCR_EL1_BOOT。它调用 machine_routines_asm.s 中的 set_mmu_ttb，设置两套页表、内存属性和异常向量，随后开启 MMU 并转到高位虚拟地址。
3. 执行 arm_init.o 中 _arm_init 的前 10 条指令，建立 192 字节栈帧并保存参数。第 11 条指令是带重定位的 BL，测试链接到 arm_vm_init.o 中的 arm_set_kernel_tbi。该配置的函数体只有一条 ret。它返回后，测试代码立即接管，不再执行 arm_init 的后续初始化。
4. 探针检查保存的返回地址和参数，用 AT S1E1R 查询虚拟地址对应的物理页，并从两套映射逐字节比较 13,680 字节的 ADT。主机根据本次生成的 ADT 独立计算校验值。收集完成后，探针跳回恒等映射，关闭 MMU 并通过 QEMU 串口输出 25 个字段。串口输出和最后的关闭操作属于测试代码。

| 检查项 | 本实验读回值 |
| --- | --- |
| arm_init 入口与参数虚拟地址 | 0xfffffff000038780 和 0xfffffff000009000 |
| 入口与参数所在物理页 | 0x40038000 和 0x40009000 |
| TTBR0_EL1 与 TTBR1_EL1 | 0x40010000 和 0x40011000 |
| TCR_EL1 与 SCTLR_EL1 | 0x22a51a251a 和 0x3454593d |
| VBAR_EL1 与栈指针 | 0xfffffff00000b000 和 0xfffffff000035f40 |
| arm_set_kernel_tbi 返回地址 | 0xfffffff0000387ac |

在 arm_vm_init.o 中另核对了 bootstrap_pagetables 和下一符号的间距，等于 assym.s 对应的 112 KiB 表池大小。该检查只覆盖当前目标文件布局。

- 正常用例 cold 验证映射边界的地址转换按预期失败，要求异常记录为空。日志位于 out/cold-512.log。
- 异常用例 coldfault 还在 0xfffffff000038900 执行一次实际读取，地址为窗口结束后的第一个字节 0xfffffff020000000。测试向量记录的 ESR_EL1 为 0x96000006，对应同级数据访问异常和二级地址转换错误。主机还核对故障地址与触发指令地址。日志位于 out/coldfault-512.log。

## 平台初始化实验

平台用例复用上述 EL1 启动过程，在 arm_set_kernel_tbi 返回后继续运行。QEMU 使用 512 MiB 单核环境，虚拟基址为 0xfffffff008000000。这个地址与基础用例不同，方便验证非零的内核地址偏移。

[xnu_platform.py](xnu_platform.py) 从本次构建的 Mach-O 目标文件提取测试路径所需的代码。它解析分支、页地址、页内偏移和全局偏移表重定位，并检查 PE_state 的附加偏移。各函数片段保持原有的内部跳转距离。没有纳入实验的 fileset 分支和第二次平台初始化分支用陷阱填充。测试数据包括简化 Mach 头、全局偏移表、两条普通数据指针和模拟的每 CPU 数据区。

### 两种输入

| 用例 | 输入 | QEMU 检查 |
| --- | --- | --- |
| platform | 测试表包含一条由两个数据指针组成的链 | 计算偏移 0xffc000，指针分别指向 0xfffffff008009000 的原始参数和 0xfffffff00800c000 的设备树 |
| platformempty | 表的起止地址相同 | 计算相同偏移，两个数据槽均保留输入值 |

这两种用例只测试当前配置的静态映像路径。目标文件的链接重定位由主机构建器处理，启动时的数据指针调整由 arm_init 中的 XNU 代码执行。没有加载实际的内核集合或手机固件。

### 运行到哪里

1. arm_init 调用 XNU 的 memcpy 复制 1,152 字节的 boot_args。探针逐字节比较原始区与预填 0xa5 的副本，检查尾部标记未变，并确认 BootArgs 指向副本 0xfffffff00803b000。
2. cpu_data_init 初始化测试 CPU 数据。探针读取标志、信号、计时值、时钟指针、休眠标记及 pmap CPU 编号。RTClockData 使用测试地址，没有访问物理时钟。
3. PE_init_platform 在 vm_initialized 为假时登记启动参数、设备树和视频字段。实验调用 XNU 的 ml_page_protection_type、strlcpy、strlen 和 memcpy，并核对 25 字节的像素格式字符串。这不验证真实显示输出。
4. SecureDTInit 登记设备树根地址、长度 13,680 字节及结束地址 0xfffffff00800f570。随后 PE_init_platform 调用 pe_identify_machine 的位置连接至 [测试探针](early/platform.S)。这两个用例不执行该函数。登记设备树并不代表已经识别手机硬件。

[platform_layout.c](early/platform_layout.c) 在编译时核对探针使用的 15 个结构偏移。主机检查每个用例的 25 个串口字段，包括返回地址 0xfffffff008039664。日志分别位于 out/platform-512.log 与 out/platformempty-512.log。自动测试另覆盖截断记录、错误字段、未对齐的重定位和错误的附加偏移。

### 再次构建时的检查

上游 ADT 包含每次变化的随机字段。重复构建时曾观察到 Zig 复用含旧 ADT 的汇编目标文件。构建器现在先展开汇编片段，再编译单个源文件，并检查每个 ELF 都含有本次设备树与入口代码。连续两次运行中，ADT 有 256 字节发生变化，四个 ELF 均只嵌入新版本。

### 设备识别前的时钟检查

构建平台用例时，[ADT 检查器](adt_check.py) 会报告运行中 CPU 的时钟输入。当前 cpu0 有 19,200,000 Hz 的 timebase-frequency，但缺少 bus-frequency 和 clock-frequency。固定版本的 pe_identify_machine 会从频率字段更新时钟速率，后续计算还将总线速率用作除数。这里存在零除数风险，属于源码检查结果，未在 QEMU 触发。上游生成器创建 CPU 节点时只传递了时基频率，单改 DTS 还不够。没有用猜测的频率替换缺失值。

### 构建限制

本次额外编译 cpu.c、machine_routines.c、subrs.c、pe_init.c。device_tree.c 后面的迭代器使用普通 Clang 不支持的 XNU 分配器内建函数。platform 和 platformempty 只使用该文件开头到 SecureDTInit 结束的原始代码，并在其后追加对内部变量的引用，便于观察写入结果。未编译完整设备树模块。固定版本 pe_init.c 的 panic 区域断言有一个指针转窄整数警告，相关代码未在测试路径执行。

## 时钟识别实验

`--identify` 在 platform 的静态指针链路径上增加六个单核 QEMU 用例。[构建脚本](xnu_identify.py) 按固定版本的 Darwin 头文件和宏预处理两份 C 源码，再生成 AArch64 裸机 ELF 目标文件。device_tree.c 去掉了需要内核分配器的 SecureDTEnterEntry 和 SecureDTExitEntry，保留查找、取值和枚举函数。pe_identify_machine.c 保留到 pe_arm_get_soc_base_phys 结束。为容纳页表与 VM 初始化代码，链接器和启动参数共用上限 0x40080000。这些对象不用于手机。

PE_init_platform 调用的 SecureDTInit 和后续查询共享同一份设备树状态。[探针](early/identify.c) 逐个枚举 /cpus 下的八个节点，要求恰有一个 running 节点。从 arm-io 的 ranges 读到 0x17000000，仅核对地址值，未访问该地址。时钟字段只接受 4 或 8 字节的小端整数，数值须在 1 到 0xffffffff 之间。检查只在实验探针内生效，未修改 XNU 的缺值处理逻辑。

| 用例 | cpu0 输入 | 观察结果 |
| --- | --- | --- |
| missinghz | 原始模拟 ADT，仅有 19.2 MHz 时基 | 保留原始字节，跳过识别 |
| clock32 | 4 字节模拟总线 76.8 MHz、CPU 921.6 MHz | XNU 返回 CPU 比率 24/2，递减计数器比率 1/4 |
| clock64 | 8 字节模拟总线 96 MHz、CPU 1440 MHz | XNU 返回 CPU 比率 30/2，递减计数器比率 1/5 |
| zerobus | 总线频率为 0 | 跳过识别 |
| widebus | 总线频率为 2³² + 96,000,000 Hz | 读出高位，跳过识别 |
| badwidth | 两个属性各 3 字节 | 拒绝长度，跳过识别 |

只有 clock32 和 clock64 调用了固定版本的 pe_identify_machine。主机对每个用例核对 25 个串口字段，包含输入、调用标记、时基、总线与 CPU 频率、上下限以及比率。跳过时要求所有输出字段为零。模拟频率仅写入测试副本，原始 ADT、板级配置和固件保持不变。日志位于 `out/<用例名>-512.log`。

### 原厂固件的证据范围

对 N9860ZCSDHYD1 的 kona 2.1 与 REV07C 候选设备树离线合并后，/soc/timer 的频率为 19,200,000 Hz。八个 CPU 节点的 qcom,freq-domain 指向 /soc/qcom,cpufreq-hw，按节点地址递增分为域 0 的四核、域 1 的三核和域 2 的一核。各节点均未提供 bus-frequency 或 clock-frequency。域编号不能推导出引导时的实际频率。上述检查已加入 [离线合并测试](test_rev07c.py)，仅在本地有匹配的 boot.img、dtbo.img 和 LIBFDT 时运行。

## GICv3 与虚拟定时器实验

在上方复测命令中，构建器的 `--timer` 会同时生成平台和时钟识别样本。运行器的 `--timer` 在常规测试之外执行下表四个场景。需要支持 `virt,gic-version=3` 和 `-cpu cortex-a72,cntfrq=...` 的 QEMU。本地使用 QEMU 10.0.13、单个虚拟 CPU 和 512 MiB RAM。

| 计数器频率 | 请求的 2 ms 间隔 | irq | irqhold |
| --- | ---: | --- | --- |
| 19,200,000 Hz | 38,400 个周期 | 两次交付 | 首次挂起，解除屏蔽后交付，再次触发 |
| 62,500,000 Hz | 125,000 个周期 | 两次交付 | 首次挂起，解除屏蔽后交付，再次触发 |

两种频率都由 QEMU 设置。19.2 MHz 与原厂候选树的时基一致，62.5 MHz 用于检查实验是否错误地硬编码了 19.2 MHz。每次启动都从 CNTFRQ_EL0 读取频率。两种场景都使用未补频率的 mock.adt，保留八个 CPU 节点和 19.2 MHz 属性。测试探针检查到缺少总线和 CPU 频率后跳过 pe_identify_machine，直接转入定时器实验。这个跳转只存在于测试程序中。

### 从截止时间到中断返回

1. [构建器](xnu_timer.py) 从本地编译的 rtclock.o 和 routines.o 提取选定的 ARM64 指令，校验重定位和指令摘要。在一个页对齐的代码块内解析 setPop 与 mach_absolute_time 的调用。只执行 timebase_validation 为零的路径，未包含的调试路径用陷阱截停。
2. [EL1 探针](early/timer.S) 从高位地址切回恒等映射，关闭地址转换和缓存，设置测试栈、向量表和 TPIDR_EL1 指向的模拟线程。线程关联先前初始化的 CPU 数据区。休眠偏移为零，读写倒计时的回调为空，选择架构定时器。
3. 关闭定时器交付时，分别用 0 和 UINT64_MAX 调用 XNU 的 setPop，核对返回值及 cpu_decrementer 为 10 和 2,147,483,647。随后请求两次距当前时间 2 ms 的截止时间。setPop 经 current_thread、mach_absolute_time 和 ml_get_timebase 计算剩余周期，再由 ml_set_decrementer 写 CNTV_TVAL_EL0。剩余周期会扣除调用耗时。探针核对 rtcPop、CNTV_CVAL_EL0、ml_get_decrementer 的读数和先后两次 ml_get_hwclock 的时间范围。
4. 测试程序初始化 QEMU 的 GICv3 分发器、再分发器和 Group 1 CPU 接口。irqhold 第一次仅屏蔽再分发器中的 PPI，CPU 的 IRQ 已放行。要求 GICR_ISPENDR0 第 27 位和 XNU 的 ml_get_timer_pending 同时为真，且交付次数仍为零，随后再启用该 PPI。
5. IRQ 进入 EL1 向量表槽 5。探针检查定时器状态，读取 ICC_IAR1_EL1，停用定时器，写 ICC_EOIR1_EL1 并执行 eret。第一次返回后重新设定截止时间。第二次返回后确认中断既未挂起也未处于活动状态。

主机核对 25 个串口字段，包括两次中断号 27、两次 CNTV_CTL_EL0 值 5、两次读回及交付数量。到达时间不得早于比较值，超时上限为一秒。日志文件名如 `out/irqhold-19200000-512.log`。本地四种组合各重复 10 次，共计 40 次启动、80 次交付。该结果用于验证控制流程，不可用于估算手机的中断延迟。

### 与 SM-N9860 的差异

[原厂候选树](rev07c-core.json) 的第三个定时器中断为 PPI 索引 11，加 16 后为 INTID 27，与 [ArmCpu 的中断处理分支](https://github.com/UniXNU/ArmCpu/blob/42c850d574d20ad2f4e0eda483b2238875b57111/ArmCpu.cpp#L1296) 一致。构建时对固定版本的源码做静态检查。每次实验启动前，主机另行导出相同 QEMU 配置的 FDT 并检查以下差异。

| 项目 | 原厂 REV07C 候选树 | 本地 QEMU virt |
| --- | --- | --- |
| GICD | 0x17a00000 | 0x08000000 |
| GICR | 0x17a60000 | 0x080a0000 |
| 虚拟定时器中断标志 | 0xff08 | 0x04 |

测试只访问 QEMU 的寄存器。尚未在手机上核实中断标志、GIC 状态、实际计数频率和电源管理。上述四个基础场景由探针主动设置第二个截止时间。下面的队列场景由 XNU 计算并写入下一次倒计时。两组实验都没有执行第二阶段 PE_init_platform 或 IOKit 的 ArmCpu 驱动。

## 定时器队列实验

构建和运行时均加入 `--queue`，完整命令见本文开头。三个场景各使用 19.2 MHz 和 62.5 MHz 运行一次。QEMU 使用单核 Cortex-A72 和 `-icount shift=3,align=off,sleep=off`。按指令推进虚拟时间可避免主机暂停导致多个截止时间被一次中断合并。以下时间均相对入队前的计数器读数。

| 事件 | 最早可执行时间 | 硬截止时间 | 来源 |
| --- | ---: | ---: | --- |
| 2 | 8 ms | 8 ms | 最先入队 |
| 1 | 2 ms | 3 ms | 第二个入队，可与事件 3 一起处理 |
| 3 | 2 ms | 2 ms | 最后入队，硬截止时间最早 |
| 4 | 4 ms | 4 ms | 仅 irqrun 使用的处理器时间片定时器槽 |

| 场景 | 第一次 IRQ | 第二次 IRQ | 第三次 IRQ | 验证内容 |
| --- | --- | --- | --- | --- |
| irqqueue | 3 → 1 | 2 | 无 | 按硬截止时间选择堆顶，并在同一次中断内处理已达到软截止时间的事件 |
| irqcancel | 3 | 2 | 无 | 触发前通过 timer_call_entry_dequeue 移除事件 1，不执行其回调 |
| irqrun | 3 → 1 | 4 | 2 | 即使普通队列下一项在 8 ms 到期，也先处理 4 ms 的处理器定时器 |

### 执行路径

[构建脚本](xnu_queue.py) 从已校验并应用补丁的源码中抽取 arm/rtclock.c、arm/arm_timer.c 和 kern/timer_call.c 的相关函数，另编译 libkern/c++/priority_queue.cpp。先用 Darwin 头文件预处理，再编译为 AArch64 裸机 ELF 目标文件。关闭自动内联便于对照执行地址。这里关闭了 MMU，必须使用严格对齐和通用寄存器选项，避免把相邻字段合并成未对齐的 128 位写入。

[入口](early/queue.S) 保存轮询代码使用的寄存器，确认中断 27 并暂时关闭虚拟定时器。[观察代码](early/queue_probe.c) 调用 rtclock_intr，随后由 timer_intr 调用 timer_queue_expire 和 running_timers_expire。timer_resync_deadlines 选择两个来源中更早的截止时间，并通过 setPop 更新倒计时。入口完成中断应答，再打开定时器并返回。等待下一次中断时，测试程序不会重新写入倒计时。

验证内容包括回调参数、出队后的链表状态、回调期间的锁状态、第一次中断后的队列长度与下一截止时间、最终队列和堆均为空、空队列截止时间为 UINT64_MAX，以及最终倒计时为 0x7fffffff。主机还逐项核对 25 个串口字段。日志示例为 `out/irqrun-19200000-512.log`。本地六种组合各重复十次，共 60 次启动、140 次中断、180 次回调。

### 实验边界

[单核测试环境](early/queue_env.h) 提供模拟的处理器对象和锁状态检查，要求 IRQ 已被屏蔽。测试关闭跟踪和调度统计，遇到未支持的重扫描、锁冲突和空闲定时器路径会停止。cpu_int_state 为空，走无保存现场的内核路径。事件 4 只使用时间片槽及测试回调，未切换线程。尚未验证公开取消接口、并发取消、跨核迁移、真实锁竞争或用户态抢占。上述数字只说明此测试环境下的执行顺序，不能用作真机延迟指标。

## ARM64 线程切换实验

构建和运行时同时加上 `--context`。构建器会生成所需的队列、定时器和平台测试程序。复测整套用例时保留文首命令中的所有运行参数。83 个场景各在 19.2 MHz 和 62.5 MHz 下运行一次，使用单核 QEMU virt 和与队列实验相同的指令计时设置。

| 用例 | 运行过程 | 每次启动的判据 |
| --- | --- | --- |
| ctxpair | A 和 B 交替主动交出 CPU，共 32 个往返 | 64 次切换，A 的上下文检查 33 次，B 检查 32 次 |
| ctxirq | A 和 B 各运行一个不主动让出 CPU 的循环，定时器中断请求切换 | 3 次中断，2 次中断触发的切换，另有 2 次主动切换以恢复现场并收尾 |
| ctxwaking | 第一次中断额外模拟 A 处于 TH_WAIT 与 TH_WAKING 状态 | 第一次不切换，只消耗紧急标志。恢复运行状态并清理测试请求后，后两次中断触发切换 |
| ctxfifo | A、B、C 的优先级均为 31，每次主动让出 CPU 后排到队尾 | 按 A、B、C 顺序轮转 20 轮，60 次切换后回到 A |
| ctxprio | B 先入队，C 后入队。模拟等待、唤醒和重新入队 | 依次运行 A、C、A、B、C、A、B、A。结束时 B、C 都在等待，就绪队列为空 |
| ctxslice | 三个同优先级线程各运行一个不主动让出 CPU 的循环 | 6 个时间片依次中断 A、B、C、A、B、C。随后主动切换 3 次，完成所有中断返回 |
| ctxwake | A 正在运行，B 等待，C 优先级较低。4 ms 时模拟唤醒高优先级线程 B | 2 ms 时 A 继续运行，4 ms 时切换到 B，8 ms 时 B 继续运行。B 主动等待后回到 A |
| ctxequal | A、B 同优先级，C 优先级较低。B 从开始就在队列中 | 同优先级的 B 在 A 的时间片到期后获得 CPU。新时间片内的普通中断不会强制换回 A |
| ctxevent | A 与 B 等待低 32 位相同、高 32 位不同的事件 | C 指定 B 的事件，先恢复 B。B 再唤醒 A。运行顺序为 A、B、C、B、A |
| ctxone | A 与 B 依次等待同一事件，C 调用单次唤醒 | 只有 A 恢复。A 再唤醒 B。运行顺序为 A、B、C、A、B、A |
| ctxidle | A 和 B 都在等待，普通运行队列为空，C 进入空闲循环 | 两次中断均从 WFI 后一条指令恢复。第一次未唤醒线程，第二次同时唤醒 A 和 B |
| ctxcancel | 2 ms 事件先于 4 ms 等待超时 | A 被唤醒，4 ms 定时器取消，复用后的第二次等待在 8 ms 超时 |
| ctxlate | 4 ms 超时后，6 ms 才收到第一次等待的事件 | 迟到事件未命中，第二次等待持续到 8 ms |
| ctxtieevent | 同为 4 ms，先插入等待定时器，后插入事件 | 事件先处理，取消等待定时器，只恢复一次 |
| ctxtietimeout | 同为 4 ms，先插入事件，后插入等待定时器 | 超时先处理，同次中断中的事件未命中，只恢复一次 |
| ctxpool | A 连续八轮分配 B 和 C，切回 A 后回收 | 共 24 次切换、16 次创建和回收、8 次池满、16 次拒绝重复释放 |
| ctxpages | 用同一虚拟地址依次映射可写页、另一只读页和清零后的原页 | 30 个数据页耗尽，3 次映射和解除，4 次预期异常 |
| ctxheap | 申请两页时耗尽页框，回滚后再分配非连续页框 | 回滚 1 页，复用空洞，9 次映射和解除，25 次预期异常 |
| ctxvmstack | A 使用静态栈，B 和 C 每轮使用动态栈 | 24 次切换，16 次动态栈现场检查，32 次映射和解除，96 次预期异常 |
| ctxresident | 在 34 页内存中执行 XNU 常驻页初始化，取尽普通页再逆序归还 | 启动占用 2 页，32 页进入普通空闲队列，额外请求返回空 |
| ctxreslow | 按物理页号升序初始化，单独保留低地址的 4 页 | 取出并归还 28 页，低地址队列保留 4 页 |
| ctxresstack | 由 XNU 分配页表页和工作线程栈页 | 34 次取页与归还，16 次动态栈现场检查，结束时 32 页可用 |
| ctxpmap | 在同一虚拟地址切换读写权限，再替换物理页 | 4 次 pmap_enter，只读写入触发 0x0f，撤销后读取触发 0x07 |
| ctxpvalias | 同一物理页同时映射到两个地址，先撤销可写地址 | 只读地址保留原值，反向映射恢复为单条，随后清除含空洞的四页区间 |
| ctxpmapstack | XNU 取页并映射动态栈 | 16 个线程、24 次切换，撤销 32 个栈页映射，捕获 96 次预期异常 |
| ctxvmboot | 在四个动态映射页上初始化 VM 对象和映射条目 | 5 个 zone 注册、3 个预填充区域、2 个链表条目，申请 4,097 字节得到 8,192 字节 |
| ctxzone | 顺次耗尽对象、映射、条目和空洞四类空间，再各释放和复用一个槽位 | 合计 220 个槽位，4 次预期分配失败，4 次指定槽位复用，2 类内嵌位图 |
| ctxmap | 分别启用和关闭空洞链表，交错插入及删除条目 | 12 次插入、12 次删除、416 次边界查找，最多 4 个空洞 |
| ctxfault | 读取未映射地址，处理异常后重试原指令，再测试只读保护和撤销 | 1 次按需处理，1 次清零，写入异常低七位为 0x4f，共 7 次取页和 11 次预期异常 |
| ctxhash | 两个对象的 13 个页描述符落入同一哈希桶，交错移除 | 13 次哈希查找，降到阈值后 10 次链表命中，内部驻留页计数归零 |
| ctxrefault | 写入标记后只撤销映射，保留驻留页，再次读取 | 两次缺页使用同一页框，清零一次，7 次取页，13 次预期异常 |
| ctxktask | 通过 task_init 创建第一个任务并交接 kernel_map | 1 个活动任务，2 个初始引用，基础优先级 81，最高优先级 95 |
| ctxktaskvm | 在活动内核任务的映射表上执行两次读缺页 | 11 次取页，10 次安装和撤销映射，1 次清零，17 次预期异常 |
| ctxkthread | A 创建内核任务，B 和 C 由 XNU 创建并进入运行队列 | 8 轮共切换 24 次，16 个工作线程全部回收，任务引用峰值 4，优先级限制生效 8 次 |
| ctxkthreadvm | B 缺页并撤销映射，C 再次缺页并检查原有数据 | 43 次取页，42 次安装和撤销映射，清零 1 次，113 次预期异常 |
| ctxkreap | 保留创建者引用，延迟并反序释放两个已退出线程 | 16 次终止回调，16 次延迟释放回调，最多保留 2 个对象，测试计数合计 1,736 |
| ctxnative | 由 vm_fault_internal 处理 B 和 C 的读缺页 | 4 次映射表读锁获取，1 次取数据页，1 次清零 |
| ctxretry | 首次对象锁升级失败，XNU 重新查表 | 5 次映射表读锁获取，数据页分配与清零次数不变 |
| ctxipc | B 创建仅有接收权的端口，C 检查权限并销毁 | 接收权查询成功 8 次，发送权查询被拒 8 次，旧名称失效 15 次 |
| ctxrights | 创建端口时同时授予发送权 | 接收权和发送权查询各成功 8 次，旧名称失效 15 次 |
| ctxmsg | B 发送两条内联消息，C 顺序读取 | 8 轮共成功收发 16 条，空队列接收超时 8 次 |
| ctxfull | B 每轮发送六条，队列容量为五条 | 成功收发 40 条，发送超时 8 次，无多余引用 |
| ctxshort | 接收容量少一个字节，检查两种处理方式 | 24 条入队，16 条成功接收，8 条因长度错误出队，另有 8 次保留队首后重试 |
| ctxdirect | B 在空端口等待，C 直接交付消息 | 8 次阻塞，8 次唤醒，8 次直接交付，队列始终为空 |
| ctxrequeue | B 的接收容量少一个字节，指定 MACH_RCV_LARGE | 8 次阻塞，8 次唤醒，8 次保留消息并重试成功 |
| ctxsend | B 在满队列上等待，C 释放一个空位后立即尝试发送 | B 阻塞与恢复各 8 次，C 的 8 次抢发全部超时 |
| ctxsendshort | C 先保留队首，再取走两条消息 | 8 次长度提示没有触发唤醒，第二次出队时 8 次确认无其他等待者 |
| ctxrcvearly、ctxsndearly | 对端在第 2 毫秒操作 | 正常唤醒并取消定时器各 8 次 |
| ctxrcvlate、ctxsndlate | 对端在第 6 毫秒操作 | 8 次超时，8 次重试成功 |
| ctxrcvtiewin、ctxsndtiewin | 同为第 4 毫秒，对端回调先执行 | 正常唤醒 8 次，超时回调 0 次 |
| ctxrcvtielose、ctxsndtielose | 同为第 4 毫秒，超时回调先执行 | 超时 8 次，对端没有重复唤醒 |

前表最后四行的八个用例各有一个同名加 `irq` 后缀的版本，例如 `ctxrcvlateirq`。两组使用相同的消息和截止时间，区别见[Mach IPC 定时等待](#mach-ipc-定时等待)。

另外六个用例让两个发送者竞争同一个端口，见[双发送者竞争与优先级恢复](#双发送者竞争与优先级恢复)。接着四个用例让两个发送者分别等待不同的端口，见[跨端口优先级传递](#跨端口优先级传递)。最后十个用例加入第四个线程。前五个直接入队，后五个由定时器回调入队，分别见[优先级反转与抢占](#优先级反转与抢占)和[定时器中断与接收线程抢占](#定时器中断与接收线程抢占)。

### 执行了哪些 XNU 代码

[入口构建器](xnu_entry.py) 使用同一组 genassym 结构偏移编译 arm64/cswitch.s。[上下文检查器](xnu_context.py) 从 Mach-O 提取 machine_load_context 的 148 字节和 Switch_context 的 232 字节，检查重定位和固定版本指令摘要。两个函数均执行至返回。使用无 continuation 的切换路径。

[测试环境](early/context.c) 以 XNU 头文件中的 struct thread 和 arm_kernel_context_t 为最多四个并存的线程预留存储空间。线程共享一个 CPU 数据区和一个处理器对象，各有独立的 5 KiB 测试栈。只填写当前路径需要的字段。A、B、C 经过汇编采样点时，[汇编探针](early/context.S) 采集 x19 至 x29、d8 至 d15 和 FPCR。通用寄存器和浮点寄存器的校验值会随恢复次数递增，用来发现重复装入初始状态的错误。同时核对栈边界标记、SP、前一个线程、当前 CPU 与处理器记录的活动线程、TPIDR_EL1、TPIDR_EL0、TPIDRRO_EL0 和 CONTEXTIDR_EL1。

### 运行队列如何选择线程

[构建脚本](xnu_queue.py) 从固定版本的 kern/sched_prim.c 提取 run_queue_init、run_queue_enqueue、run_queue_peek、run_queue_dequeue、run_queue_remove 和紧急优先级位图逻辑。队列归属的设置、清理和断言来自 kern/thread.c。其中 69 个场景执行线程切换，使用处理器私有运行队列，通过 kern/sched_traditional.c 的 sched_traditional_processor_enqueue 入队。前六个场景中，当前线程仍可运行时，把它放入对应优先级的队尾，再从最高非空优先级的队首取出线程。每次选择前后，探针按线程状态核对队列归属、计数、最高优先级、紧急线程数和优先级位图，并验证取出的线程与预读的队首相符。

在 ctxprio 中，A、B、C 初始优先级分别为 31、20、70，覆盖位图的两个 64 位字。数值越大越优先。

| 当前线程及测试事件 | 队列选出的线程 |
| --- | --- |
| A 主动让出 CPU | C，尽管 B 比它先入队 |
| C 等待 | A |
| A 等待 | B |
| B 唤醒 C 后让出 CPU | C |
| C 唤醒 A，随后等待 | A |
| A 将 B 移出队列，把 B 的优先级从 20 调到 71，再放回队列 | B |
| B 等待 | A |

主机按实际调度顺序核对记录。A、B、C 分别编码为 1、2、3，ctxprio 应得到 13123121。长序列只保留十进制累积值的低 64 位，等优先级用例还会在每次出队时逐项检查顺序。

### 传统调度器何时保留当前线程

ctxwake 和 ctxequal 使用 XNU 的 sched_traditional_processor_csw_check 判断是否需要切换。时间片内，排队线程的优先级必须高于当前线程。时间片到期后，同优先级也符合条件。测试回调只在处理器时间片槽到期时清除 first_timeslice，调度器返回抢占请求后才附加 AST_QUANTUM。实际选取由 sched_traditional_choose_thread 完成，选出新线程后再将仍可运行的旧线程排入队尾。

| 中断时刻 | ctxwake 队列最高优先级 | ctxequal 队列最高优先级 | 两组的调度结果 |
| --- | --- | --- | --- |
| 2 ms | 20，只有 C | 47，B 在等待 CPU | A 的优先级为 47，继续运行 |
| 4 ms | 70，回调唤醒 B | 47，B 仍在队列中 | 时间片到期，B 抢占 A |
| 8 ms | 47，A 已入队 | 47，A 已入队 | B 继续运行，中断返回后主动等待，恢复 A |

两组都应产生 3 次中断返回、1 次抢占和 1 次主动切换。主机还会分别检查三个时点的最高优先级和唤醒次数，防止两种原因产生相同的切换序列而漏检。没有抢占请求时，探针还会用严格的优先级下限调用选线程函数，验证它返回空值且队列保持不变。这里的唤醒由回调直接更新线程状态并入队，尚未调用完整的 waitq 唤醒路径。

### 等待队列与空闲恢复

[等待队列测试](early/waitq_probe.c) 使用 XNU 的 waitq_init 建立私有 WQT_QUEUE，按 FIFO 排序。线程 A 和 B 在各自的栈上调用 waitq_assert_wait64。来自 sched_prim.c 的 thread_mark_wait_locked 设置等待结果和状态，来自 waitq.c 的 waitq_thread_insert 将线程加入等待队列。探针确认 TH_RUN 与 TH_WAIT 同时存在，再清除 TH_RUN 并切换到其他线程。

- **事件匹配**。ctxevent 使用 0x100000041 和 0x200000041。先用 0x300000041 尝试唤醒，必须返回 KERN_NOT_WAITING，再指定 B 的事件。若仅比较低 32 位，三个事件将无法区分。
- **单次唤醒**。ctxone 连续两次调用 waitq_wakeup64_one，依次唤醒 A 和 B。队列清空后再次调用必须返回 KERN_NOT_WAITING，且不得将线程重复加入运行队列。
- **空闲与广播**。ctxidle 中 C 是静态空闲线程，不参与普通排队。运行队列为空时才选中 C。2 ms 时回调尝试唤醒无关事件，队列仍为空，C 再次执行 WFI。8 ms 时回调调用 waitq_wakeup64_all，A 和 B 均可运行。两次中断都核对 ELR_EL1 指向 WFI 的下一条指令及循环计数。第二次 eret 后由 C 主动交出 CPU。测试还会核对两个 IRQ 27 以及 GIC 的挂起位和活动位。

唤醒时，XNU 负责筛选事件、从等待队列移除线程、清除等待信息、设置 TH_WAKING 并处理待唤醒列表。[单核测试环境](early/waitq_env.h) 用屏蔽 IRQ 和成对的状态检查代替真实锁与抢占计数。测试包装函数核对 TH_WAIT、TH_WAKING、事件清理和锁状态，再调用以 xnu_thread_go 名称编译的 XNU thread_go 和 thread_unblock。后者更新等待结果并取消仍在排队的等待定时器。测试版 thread_setrun 将线程放回处理器的运行队列。

主机从第 17 至 23 个串口字段读取 C 的上下文检查次数、调度顺序、登记等待次数、唤醒顺序、未命中次数、退出线程数和空闲线程调入次数。三个临时故障副本分别合并两个事件号、将单次唤醒换成广播、将广播换成单次唤醒。三个副本均返回失败标记 0xbad。

### 定时等待与取消

[测试程序](early/deadline.c) 让 A 连续等待两个不同的 64 位事件。两次等待共用同一个 timer_call，第一次截止时间为 4 ms，第二次为 8 ms。B 退出后由 C 执行 WFI，只有运行队列重新出现 A 时才交出 CPU。四个场景的线程顺序均为 A、B、C、A、C、A。单靠切换顺序无法判定是谁唤醒了线程。

- 事件先到时，waitq_wakeup64_one 找到 A。thread_unblock 调用 timer_call_cancel 删除排队中的等待定时器，恢复结果为 THREAD_AWAKENED。
- 超时先到时，thread_timer_expire 清除 armed 标记，经 clear_wait_internal 和 waitq_pull_thread_locked 把 A 从等待队列移除，恢复结果为 THREAD_TIMED_OUT。
- 截止时间相同的两个用例仅交换入队顺序。固定版本的 priority_heap_compare_ints 在两个键相等时返回负值，因此这两个元素组成的最小堆会让后插入者成为堆顶。测试会检查实际堆顶。这里没有假定其他版本、更大堆或多核系统提供相同的顺序保证。

主机对照串口记录检查两次等待的结果、取消次数、超时次数、事件未命中次数、实际触发中断的定时器截止时间和 IRQ 编号。表中的毫秒数是编程时的截止时间，不能当作硬件延迟测量值。

| 用例 | 等待结果 | 取消次数 | 事件未命中 | 产生中断的截止时间 |
| --- | --- | --- | --- | --- |
| ctxcancel | 唤醒、超时 | 1 | 0 | 2、8 ms |
| ctxlate | 超时、超时 | 0 | 1 | 4、6、8 ms |
| ctxtieevent | 唤醒、超时 | 1 | 0 | 4、8 ms |
| ctxtietimeout | 超时、超时 | 0 | 1 | 4、8 ms |

每次恢复都要求 wait_timer_active 归零、wait_timer_armed 清除、定时器脱离队列。结束后再次取消应返回未排队。[测试环境](early/deadline_env.h) 固定使用单 CPU 本地队列，关闭定时器合并、长时队列和调度统计。计时器和唤醒回调都在屏蔽 IRQ 时串行执行，尚未验证跨核同时取消或定时器已在另一个 CPU 执行的情况。

### 工作线程的创建与回收

[工作线程池](early/worker_pool.c) 在 A 运行后按需分配两个槽位。每个槽位保存一个线程对象和指向栈区的指针。ctxpool 使用静态栈区，ctxvmstack、ctxresstack 和 ctxpmapstack 按需分配栈区。以下函数从固定版本源码提取。

| 阶段 | 执行的 XNU 路径 | 核对内容 |
| --- | --- | --- |
| 选择槽位 | zalloc.c 中的 zone_meta_bits_init_inline、zone_meta_find_and_clear_bit、zba_scan_bitmap_inline | 两个槽位分别取出，第三次申请由池容量检查拒绝 |
| 初始化 | thread.c 中的 thread_template、init_thread_from_template，arm64/pcb.c 中的 machine_stack_attach | 初始等待状态、栈指针、返回入口、线程编号和寄存器标记 |
| 退出与回收 | machine_stack_detach、zone_meta_mark_free | A 恢复后才解除 B、C 的栈关联，清零槽位并标记空闲。再次标记同一槽位必须返回失败 |

测试将 thread_continue 的入口指向探针，采用本地线程编号和 TH_TERMINATE 状态标记。每代线程都实际装入寄存器并执行切换。ctxpool 复用预留空间，未启动 zone_map、物理页分配、完整 zalloc_ext 或 thread_create_internal，也未创建 BSD 和 IPC 对象。

另在四份临时副本中分别跳过取消、把第二次等待改成旧事件、反转同截止时间用例的入队顺序、漏释放一个槽位。四个副本均返回 0xbad。

### 动态页映射与线程栈

三个场景均在 QEMU virt 的 512 MiB 内存中运行。进入恒等映射后保留 MMU，屏蔽 IRQ，跳过 GIC 初始化。实验结束时才关闭 MMU 输出串口记录。可查看 `out/ctxvmstack-19200000-512.log`。这些地址只适用于本测试镜像。

[内存探针](early/vm_probe.c) 检查 TTBR1、地址宽度、4 KiB 粒度和内存属性，在物理地址 `0x40200000` 起的 128 KiB 中用 XNU 内联位图分配 32 个页框。其中两页存放 L2 和 L3 页表，另外 30 页可供分配。新页表挂在空闲的 L1 表项，虚拟窗口从 `0xfffffff100000000` 开始。映射和撤销后执行屏障与 TLB 失效，通过 AT S1E1R、AT S1E1W 和 PAR_EL1 检查结果。最后撤销 L1 表项，要求一级翻译失败且空闲位图为 `0xffffffff`。

- **页复用**。拒绝重复映射、释放在用页和重复释放。用同一 VA 切换物理页，核对恒等别名的数据。只读页写入必须触发三级权限异常，原值保持不变。耗尽页框后单独归还脏页，再次取出并核对清零结果。
- **按页分配**。在 64 页虚拟窗口内按首次适配分配连续区间，前后保留未映射页。仅有一页可用时申请两页，核对中途撤销和位图恢复。再用不连续的物理页组成连续的三页区间，逐页验证写入。释放后用两页申请复用该地址。
- **动态线程栈**。每轮为 B 和 C 各分配两页，容纳边界标记、5 KiB 栈和保存现场。执行 machine_stack_attach 和 Switch_context 后，在线程内读取实际 SP 并验证其写权限。返回 A 后才执行 machine_stack_detach 和释放。保护页位于两页分配区外，栈自身下界另由标记检查。

在这三个场景中，[异常入口](early/context.S) 只允许两个指定访存指令触发的同级数据异常返回。核对 ELR、FAR、读写方向和故障码，其他情况进入失败路径。每次解除映射后读取原地址，每次分配和回收时访问上下保护页。ctxvmstack 共捕获 32 次撤销后访问和 64 次保护页访问。主机逐字段核对串口记录。另在四个临时镜像中分别跳过页清零、跳过 TLB 失效、偏移保护页读取地址、取消保护页写入，均得到 `0xbad`。

以上三个场景的页表操作、按页分配和异常恢复由测试程序提供。以下三个场景单独链接 XNU 的物理页管理代码，保留原场景作为对照。

### XNU 物理页初始化与线程栈分配

[构建脚本](xnu_queue.py) 从固定版本的 osfmk/arm/pmap/pmap.c 和 osfmk/vm/vm_resident.c 提取函数，使用 XNU 头文件独立编译为 resident.elf.o。ctxresident、ctxreslow、ctxresstack 和下文十一个页表实验均链接该对象。[汇编入口](early/context.S) 将调用切换到启动页表的内核高地址别名，使空闲队列头能由 XNU 的 vm_page_pack_ptr 表示。返回调度器时仍使用原来的恒等映射。整个过程保留 MMU，屏蔽 IRQ。

**启动内存布局**。测试范围为 QEMU 物理地址 `[0x401fe000, 0x40220000)`，共 34 个 4 KiB 页。上限只用于约束此实验。初始化前先向前两页写入 0xa5，检查 XNU 能否重新初始化元数据。

| 阶段 | 运行的 XNU 路径 | 检查内容 |
| --- | --- | --- |
| 启动分配 | initialize_ram_ranges、pmap_free_pages、pmap_next_page、pmap_steal_memory_internal | 起始 34 页，哈希桶及锁存储占 1 页，页描述符占 1 页，初始 wired 计数为 2 |
| 常驻页初始化 | vm_page_bootstrap、vm_page_set_colors、pmap_startup、vm_page_init | 64 个哈希桶，4 组桶锁存储，32 个页描述符，物理页号从 `0x40200` 开始 |
| 加入空闲队列 | vm_page_release_startup | 检查普通页的颜色、低地址页归属、队列正反向链接和压缩指针往返 |
| 运行时分配 | vm_page_grab、vm_page_grab_options、vm_page_release | 在全局队列、CPU 本地缓存和已取出页之间逐页核对归属，捕获重复分配和漏归还 |

[检查代码](early/resident_probe.c) 为普通分配设置 1 页保留阈值。首次取页会批量补充本地缓存，全局普通队列留下 1 页。缓存用尽后可取出这最后一页，再次调用返回空。ctxreslow 将低地址队列上限设为 4，普通申请不能拿走这 4 页。两种场景都逐次检查取页与归还后的全部队列。

**线程联调**。ctxresstack 使用 vm_page_grab 选取页框。原位图仅用于交叉检查归属。两页用于 L2 和 L3 页表，另有 8 轮、每轮 2 个工作线程、每线程 2 个栈页，共 34 次申请。返回 A 后才分离工作线程栈、撤销映射并调用 vm_page_release。最后一次检查时全局队列有 7 页，本地缓存有 25 页，合计 32 页。串口记录在 `out/ctxresstack-19200000-512.log`，主机同时核对 24 次切换、32 次撤销映射、64 次保护页访问和 96 次预期数据异常。

**实验边界**。[单核适配代码](early/resident_env.h) 用已有的启动映射承载两页元数据，逐页用 AT S1E1W 检查地址和写权限。这三个场景由测试代码维护动态页表，未接入 pmap_enter、启动子系统注册、真实锁竞争、任务和内存压力服务。这里未运行完整 XNU、内核堆、缺页调入或多核 TLB 同步，也未验证 SM-N9860 的物理内存布局。

额外测试在五份临时镜像中分别让物理页号跳步、清除 busy 位、破坏低地址标志、算错批量取页后的空闲数和跳过释放。五份镜像均返回 `0xbad`，同样构建的未修改镜像通过校验。

### XNU 内核页表映射与反向映射

[构建脚本](xnu_pmap.py) 提取固定版本 ARM pmap.c 和 pmap_data.c 中的映射、移除和反向映射函数。十一个场景各使用 32 个可分配页框。测试程序从中取出两页，建立 L2 和 L3 表，并将它们接入 TTBR1 指向的启动页表。XNU 的 pmap_enter 和 pmap_remove 负责 64 页测试窗口内的末级页表项。页表扩展、用户地址空间和多核同步没有覆盖。

[映射检查](early/pmap_probe.c) 每次操作后遍历整个窗口，验证 pmap_vtophys 对已映射页末字节和空洞的查询结果，再由页表项反查物理页的映射记录。对新映射还检查访问标志、不可执行位及物理页属性。[单核适配代码](early/pmap_env.h) 在屏蔽 IRQ 时跟踪锁状态，预留两个反向映射节点。XNU 决定需要失效的范围，适配代码逐页执行 TLBI VAAE1IS。

- **权限和替换**。ctxpmap 先写入数据，将同一页改成只读并实际尝试写入，检查原值未变。恢复写权限后再映射到另一物理页，核对新旧页的独立内容。重复撤销空映射不增加失效次数。总计 4 次失效请求，覆盖 4 页次。
- **别名**。ctxpvalias 让可读写地址和只读地址指向同一页，占用一个反向映射节点。撤销第一个地址后，检查第二个地址仍可读且对应正确的页表项。随后一次移除三个有效映射和一个空洞。两次失效请求共覆盖 5 页次，结束时两个节点均可再次使用。
- **工作线程**。ctxpmapstack 沿用 ctxresstack 的线程和保护页检查，改由 XNU 安装和移除栈页映射。8 轮共申请并归还 34 页次，包含 2 个页表页。退出时检查全部反向映射已清空，32 个页框均可用。

### Zone 与 VM 对象初始化

ctxvmboot 通过上述路径为四页连续虚拟地址提供存储。[初始化探针](early/vmboot_probe.c) 依次调用以下 XNU 函数。

1. zone_bootstrap 初始化单核计数，测试记录两次后台回调设置请求。
2. vm_object_bootstrap 初始化四个特殊对象，检查引用计数、对象大小、复制策略和空驻留页队列。
3. vm_map_init 注册四类映射结构，检查三个预填充区域及条目保留量。加上对象类型，共登记五类。
4. vm_object_allocate 将 4,097 字节向上对齐至 8,192 字节。该值是对象的逻辑大小，尚未为对象填入驻留页。vm_map_store_init_ll、vm_map_store_entry_link_ll 和 vm_map_store_entry_unlink_ll 建立双向链表，按顺序插入再移除两个条目，最终检查空表和哨兵指针。

[适配层](early/vmboot_env.h) 提供固定的子映射选择输入、zone_create、zone_create_ext 和 zone_cram_early。对象、映射、条目和空洞各使用一页，复制类型只注册。分配及回收经过下文的 XNU 非缓存路径。ctxvmboot 在解除映射前归还全部元素并检查空队列，主机核对 6 次取页、8 次预期异常和完整的空闲位图。

四份临时镜像分别跳过 TLB 失效、在反向映射收缩时保留已删除的页表项指针、跳过末级页表项清除、让链表每次插入多计一个条目。四个对应场景均返回失败标记 `0xbad`。临时镜像不随仓库分发。

### Zone 分配、映射查找与按需清零

构建和运行时使用文首的 `--context` 命令。ctxzone、ctxmap 和 ctxfault 均先执行前述初始化，各自启动独立的 QEMU 实例。日志示例为 `out/ctxzone-19200000-512.log`、`out/ctxmap-19200000-512.log` 和 `out/ctxfault-19200000-512.log`。

#### 非缓存分配与回收

[源码提取](xnu_pmap.py) 保留 zalloc.c 中的 zalloc_item、zalloc_import、zfree_item、zfree_drop、打包页队列和两种位图扫描逻辑。[单核适配](early/zone_env.h) 提供一颗 CPU 的统计存储、锁状态检查、固定的外置位图空间和队列头基址。每类只有一个已映射页，不启动扩容、每 CPU 缓存或后台回收。释放前的元素清零由测试程序执行，未经过完整的 zfree_ext 前端。

[ctxzone](early/zone_probe.c) 在每次申请或归还后，逐位统计空闲数，并独立检查分配字节数、队列归属及双向链接。四类容量合计 220 个元素，其中两类使用内嵌位图，两类使用外置位图。每类填满后再执行一次 Z_NOWAIT，要求返回空指针且失败计数加一。接着释放一个写满 0xa5 的槽位，重新分配必须获得同一地址且内容全零。最后逆序归还，验证所有页面都回到空闲队列。

#### 映射与空洞

[ctxmap](early/map_probe.c) 通过 vm_map_create_external 和 vm_map_create_options 建立两张独立的八页测试映射表。一张启用空洞链表，另一张使用 first_free。测试程序按页号 3、1、5、2、4、0 插入，再按 3、2、5、0、1、4 删除。vm_map_store_entry_link 和 vm_map_store_entry_unlink 同时维护有序链表和红黑树。每次操作后，探针将 vm_map_lookup_entry 的命中结果及未命中时的前驱与独立数组比较。

两张表各有初始状态和 12 次变化，每个状态检查 8 页的首尾字节，共 416 次查找。另行检查空洞起止地址、首个可用位置、空树恢复，以及非空映射表拒绝更改页大小。这个场景仅操作映射元数据，地址范围内不会因此生成物理页表项。[映射适配](early/map_env.h) 提供 zone ID 路由和初始引用计数，测试结束时手动归还空表，不执行完整 vm_map_destroy。

#### EL1 读缺页与指令重试

1. [测试入口](early/context.c) 在专用地址 `0xfffffff100010000` 建立一个匿名只读条目。该虚拟地址最初没有末级页表项。
2. [同步异常向量](early/context.S) 核对异常级别、指令位置、访存地址、读取方向及三级翻译故障码。只有指定的 LDR 可以进入按需处理分支，重复进入会失败。
3. 首次缺页时，测试程序通过 vm_page_grab 取得一页，先将整页写成 0xa5。[缺页探针](early/fault_probe.c) 核对条目与对象，使用 vm_page_lookup 确认未命中，再经 vm_page_insert 关联页描述符，调用 vm_fault_zero_page、vm_page_zero_fill 和 vm_fault_pmap_enter。XNU 经 pmap_enter_options_check 建立只读映射，测试程序复查反向映射。
4. ERET 返回原指令。首次读取必须得到零，随后检查整页。通过物理地址别名改写首字后，第二次读取须得到新值且不再缺页。通过只读地址写入应触发权限异常，撤销后读取应重新触发翻译异常。
5. 清理对象队列、映射条目和元数据，检查全部页框已归还。11 次预期异常包括四次保护页检查、五次撤销后读取、一次可恢复缺页和一次只读写入。

这个路径覆盖单核、单页和无后备存储的读取。[适配层](early/fault_env.h) 通过恒等映射清零物理页。测试程序负责同步异常分发和选择处理分支。对象内的插入、查找和删除使用下文的驻留页代码。这个对照场景由探针选择清零或复用。下文的 [XNU 匿名读缺页](#xnu-匿名读缺页) 改由 vm_fault_internal 做出选择。这里的异常地址仅适用于 QEMU。

另在临时镜像中逐项破坏释放计数、满页队列、区间右边界、空洞起点、物理页清零和故障映射地址。六次均得到 `0xbad`，同样构建的三个未修改场景通过。临时镜像不随仓库分发。

### 驻留页哈希与内核任务

复测仍使用文首带 `--context` 的构建及运行命令。可在 `out/ctxhash-19200000-512.log` 和 `out/ctxktaskvm-62500000-512.log` 查看串口记录。[主机校验器](xnu_context.py) 按场景逐项核对 25 个字段。各场景独立启动，不复用前一次运行的页表或任务状态。

#### 驻留页归属与哈希冲突

[构建器](xnu_queue.py) 从 vm_resident.c 提取 vm_page_insert、vm_page_insert_internal、vm_page_lookup、vm_page_remove 和 vm_page_remove_internal。已建立的 64 个哈希桶和 4 组桶锁存储由 vm_page_bootstrap 分配。[单核适配](early/hash_env.h) 记录锁的获取、归属与释放，测试范围限于无分页器、不可清除且未绑定账本的内部对象。

[ctxhash](early/hash_probe.c) 在第一个对象中按 64 页的跨度插入 12 页，再为第二个对象插入偏移为零的页。两个对象的零偏移页具有相同的哈希桶编号。每次修改后遍历全部桶，比较页描述符集合和内部驻留页计数，检查重复节点、断链和残留节点。

固定版本的 vm_page_lookup 会先看对象的提示页和相邻页。测试在逐页查找前清除提示，要求第一个对象的 12 次命中和一次未命中都实际取得桶锁。移除链中和链尾的两个节点后，第一个对象还剩 10 页。再次查找这 10 页应全部命中且不再获取桶锁。此时第一个对象的零偏移应查不到，第二个对象的零偏移仍应命中。清空后两个对象的队列、提示页和驻留计数都应恢复初始状态。

#### 再次缺页时保留数据

ctxrefault 在首次读取后通过物理别名写入 `0x1234`，再用 pmap_remove 只移除虚拟地址翻译。第二次读缺页不向处理程序传入新页框。处理程序必须通过 vm_page_lookup 找回同一描述符，重新建立只读映射。ERET 重试后要求读回 `0x1234`，检查物理页号未变且清零计数仍为 1。最后撤销映射，依次执行 vm_page_remove 和 vm_page_release。这个实验验证了驻留页的复用，未涉及磁盘换入。

#### 第一个内核任务

[任务构建器](xnu_task.py) 分开编译 BSD 和 Mach 的私有头文件。BSD 目标文件提供 struct proc 的尺寸、对齐、proc_get_task_raw、task_get_proc_raw 和 task_ref_hold_proc_task_struct。Mach 目标文件使用 struct task 的真实布局，执行 task_init、task_zone_init、task_ref_init、task_ref_count_init 和 task_create_internal。

[任务探针](early/task_probe.c) 为前述 VM 元数据映射四页，再预留四页作为 proc 与 task 的共同存储。检查两者往返寻址和对齐、进程持有标志、任务队列正反向链接、初始引用计数、64 位标志、空线程队列和内核优先级。task_init 释放最初的可分页映射表并将 kernel_task 的 map 字段换为预建的 kernel_map。两张映射表共用实验的内核 pmap。

ctxktaskvm 在该任务仍活动时，直接在其 map 中挂入一个匿名只读条目，重复 ctxrefault 的两次缺页、只读保护和解除映射检查。任务探针确认条目已清空且引用计数未变，随后移除实验任务并归还映射表。17 次异常包括 4 次保护页访问、10 次撤销后读取、2 次可恢复缺页和 1 次只读写入。测试结束时 32 个页框均已归还。

**实验边界**。[任务适配层](early/task_env.h) 只支持无父任务的启动路径。proc_task 分配使用固定存储，任务引用组日志关闭。锁、计数器、账本、资源组、进程只读元数据等服务由测试程序提供或记录调用顺序。任务创建时通过 ipc_space_create 建立端口空间，结束时执行 ipc_space_terminate。未建立任务控制端口，也未启动 BSD 进程或调用完整的 task_terminate。ctxktask 与 ctxktaskvm 本身不创建工作线程。这里没有执行从内核入口连续运行至用户空间的启动流程。

另对临时镜像分别注入七项错误，包括断开哈希链、查找时忽略对象、丢失提示页、再次缺页时清零、丢失内核映射表、未激活任务和遗漏进程持有标志。七份镜像均返回 `0xbad`。未修改的四个场景均通过。故障镜像不随仓库分发。

### 内核工作线程与跨线程缺页

在 ctxkthread 与 ctxkthreadvm 中，引导线程 A 在任务外负责创建和回收。A 调用 task_init 建立 kernel_task，在其存活期间重复 8 轮。每轮创建 B、C 各一次，调度顺序由运行队列决定。A 仅在重新获得 CPU 后拆除两条工作线程的栈。

1. [构建器](xnu_task.py) 从固定版本的 XNU 提取 kernel_thread_start_priority、kernel_thread_start、kernel_thread_create 和 thread_create_internal。首次创建前临时设置任务的 halting 标志，验证创建失败、输出指针仍为空、线程队列未变化、任务引用仍为 2，再复用该槽位。
2. B 请求优先级 96，XNU 按任务上限将其限制为 95。C 继承任务默认值 81。两者均使用固定优先级模式。thread_start 调用 clear_wait，经过 clear_wait_internal、thread_go 和 thread_unblock，由测试程序的 thread_setrun 接入 XNU 传统调度器的处理器运行队列。每轮均检查 A、B、C、A 的执行顺序。
3. [线程探针](early/kthread_probe.c) 在创建、运行和回收时检查全局与任务内线程队列的双向链接、活动线程数、任务引用数、映射表和账本。通过 get_threadtask 核对线程所属任务，通过当前线程和 CONTEXTIDR_EL1 核对实际运行的编号。16 个编号从 101 递增至 116。每轮任务引用数从 2 增至 4，回收后恢复为 2。
4. ctxkthreadvm 首轮由 B 触发只读页缺页，检查整页为零，再通过物理地址别名写入 `0x1234`。B 只撤销页表项，保留对象与驻留页。切换至 C 后，C 首次读取同一地址再次触发缺页，检查页框和标记均未改变，并确认通过只读映射写入会触发权限异常。两次缺页分别核对当前线程、所属任务和映射范围。最后释放匿名对象和页框。

| 串口记录（从 0 编号） | ctxkthread | ctxkthreadvm |
|---|---:|---:|
| 12，切换次数 | 24 | 24 |
| 16、17，最终可用页框数、累计取页次数 | 32、42 | 32、43 |
| 18、19，已运行并核对归属的线程数、回收数 | 16、16 | 16、16 |
| 20、21，任务引用峰值、优先级受限次数 | 4、8 | 4、8 |
| 24，预期数据异常次数 | 108 | 113 |

基本场景有 68 次保护页访问和 40 次撤销后的访问。跨线程场景增加两次可恢复缺页、两次撤销后的访问和一次只读写入。复测命令见文首。可核对 `out/ctxkthread-19200000-512.log` 和 `out/ctxkthreadvm-62500000-512.log`。

**适用范围**　[服务适配层](early/kthread_env.h) 使用两个预留线程槽和普通内存中的只读元数据副本。栈页由前述页框与映射实验提供。锁只核对单核关中断时的调用顺序。任务引用、线程专属端口、凭据、账本和优先级重算等仍由适配层处理。实际执行入口为汇编探针 ctx_entry，退出时由 A 同步处理下述队列。尚未运行完整的 thread_continue、独立的线程终止守护线程或用户态 Mach 消息收发路径。此结果不覆盖多核竞争或手机硬件。

此前在两个未修改镜像通过后，分别对临时副本注入九项错误。依次破坏映射表继承、任务归属、优先级上限、创建计数、回收计数、停止中的任务检查、线程编号、两次缺页的线程分工和页内标记。所有错误副本均返回 `0xbad`。

### 线程终止与延迟回收

三个内核线程场景都执行[固定版本 XNU 的退出与回收代码](xnu_task.py)。引导线程 A 在创建 B、C 后尝试从外部终止它们，要求两次调用都返回 `KERN_FAILURE`，且目标线程保持活动。B、C 分别在自己的栈上调用 `thread_terminate`。

1. `thread_terminate_internal` 将线程标为非活动。通过 `act_abort`、`thread_set_apc_ast_locked` 和 `ast_propagate` 设置 AST_APC。内核线程在退出调用中直接进入 `thread_apc_ast`，再执行 `thread_terminate_self`。此时减少活动线程数，清除保留栈标记，并进入不可中断的终止等待。
2. [切换代码](early/worker_pool.c) 在终止阻塞点选择后继线程，调用 `Switch_context`，禁止退出线程恢复执行。后继线程在自己的栈上执行 `thread_dispatch` 中处理等待线程的代码片段，设置 TH_TERMINATE2、清除 TH_RUN，调用 `thread_terminate_enqueue`。两条工作线程退出后，任务的活动线程数为 0，线程列表中仍有 2 项。
3. A 重新获得 CPU 后调用 `_mpsc_daemon_queue_drain`。XNU 的批量出队代码按 B、C 顺序调用 `thread_terminate_queue_invoke`，将线程统计合入任务，从任务和全局线程列表摘链，加入已终止线程列表并释放一个引用。创建者何时释放其引用决定最终清理时机。

| 检查点 | ctxkthread 和 ctxkthreadvm | ctxkreap |
|---|---|---|
| 处理终止队列前 | A 先放掉创建者引用，每个线程剩 1 个引用 | A 保留创建者引用，每个线程有 2 个引用 |
| 处理终止队列后 | 两个线程均已执行 thread_deallocate_complete | 两个已终止对象各保留 1 个引用，仍可核对所属任务、映射表和栈 |
| 最后一次释放 | 在终止回调中直接清理 | A 依次对 C、B 调用 thread_deallocate_safe。引用归零后保留对象，直到独立的释放队列按 C、B 顺序执行回调 |
| 每轮结束 | 两个队列为空，任务引用恢复至 2 | 同左，并检查已终止列表为空，栈与线程槽位可复用 |

[回收探针](early/termination_probe.c) 在每轮检查队列头尾、唤醒状态、回调次序、堆栈归属和引用数。为独立验证统计合并，每个工作线程的 `syscalls_mach` 字段预置为其编号。8 轮后 101 至 116 的合计为 1,736，这个数值只用于校验统计逻辑。ctxkreap 串口记录中从 0 开始编号的第 18 至 21 项依次为终止回调次数 16、延迟释放回调次数 16、保留对象峰值 2、统计合计 1,736。复测见文首命令，记录位于 `out/ctxkreap-19200000-512.log` 和 `out/ctxkreap-62500000-512.log`。

**验证范围**　[适配层](early/termination_env.h) 把终止专用的 thread_block 交给测试调度器，并由 A 同步处理两个独立的 MPSC 队列。线程引用递减执行 libkern 的原子释放代码，关闭引用组调试。stack_free 通过 machine_stack_detach 解关联，zfree 记录逻辑释放，随后由线程池归还映射和槽位。没有启动后台守护线程、执行 BSD 进程退出或测试多核并发入队。

在三个未修改镜像通过后，针对活动标志、两阶段终止状态、入队、统计合并、已终止列表计数、线程标记清除、延迟释放及创建者引用等行为分别注入 13 项错误。所有临时副本均返回 `0xbad`。故障镜像不随仓库分发。

### XNU 匿名读缺页

ctxnative 和 ctxretry 沿用 ctxkthreadvm 的内核任务、线程和只读匿名对象。区别在于两条 LDR 触发的 EL1 翻译异常都由[异常入口](early/context.c)转交给 [vm_fault_internal](early/internal_probe.c)。[构建器](xnu_pmap.py) 从固定版本的 XNU 提取函数体，连同 vm_map_lookup_and_lock_object、vm_page_alloc、vm_fault_enter_prepare、vm_fault_enter、vm_fault_complete 和 thread_interrupt_level 一起编译。

1. 首次处理 B 的缺页时，先直接调用两次 vm_fault_internal。写只读页返回 KERN_PROTECTION_FAILURE，读前一页空洞返回 KERN_INVALID_ADDRESS。此时还未提供取页回调，不能占用数据页或留下映射。这两次调用不计入 CPU 异常数。
2. B 请求读页。ctxretry 在第一次共享锁升级时放弃共享锁并报告失败。XNU 必须重新查表后再分配。只有 vm_page_alloc 请求页框时，适配层才会从驻留页池取页并将整页填成 0xa5。XNU 触发清零，建立只读、非固定驻留（unwired）的映射。异常返回原指令，B 检查全部 4096 字节为零。
3. B 通过物理地址别名写入 0x1234，撤销页表项并切换到 C。C 读取同一地址，XNU 必须命中驻留页。此时没有取页回调，重新分配或再次清零都会失败。C 读回原值，再实际执行一次只读地址写入，检查三级权限异常。
4. 每次调用后检查线程选项恢复、映射表和对象锁释放。两次成功返回都要核对驻留页身份、忙标记清除、读写执行标记及页表属性。最终 32 个页框全部归还。

| 串口记录（从 0 编号） | ctxnative | ctxretry |
|---|---:|---:|
| 11，场景编号 | 36 | 37 |
| 12，线程切换次数 | 24 | 24 |
| 16、17，可用页框数、含线程栈等在内的累计取页次数 | 32、43 | 32、43 |
| 18，成功处理的读缺页 | 2 | 2 |
| 19，映射表读锁获取次数 | 4 | 5 |
| 20、21，写保护错误、无效地址错误 | 2、1 | 2、1 |
| 24，预期数据异常次数 | 113 | 113 |

**验证范围**　[适配层](early/internal_env.h) 在单核下记录锁状态并模拟一次升级失败，不产生真实多核竞争。沿用测试异常向量、物理页池和页表环境。仅覆盖内核映射表中匿名只读数据页的快速路径。需要慢速分页、写时复制或签名页校验时探针会停止。未启动完整 XNU，也没有在 SM-N9860 上运行。

另用两个原始镜像作对照，对 ctxretry 的临时副本逐项注入十种错误。改变写请求和空洞地址、跳过清零、忽略驻留页命中、错误恢复线程选项、跳过升级失败、错误记录升级失败次数或查表次数、重复取页、升级失败时保留共享锁，均返回 `0xbad`。这些临时镜像不随仓库分发。

### Mach IPC 端口与权限

[构建器](xnu_ipc.py) 从固定版本的 XNU 提取 IPC 空间、端口表、对象、端口、权限和消息队列的相关函数。[任务初始化](early/task_env.h) 在 ipc_task_init 的适配入口调用 ipc_space_create，将同一空间与 kernel_task 双向关联。所有内核任务场景都检查空间建立和释放，ctxipc 和 ctxrights 还分别运行八轮跨线程权限检查。

1. [端口探针](early/ipc_probe.c) 检查 32 项表的空闲链。索引 0 是链头，其余 31 项不能重复或遗漏。空表上请求预留 28 项成功，29 项触发 ipc_entries_hold 的 7/8 上限。另检查互斥初始化标志、空名称和越界索引均被拒绝。
2. B 用 ipc_port_alloc 分配端口。ctxipc 仅有接收权，ctxrights 还设置 IPC_PORT_INIT_MAKE_SEND_RIGHT。检查接收者、名称、发送权计数、消息队列初始状态。B 退出后，端口由任务持有。
3. C 在同一空间中分别调用 ipc_port_translate_receive 和 ipc_port_translate_send。没有发送权时须得到 KERN_INVALID_RIGHT，且不遗留锁。随后经 ipc_right_lookup_write 校验类型和用户引用数，调用 ipc_right_destroy 归还表项。
4. 每轮销毁后，读写两条查找路径都必须拒绝刚刚销毁的名称。第 2 至 8 轮复用同一索引时，代号必须变化，前一轮名称仍须返回 KERN_INVALID_NAME。每个场景共检查 15 次失效名称，每次都走读写两条路径。
5. A 在回收工作线程后终止空端口空间。验证表已摘除、非空名称查找返回 KERN_INVALID_TASK、空间引用数由 2 降至 1，再释放持有者引用至 0。

| 串口记录（从 0 编号） | ctxipc | ctxrights |
|---|---:|---:|
| 11，场景编号 | 38 | 39 |
| 12，线程切换次数 | 24 | 24 |
| 18，成功查到接收权 | 8 | 8 |
| 19，成功查到发送权 | 0 | 8 |
| 20，发送权查询被拒 | 8 | 0 |
| 21，旧名称失效检查 | 15 | 15 |
| 24，预期数据异常次数 | 108 | 108 |

**验证范围**　[适配层](early/ipc_env.h) 使用固定表和确定性测试输入。本组只使用一个可复用端口对象，跨端口实验同时使用两个。锁和 SMR 读区只检查单核调用次序。空端口的最终销毁由适配层调用 XNU 的 ipc_port_clear_receiver，再核对并释放对象引用。未运行完整的 ipc_port_destroy、任务和线程控制端口、端口表扩容、并发回收或通知投递。消息队列另见下文。两线程共享一个任务，结果不涉及跨任务权限转移。

在 19.2 MHz 和 62.5 MHz 下分别对两个场景启用 QEMU 的 exec,nochain 跟踪，按 ELF 符号地址统计函数入口。每次运行进入 ipc_port_alloc 9 次，其中一次因标志冲突提前返回。ipc_object_alloc、ipc_entry_claim、ipc_mqueue_init、ipc_right_destroy、ipc_entry_dealloc 和 ipc_port_clear_receiver 各执行 8 次。ipc_space_create 和 ipc_space_terminate 各执行一次，ipc_space_release 执行两次。

另对临时镜像分别注入 14 项错误，覆盖权限查询混淆、空闲计数及链表、名称代号生成和核对、用户引用数、发送权、接收者、队列上限、清理状态、表摘除和空间引用数。两个未修改的对照镜像通过，所有错误副本均返回 `0xbad`。临时镜像不随仓库分发。

### Mach 消息队列

[消息探针](early/message_probe.c) 在每轮新端口上执行相同的线程交接。B 发送后退出，C 从同一任务的端口空间取消息，排空队列后销毁端口。三个场景都沿用前述权限与旧名称检查，各运行八轮。

1. B 取得发送权，调用 ipc_port_copy_send_any_locked 为每条消息增加一个目的端口引用。消息头带独立编号，正文用两个 32 位字段记录轮次和轮内序号。内核消息使用 XNU 的 ipc_kmsg_init_trailer_and_sign 初始化尾部。
2. ipc_mqueue_send_locked 预留队列容量。没有阻塞接收者，ipc_mqueue_post 通过 ipc_kmsg_enqueue_qos 入队。后发消息有更高的 QoS，探针检查队首的覆盖值更新，消息顺序仍为先进先出。ctxfull 的第六次发送使用零超时，必须返回 MACH_SEND_TIMED_OUT。发送者归还未入队消息的引用，队列内容保持不变。
3. C 通过 ipc_mqueue_receive_on_thread_and_unlock 取消息。ipc_mqueue_select_on_thread_locked 根据 ipc_kmsg_copyout_size 和 ipc_kmsg_trailer_size 判断容量。成功时探针核对消息指针、目的端口、编号、正文、尾部长度和队列序号，随后释放该消息携带的引用。
4. ctxshort 每轮送入三条。第一条按所需容量接收。第二条少一个字节并指定 MACH_RCV_LARGE，必须返回 MACH_RCV_TOO_LARGE 和所需消息长度，队首、引用数和序号都保持不变，再用恰好容纳消息及尾部的容量重试。第三条同样少一个字节，未指定该标志。此时报告相同错误，但消息出队、序号递增，探针负责清理这条消息。
5. 每次入队、超时或出队后都检查队列链、消息计数、发送权与对象引用数。每轮排空后额外接收一次，必须立即返回 MACH_RCV_TIMED_OUT。线程退出前恢复其保存区。

| 串口记录（从 0 编号） | ctxmsg | ctxfull | ctxshort |
|---|---:|---:|---:|
| 11，场景编号 | 40 | 41 | 42 |
| 18，实际入队 | 16 | 40 | 24 |
| 19，成功接收 | 16 | 40 | 16 |
| 20，满队列发送超时 | 0 | 8 | 0 |
| 21，接收容量不足 | 0 | 0 | 16 |

ctxshort 的 16 次长度错误中有 8 次保留消息，另外 8 次取走消息。成功接收数只包含 MACH_MSG_SUCCESS。排空后额外进行的 8 次接收检查不计入表中的发送超时。

**验证范围**　[构建器](xnu_ipc.py) 提取固定版本的 XNU 函数体。[适配层](early/message_env.h) 为每个端口分配七个静态消息槽（五个排队位置和两个待发送位置）、单核锁状态检查和本地统计。等待队列的有效位随端口初始化和销毁变化。这三个场景只验证同任务、无等待者、零超时的内联消息。未运行用户态拷入拷出、复杂描述符、阻塞唤醒、跨任务传权或并发回收。此 ARM64 构建不包含指针认证，不能据此验证硬件签名保护。

在 19.2 MHz 和 62.5 MHz 下分别启用 QEMU 的 exec,nochain 跟踪，按 ELF 函数入口统计。每次 ctxfull 中 ipc_mqueue_send_locked 执行 48 次，ipc_mqueue_post 执行 40 次，ipc_port_release_send 执行 48 次。每次 ctxshort 中 ipc_mqueue_select_on_thread_locked 执行 32 次，ipc_mqueue_release_msgcount 执行 24 次。两种频率下结果一致。

以三个未修改镜像作对照，对临时副本注入 16 项错误，覆盖队列有效位、消息编号和正文、QoS、入队和出队计数、序号、引用释放、发送超时、长度判断和重试结果。所有错误副本都返回 `0xbad`，临时镜像不随仓库分发。

### Mach 端口阻塞接收

每轮由 A 创建 B 和 C。B 持有接收端口引用，在空队列上调用 ipc_mqueue_receive。C 发送并唤醒 B 后主动让出处理器。B 在原内核栈上返回 ipc_mqueue_receive_results，核对消息、释放引用并销毁端口。B 退出后 C 再退出，A 回收两条线程。每轮顺序为 A → B → C → B → C → A，共八轮。

[IPC 适配层](early/port_ipc.h) 从内核高地址调用[调度探针](early/port_wait.c)，让调度器始终使用同一地址访问线程和运行队列。探针给端口挂接一个预分配的 TURNSTILE_SYNC_IPC 对象。XNU 的 waitq_assert_wait64_locked 把 B 放进优先级队列。探针核对队列优先级与 B 的基础优先级相同，并检查阻塞原因 kThreadWaitPortReceive。C 在 ipc_mqueue_post 中通过 waitq_wakeup64_identify_locked 选出 B，写入接收结果，再通过 waitq_resume_identified_thread 唤醒它。

| 每次启动的检查项 | ctxdirect | ctxrequeue |
|---|---:|---:|
| 上下文切换次数 | 40 | 40 |
| 串口字段 18、19，阻塞、唤醒次数 | 8、8 | 8、8 |
| 串口字段 20、21，直接交付、成功重试次数 | 8、0 | 0、8 |
| C 发完一条消息时的队列深度、下一序号 | 0、1 | 1、0 |
| B 消费后队列深度、下一序号 | 0、1 | 0、1 |

在 ctxrequeue 中，C 只把 MACH_RCV_TOO_LARGE、端口名及所需长度交给 B。C 再次查找等待者，确认无人接收后才将消息入队。B 按准确容量重试，校验消息指针、序号、正文、尾部和端口引用数。直接交付和从队列取出分开计数，二者之和必须等于发送成功数。

两种时钟频率下按 QEMU 的 exec,nochain 跟踪核对函数入口。每次启动均进入 ipc_mqueue_receive、waitq_assert_wait64_locked、turnstile_waitq_add_thread_priority_queue、waitq_resume_identified_thread 和 ipc_mqueue_receive_results 各 8 次。ctxdirect 查找接收者 8 次，未执行入队和出队选择。ctxrequeue 查找 16 次，ipc_kmsg_enqueue_qos 和 ipc_mqueue_select_on_thread_locked 各执行 8 次。

两个未修改的镜像通过。另在临时副本中分别注入 14 项错误，涵盖阻塞原因、线程状态、等待队列关联、优先级、漏唤醒、消息指针、序号、引用释放、端口名、消息长度、缓冲区容量和遗漏重试。所有错误副本都返回 `0xbad`。

**验证范围**　单核、单端口、单个等待者，消息为同一任务内的内联数据。测试代码负责挂接和移除 turnstile，以及在 thread_block 边界保留栈并调用 Switch_context。尚未覆盖完整的 thread_block、线程捐出 turnstile、优先级继承链、端口集合或用户态系统调用。

### Mach 端口阻塞发送

[消息探针](early/message_probe.c) 让 B 先发满容量为 5 的端口，再以不设超时的方式发送第 6 条消息。XNU 的 ipc_mqueue_send_locked 设置 ip_fullwaiters，B 通过 waitq_assert_wait64_leeway 在发送端 turnstile 上等待 IPC_MQUEUE_FULL。此时 B 保留第 6 条消息的目的端口引用。

C 取走队首时，ipc_mqueue_release_msgcount 先将 imq_msgcount 减一，通过 waitq_wakeup64_one 唤醒 B，再将计数加一，为 B 预留空位。此时链表只有 4 条消息，容量计数仍为 5。C 在 B 恢复前用零超时尝试发送，必须得到 MACH_SEND_TIMED_OUT，随后释放这次尝试持有的引用。

| 每轮的检查点 | 链表内消息数 | imq_msgcount | B 的状态 |
|---|---:|---:|---|
| 第 6 条消息阻塞 | 5 | 5 | 等待空位 |
| C 指定 MACH_RCV_LARGE，容量少一个字节，仅 ctxsendshort | 5 | 5 | 仍在等待 |
| C 取走一条并尝试抢发 | 4 | 5 | 已就绪，尚未恢复 |
| C 再取走一条，仅 ctxsendshort | 3 | 4 | 已就绪，无重复唤醒 |
| B 恢复并发完第 6 条，ctxsend | 5 | 5 | 运行中 |
| B 恢复并发完第 6 条，ctxsendshort | 4 | 4 | 运行中 |

ip_fullwaiters 是提示位。ctxsend 中 B 恢复后移除发送端 turnstile，提示位仍可置位。ctxsendshort 中 C 在 B 恢复前再次出队，此时 turnstile 仍在，查找返回 KERN_NOT_WAITING，XNU 清除提示位。两个场景都由 B 排空剩余消息，逐条检查正文、序号、QoS、引用和空队列状态。每轮按 A → B → C → B → C → A 切换，共八轮。

| 每次启动的记录 | ctxsend | ctxsendshort |
|---|---:|---:|
| 串口字段 18、19，阻塞、恢复次数 | 8、8 | 8、8 |
| 串口字段 20、21，抢发超时、未找到等待者次数 | 8、0 | 8、8 |
| 发送调用、实际入队、成功接收次数 | 56、48、48 | 56、48、48 |
| waitq_wakeup64_one 调用次数 | 8 | 16 |
| 添加、移除等待队列优先级标记次数 | 8、8 | 8、8 |

在 19.2 MHz 和 62.5 MHz 下用 QEMU 的 exec,nochain 按函数入口复核。每次启动均执行 40 次 Switch_context、56 次 ipc_port_release_send 和 16 次 thread_recompute_sched_pri。ctxsendshort 多出的 8 次 ipc_mqueue_select_on_thread_locked 对应未出队的长度查询。

另在两个对照镜像上分别验证正常路径，随后在临时副本中注入 16 项错误，包括少预留或重复预留空位、错误返回发送成功、漏释放发送权、遗漏唤醒、误消费队首、未设置或未清除优先级标记。16 个副本均返回 `0xbad`。

**验证范围**　[调度探针](early/port_wait.c) 使用单核、一个预分配的 turnstile 和保留栈的切换。XNU 执行优先级标记的设置、重算和清除。B 已处于 MAXPRI_KERNEL，高于等待队列优先级下限，[适配层](early/waitq_env.h) 核对数值保持不变。后面的双发送者实验另外检查低优先级线程的升降以及同一端口上的竞争。

### 双发送者竞争与优先级恢复

[发送探针](early/dual_ipc.c) 让 B 先填满五个消息槽。B 和 C 随后各持有一条待发消息，分别从 `ipc_mqueue_send_locked` 内切出。此时二者都在同一个 turnstile 的优先级等待队列中。A 作为接收方取走消息，每腾出一个空位就尝试抢发一次。只有原先获选的发送者可以使用预留空位。A 最后按消息序号、发送者标记、载荷和引用计数检查交付结果。

[调度探针](early/dual_wait.c) 在两个发送者都已阻塞时，将 A 接入继承队列。B、C 原始优先级依次为 95、81，接收方继承值上限为 63。随后分别改变两个发送者的优先级，让 XNU 重新排列等待队列。A 的有效优先级随最高等待优先级变为 25。低优先级发送者设为 20。

| 模式与用例 | 优先级为 25 的线程 | 先超时的线程 | 获得空位的顺序 | 首个等待者离队后 A 的优先级 |
|---|---|---|---|---|
| 63 · ctxdualb | B | 无 | B、C | 20 |
| 64 · ctxdualc | C | 无 | C、B | 20 |
| 65 · ctxdualexpireb | B | B | C | 20 |
| 66 · ctxdualexpirec | C | C | B | 20 |
| 67 · ctxdualnonheadb | C | B | C | 25 |
| 68 · ctxdualnonheadc | B | C | B | 25 |

超时组只给指定的发送者设置 4 毫秒期限，A 等待 GICv3 虚拟定时器中断。到期线程退出等待队列，返回 `MACH_SEND_TIMED_OUT`，释放尚未投递的消息所持的发送权。未超时的线程取得空位后，由 XNU 将优先级临时提升到 `MINPRI_WAITQ`（31），在投递时清除提升并恢复为 20 或 25。最后一个等待者离队后，A 的优先级恢复为 10。

**如何复核**

每个镜像运行八轮，共切换 72 次。串口字段 18 至 21 依次为首个获选者（1 为 B，2 为 C）、超时数、成功提升并恢复的次数和消费消息数。无超时组后三项为 0、16、56，超时组为 8、8、48。仅凭总数无法区分队首和非队首超时。执行 `python3 trace_ipc.py` 可同时核对优先级更新、等待者移除、中断、唤醒、提升与恢复的调用顺序。非队首超时后不得出现额外的继承优先级更新。

**验证范围**

XNU 代码负责两层优先级队列、选取等待者、定时器到期、预留空位和等待队列的提升与恢复。测试环境指定 A 为唯一继承者，显式调用继承队列的添加、更新、移除函数。A 仅在接收时使用临时任务记账上下文。固定优先级适配层把继承值限制在 `MAXPRI_USER` 内，并调用 XNU 的调度优先级重算函数。本组只覆盖单端口继承，下节单独检查两级传递。两个发送者发送结束后由探针暂停，待 A 清理端口，再按原有顺序退出和回收。

### 跨端口优先级传递

[消息探针](early/chain_ipc.c) 在同一任务的名字空间内同时创建 P1、P2，各放入五条消息。B 向 P1 发送第六条消息，等待 C 接收。C 又向 P2 发送第六条消息，等待 A 接收。两条发送路径都停在 XNU 的 `ipc_mqueue_send_locked` 内，各自保留内核栈、消息和发送权。A 是启动线程，接收时使用临时任务记账上下文。

[调度探针](early/chain_wait.c) 等两个线程都阻塞后，将 B、C 的基础优先级设为 25、16，A 的初值为 10。先接入 C → A，检查 A 升至 16。再接入 B → C，检查 C 在 P2 上的等待优先级随之更新，C 和 A 都升至 25。调低 B 时，C 自身的基础优先级决定了向 A 传递的下限。

| 模式与用例 | 触发条件 | A 的峰值 | 首次解除依赖后的基础优先级（C，A） | 每次启动超时数 | 消费消息数 |
| --- | --- | ---: | --- | ---: | ---: |
| 69 · ctxchain | A 先接收 P2，随后 C 接收 P1 | 25 | 25，10 | 0 | 96 |
| 70 · ctxchainrekey | 阻塞期间 B 从 25 降至 12，再升至 29，C 和 A 依次变为 16 和 29 | 29 | 29，10 | 0 | 96 |
| 71 · ctxchainleaf | B 等待 P1 超时，C 仍在等 A | 25 | 16，16 | 8 | 88 |
| 72 · ctxchainmid | C 等待 P2 超时，B 仍在等 C | 25 | 25，10 | 8 | 88 |

超时组每轮只给一个发送者设置 4 毫秒期限。A 在 `WFI` 等待 GICv3 虚拟定时器中断。B 超时后，C 降到 16，A 仍须继承 C 的 16。C 超时后，A 立即恢复到 10，C 仍须保留 B 的 25，直到它从 P1 取走一条消息。每轮结束时都检查 C、A 已恢复到 16、10，两个继承队列均为空。正常唤醒带来的短暂调度优先级提升单独核对。

**如何复核**

每个镜像执行八轮，共 72 次切换、16 次阻塞发送、16 次端口销毁。每次销毁后检查旧名字失效，下一轮复用表项时再检查旧名字不能访问新端口。串口字段 18 至 21 依次记录 A 的峰值、首次解除依赖时的 `100 × C.base_pri + A.base_pri`、超时数和消费消息数。表中使用十进制，日志使用十六进制。运行 `python3 trace_ipc.py` 可逐轮核对挂接、更新、超时、解除依赖与唤醒顺序。超时组仅投递 88 条消息，但仍须释放 96 次发送权，包含未投递的八条。

四个场景分别在 19.2 MHz 和 62.5 MHz 下重复十次。80 次启动共完成 5,760 次切换，1,280 次发送等待中 960 次正常唤醒、320 次超时，共消费 7,360 条消息。两份未修改的对照镜像通过，15 份临时故障副本均返回 `0xbad`。注入内容包括漏接任一继承关系、更新停在第一步、错误的优先级下限、超时后移除错误的依赖、混用端口或等待队列、旧名字复用错误、遗漏引用释放或错误的预留空位计数。故障副本不随仓库分发。

**验证范围**

XNU 函数负责查询线程所在的 turnstile、更新等待优先级、维护继承队列和重算调度优先级。测试代码显式指定继承者，按固定优先级策略沿等待关系最多走两步，每次只持有一个 turnstile 的锁。该实验尚未验证自动选择继承者、完整 QoS 策略、循环依赖处理、多核抢占或真机调度延迟。

### 优先级反转与抢占

**接收方提升后，谁先获得 CPU？** [调度实验](early/contention.c) 在 B 等待 C、C 等待 A 的两级依赖建立后，把与消息无关的 D 加入运行队列。此时 A 正在运行，尚未接收 P2 的消息。数值越大，优先级越高。

前两组只改变 A 是否采用继承值。两组都保持 B 的优先级为 25、C 的原始优先级为 16、A 的原始优先级为 10、D 的优先级为 20，也都维护两级继承队列。对照组只在固定优先级策略中屏蔽 A 的提升，保留传入的值以便核对。下表的 A、D 优先级取自决定是否切换的时刻。

| 模式与用例 | 条件 | A | D | 调度请求 | D 首次运行的位置 | 每次启动切换数 |
| --- | --- | ---: | ---: | --- | --- | ---: |
| 73 · ctxinvert | 屏蔽 A 的提升 | 10 | 20 | 普通 | A 接收前 | 88 |
| 74 · ctxinherit | A 采用继承值 | 25 | 20 | 无 | C、B 均投递后 | 80 |
| 75 · ctxdrop | B 从 25 降至 12，C 保持自身下限 | 16 | 20 | 普通 | A 接收前 | 88 |
| 76 · ctxrestore | B 先降至 12 再升至 29 | 29 | 20 | 无 | C、B 均投递后 | 80 |
| 77 · ctxurgent | 提高 D 至前台优先级 | 25 | 47 | 紧急 | A 接收前 | 88 |

**如何判断发生了抢占**

XNU 的 `sched_traditional_processor_csw_check` 比较当前线程和运行队列，`sched_traditional_choose_thread` 根据最低可选优先级选择线程。探针在首个时间片内检查三种结果。

- 无请求时，D 继续排队。A 先接收 P2，C 完成发送并接收 P1，B 完成发送。D 从 B 切入时检查两条等待关系都已解除。
- 普通请求为 `AST_PREEMPT`。调用 `ast_taken_kernel` 后请求仍在，切换数不变。测试程序在显式调度点消费请求，经过 `thread_block_reason` 切换到 D。
- 紧急请求为 `AST_PREEMPT | AST_URGENT`。XNU 在 `ast_taken_kernel` 内经 `thread_preempted_in_kernel` 进入阻塞边界。D 运行并让出 CPU 后，A 才从这条调用链返回。

D 每轮只运行一次。它用独立的静态栈进入 `competitor_entry`，核对当前线程、前驱、栈地址、处理器状态和两个发送者的等待队列，然后停放。A 返回后清理这个槽位。B 和 C 仍由原有工作线程池创建和回收。

**如何复核**

构建上下文镜像后运行 `python3 trace_ipc.py`。脚本逐轮比较每次 `Switch_context`、D 的入口、调度请求处理、消息接收、投递和发送权释放的相对位置。每轮都有两次阻塞发送和十二次投递。只比较投递总数无法判断 D 是否延迟了 A。单元测试交换 D 入口和第一次接收的先后次序，保持调用次数不变，要求校验器拒绝该轨迹。

每次启动执行八轮。串口字段从 0 编号，12、13 分别记录切换总数和 A 被 D 抢占的次数。18 至 21 记录 `100 × A.sched_pri + D.sched_pri`、调度请求位（0、1 或 5）、D 在接收前运行的次数和消费消息数。以 `out/ctxinherit-19200000-512.log` 为例，这四项换算为十进制是 2520、0、0、96。

五个场景在 19.2 MHz 和 62.5 MHz 下各重复十次。100 份启动记录共 800 轮、8,480 次切换和 9,600 条已消费消息。D 在接收前运行 480 次，其中 320 次由普通请求触发，160 次由紧急请求触发。其余 320 次均在两条阻塞发送完成后运行。两份未修改的对照镜像通过。14 份临时故障镜像均返回 `0xbad`，覆盖继承策略、调度请求、线程入队、栈边界、处理器归属、计数和清理。故障镜像不随仓库分发。

**验证范围**

D 使用测试程序初始化的 XNU 线程结构和 ARM64 上下文。测试程序控制入队时刻、普通请求的调度点以及 D 的退出。五组均使用单核 QEMU virt，未注入异步设备中断。这些结果说明固定优先级策略能改变指定调度点的执行顺序，不能据此推断完整内核下的抢占延迟、长期饥饿或真机表现。

### 定时器中断与接收线程抢占

**D 在 A 运算期间就绪，能否立即抢占？** 在两条阻塞发送保持有效时，A 执行 [receiver_work](early/context.S) 的 131,072 次加法。循环不检查时钟、共享标志或调度请求，也不执行 `WFI`。测试程序先为 D 准备独立上下文，让它保持等待。XNU 定时器到期回调 [arrival_fire](early/contention.c) 才把 D 放入运行队列并检查抢占条件。

以下五个场景与上一节共用优先级设置。每次启动运行八轮，各轮交替设置 1 ms 和 2 ms 的期限。时间取自 QEMU 虚拟计数器，运行参数为 `-icount shift=3,align=off,sleep=off`。相同计算量下，探针要求 2 ms 中断发生时剩余的循环次数少于上一轮 1 ms 中断发生时的次数。

| 模式与用例 | A / D 的优先级 | 调度请求 | D 获得 CPU 的时刻 |
| --- | --- | --- | --- |
| 78 · ctxinvertirq | 10 / 20 | 普通 | A 算完后、接收 P2 前 |
| 79 · ctxinheritirq | 25 / 20 | 无 | C 和 B 的消息都投递后 |
| 80 · ctxdropirq | 16 / 20 | 普通 | A 算完后、接收 P2 前 |
| 81 · ctxrestoreirq | 29 / 20 | 无 | C 和 B 的消息都投递后 |
| 82 · ctxurgentirq | 25 / 47 | 紧急 | A 的中断处理路径尚未执行 `eret` 时 |

**三个独立的检查点**

1. [中断入口](early/port_timer.c) 核对 GICv3 PPI 27、活动状态、定时器比较值和当前线程 A 的栈。返回地址必须位于加法、递减和条件跳转组成的循环内。若下一条指令是递减，累加器已多完成一次加法。探针按这个差异交叉检查剩余次数和累加值。
2. 汇编入口写入 `ICC_EOIR1_EL1` 后，探针检查中断已不再活动或挂起，才调用 `ast_taken_kernel`。紧急组经 `thread_preempted_in_kernel` 切到 D，随后切回 A 继续处理返回路径。普通组保留待处理请求，直到 A 算完后在测试程序的调度点消费。没有请求时，A 先继续接收。
3. 退出前再次检查返回地址、计数、寄存器和状态位。执行 `eret` 后，A 完成剩余运算，核对 NZCV、标记寄存器、返回地址副本和最终累加值 `0x60000`。每轮还检查定时器已关闭，队列没有遗留事件。

**如何复核**

按文首命令构建后运行 `python3 trace_ipc.py`。脚本逐项比对定时器回调、D 入队、中断退出、上下文切换和消息投递顺序。紧急组的 `competitor_entry` 必须出现在 `ctx_returned` 之前。普通组则在 `arrival_return` 之后、首次 `chain_receive` 之前。测试还会交换事件位置并保留总次数，检查错误顺序能否被识别。

串口字段 13 记录 A 被 D 抢占的次数。字段 20 改为五个字节，从高到低分别为中断入口数、到期回调数、完成应答的中断数、验证通过的运算返回数，以及在中断返回前切到 D 的次数。以 `out/ctxurgentirq-19200000-512.log` 为例，字段 20 为 `0x0808080808`。其余四组为 `0x0808080800`。字段 12 至 19 和 21 至 24 与对应的直接入队用例相同。

五组在 19.2 MHz 和 62.5 MHz 下各重复十次。100 次启动共记录 800 次中断、800 次回调、800 次应答和 800 次正确返回。160 次在中断退出路径切到 D，320 次在 A 算完后的调度点切换，另 320 次在两条阻塞发送完成后运行 D。共切换 8,480 次，消费 9,600 条消息。

三份未修改的对照镜像通过，20 份临时故障镜像均返回 `0xbad`。其中四份在汇编恢复现场时分别破坏累加器、标记寄存器、返回地址副本或保存的条件标志，检验中断帧检查之后的错误能否被发现。故障镜像不随仓库分发。

**验证范围**

实验覆盖单核 QEMU virt 上的指定计算区间。定时器和中断控制器由 QEMU 模拟，测试程序负责安排期限和普通请求的调度点。这里没有验证在任意内核指令或持锁期间抢占，也没有测量 SM-N9860 的真机中断延迟。

### Mach IPC 定时等待

[定时探针](early/port_timer.c) 给接收和发送各安排四种时序。B 在空队列上请求接收，或在满队列上发送第 6 条消息。两种请求均指定 4 毫秒超时。[IPC 适配层](early/port_ipc.h) 将毫秒换成绝对截止时间，调度端独立核对经过的计数等于计数器频率除以 250，在 19.2 MHz 和 62.5 MHz 下分别是 76,800 和 250,000 个时钟周期。

B 的等待定时器和 C 的对端操作共用 XNU 的 timer_call 队列。两者同一时刻到期时，用两种插入顺序检查堆顶，并验证最终执行顺序。这里仅验证固定版本、两个相同截止时间条目的行为。

| 每轮结果 | 正常唤醒先发生 | 超时先发生 |
|---|---|---|
| 等待队列 | 对端选中 B，thread_unblock 取消定时器 | thread_timer_expire 通过 clear_wait_internal 移除 B |
| 接收 | C 直接交付，B 获得原消息 | B 返回 MACH_RCV_TIMED_OUT，C 的消息入队，B 重试取回原消息 |
| 发送 | C 腾出并为 B 保留一个位置 | B 返回 MACH_SEND_TIMED_OUT，C 腾出的位置没有预留，B 释放原引用后重新发送 |
| 每轮结束 | B 只回到运行队列一次，两个定时器均已出队 | 同左 |

C 在 B 恢复之前处理迟到的操作。因此“超时先发生”指等待结果已确定，B 要等到恢复后才从原 IPC 调用返回。每次启动跑八轮。串口字段 18 和 19 分别记录正常唤醒和超时次数，两者之和为 8。字段 21 记录最终消费的消息数，接收场景为 8 条，发送场景为 48 条。两组测试都会在客体内检查重试次数是否等于超时次数。

**如何区分两条执行路径**

| 场景 | 线程 C 等待方式 | 串口字段 20 |
|---|---|---|
| 模式 47 至 54 | 屏蔽 IRQ，轮询计数器，到期后调用 `rtclock_intr` | 成功重试次数，0 或 8 |
| 模式 55 至 62，名称以 `irq` 结尾 | 启用虚拟定时器并执行 `WFI`，由中断入口调用 `rtclock_intr` | 完成中断应答的次数，迟到场景为 16，其他场景为 8 |

中断组保持 MMU 开启。在 [QEMU 设备树检查](xnu_timer.py) 通过后，客体临时使用 `TTBR0[0]` 和测试页框区之后的两页，为 GICD、GICR 和 SGI/PPI 各映射一个 4 KiB 页。页属性为 Device-nGnRnE，仅内核可读写，禁止执行。映射期间检查两侧相邻页不可访问。结束时禁用 PPI 27，确认没有挂起或活动中断，再撤销映射、刷新 TLB 并重新检查三个地址均在一级页表查询失败。

[中断入口](early/context.S) 读取中断号并停用虚拟定时器。[探针](early/port_timer.c) 检查 INTID 27、GIC 活动位、C 的栈范围、返回地址和计数器比较值。中断结束后检查挂起位和活动位均已清零，返回 C 继续执行。对端在第 6 毫秒才操作时，第 4 毫秒的中断先处理超时，第二次中断再处理对端操作。两个回调在第 4 毫秒同时到期时，单次中断即可处理这一轮。

**复测方法**

在仓库根目录按文首步骤生成 `--context` 镜像后，使用 GNU nm 或 llvm-nm 读取 ELF 符号，执行以下命令。

```sh
python3 trace_ipc.py
```

[跟踪脚本](trace_ipc.py) 使用 QEMU 的 exec,nochain 和函数入口地址过滤，同时检查恒等映射与高位内核映射。它在两种频率下检查 16 个单等待者定时用例、6 个双发送者用例、4 个跨端口用例和 10 个抢占用例，共 72 条执行轨迹。以下说明针对单等待者用例。中断组每次进入 `ipc_wait_irq` 都必须依次经过 `port_timer_irq`、`rtclock_intr`、相应到期回调和 `ctx_returned`。轮询组不能出现这些中断入口与返回事件。脚本还核对上下文切换、消息投递及引用释放次数。每轮末尾对两个已移除的定时器再次调用 timer_call_cancel，均须返回失败。因此每次正常唤醒的场景有 24 次取消调用，其中 8 次真正取消了等待定时器。超时场景只有 16 次清理检查。

两个未修改的对照镜像通过。另对临时副本注入 16 项错误，覆盖时钟换算、超时标记、同刻先后顺序、定时器取消与计数、漏唤醒、重复回调、重试和引用回收。错误副本均返回 `0xbad`。

中断组另有两份未改动的对照镜像通过。10 份临时故障副本分别测试错误页属性、未撤销映射、未禁用 PPI、错误中断号、错误返回地址、漏记应答、重复计数、遗漏第二次等待、错误栈帧和跳过定时器分派，均返回 `0xbad`。

**验证范围**　本节单等待者中断组验证单核 QEMU virt 在指定的 WFI 等待点投递中断。中断返回时仍在 C 上，B 随后由测试调度器恢复。这些结果不能证明任意指令点抢占、多核竞争或 SM-N9860 真机中断可用。

### 双线程定时器如何触发切换

1. 2 ms 时，A 处理回调 3 和 1。基础抢占用例继续执行 A。唤醒对照组调用 XNU 的 waitq_wait_possible 检查 TH_WAKING 分支。探针验证 AST_URGENT 已消耗而 AST_PREEMPT 仍在，再显式清除测试请求。
2. 4 ms 时，处理器时间片回调 4 通过 ast_on 设置 AST_PREEMPT、AST_QUANTUM 和 AST_URGENT。中断应答完成后，探针调用 XNU 的 ast_taken_kernel。该函数检查并消耗请求，经过 thread_preempted_in_kernel 进入测试版 thread_block_reason，随后由 Switch_context 保存 A 的内核调用栈并进入 B。
3. 8 ms 时，B 处理回调 2。测试回调发出 AST_PREEMPT 和 AST_URGENT。切回 A 后，A 从此前暂停的内核调用链返回。A 再主动切换给 B，使 B 也能恢复并执行 eret。最后 B 主动切回 A 完成核对。

IRQ 入口额外保存 x0 至 x18、x30、ELR_EL1 和 SPSR_EL1。在两个不同的循环地址范围内检查返回 PC、条件标志、栈和线程标记。主机核对 25 个串口字段，包括三次中断的线程顺序 A、A、B，回调顺序 3、1、4、2，以及两个抢占原因的组合值 0x75。日志示例为 `out/ctxwaking-19200000-512.log`。

### 三线程时间片与复测

ctxslice 单独使用处理器的 RUNNING_TIMER_QUANTUM 槽。测试回调每次将绝对截止时间推进 2 ms，第六次到期后清空时间片槽。XNU 的 running_timers_expire 和 timer_resync_deadlines 负责检查到期和重新设置定时器。每次回调都请求 AST_PREEMPT、AST_QUANTUM 和 AST_URGENT，累计原因应为 0x777777。前三次中断完成一轮抢占后，A 恢复之前暂停的调用栈，重新启用定时器并经 eret 继续循环。第二轮结束后，三个线程各完成一次主动交接，让所有暂停的中断处理路径返回。

此前在两种频率下将前 63 个场景各重复十次，共启动 1,260 次，完成 26,440 次上下文切换，其中 240 次由中断触发。新增的 IPC 中断组共处理 1,600 次定时器中断，1,280 次等待中正常唤醒和超时各 640 次。另在三个临时副本中分别改成队首插入、将 C 初始优先级从 70 降为 30、去掉时间片请求中的 AST_QUANTUM。三个副本均返回失败标记 0xbad。进一步在 ctxequal 中保留 first_timeslice 标志，在 ctxwake 中漏掉 B 的唤醒，两份临时副本也均返回 0xbad。此前对 x19、d9、FPCR 和 TPIDRRO_EL0 的四次独立故障注入也均被拒绝。故障注入副本不随仓库分发。

双发送者组另做了两种频率、每种十次的重复启动测试。6 个用例共启动 120 次，完成 8,640 次切换。1,920 次发送等待中有 1,280 次取得预留空位、640 次超时，接收方共消费 6,080 条消息。另有两份未修改的对照镜像通过，13 份临时故障副本均返回 `0xbad`，覆盖等待顺序、继承值更新与移除、错误降级、恢复计数、超时退出、空位预留和消息引用。

### 实验边界

测试程序管理预留的线程存储空间、注入阻塞和唤醒事件、设置时间片，并在简化的 thread_block_reason 内调用 XNU 运行队列和 Switch_context。单核测试在屏蔽 IRQ 时操作队列，线程锁和处理器集锁的断言由 IRQ 状态检查代替，调度统计关闭。已验证当前线程继续运行和切换到另一个线程两条路径。尚未覆盖 XNU 的完整空闲与电源管理路径、任意长度的优先级继承链、等待队列集合、跨核锁竞争、地址空间切换或用户态异常返回。浮点检查仅覆盖 ARM64 内核调用约定涉及的寄存器。上述结果不能证明 SM-N9860 能够启动 XNU 或 iOS。
