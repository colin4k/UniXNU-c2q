# c2q 与 UniXNU 上游工具的集成验证

这条路径用上游工具解析 c2q、合并配置、编译硬件描述并生成 Apple Device Tree（ADT）。接收 ADT 的是仓库内自编译的 Mach-O 测试程序。下方默认命令只检查配置和 ADT。要应用补丁并交叉编译部分 XNU 源码，见 [XNU 验证](XNU.md)。

## 复测

按 [EARLY.md](EARLY.md) 安装依赖。使用 Python 3.12，在仓库根目录运行以下命令。

~~~sh
python3 build_board.py
python3 diagnostic_sources.py
sh early/build.sh --upstream
sh build.sh
python3 qemu_check.py --upstream --bios-dir /usr/share/seabios
~~~

首次运行从 GitHub 获取六个固定版本的源码包，核对 [版本与 SHA-256](diagnostic-sources.json) 后缓存至 out/upstream。缓存齐全后，diagnostic_sources.py 可离线重复运行。它仅在临时目录展开源码，使用上游的配置工具与 ADT 生成器，不获取 IPSW。若已有完整的本地源码，可使用 `python3 upstream_check.py --upstream /path/to/UniXNU --soc /path/to/UniXNU-sm8250-common` 代替第二步。此选项信任本地代码，需要准备四个组件的源码。

## 输入与边界

- [UniXNU](https://github.com/UniXNU/UniXNU/tree/bd69c18a676cbd106c6b0ec2ca0903cbbac884a1) 与 [SM8250 公共层](https://github.com/FFT-infra/UniXNU-sm8250-common/tree/a67a9bf33e44b29c275d13225633ec3475c38461) 通过 schema v2 解析设备。沿用已有的 ipados-17.7.11-21H461 配置，版本指向 XNU 10063.141.1。4 KiB 是本实验的页大小。配置中的 iPad 标识来自系统配置文件，不能用于推断三星设备身份。
- [诊断 defconfig](configs/c2q_diag_defconfig) 与架构、SoC、OS 配置合并。沿用架构默认的 ArmCpu、ArmDTPlatform、SoftwareAES、XnuPrelink 组件，避免本地列表覆盖上游依赖。status 解析出 62 个补丁条目，仅检查路径及顺序。
- 板级 DTS 保留诊断标记，不填入猜测的手机内存。脚本首先验证原始 DTB 会因缺少连续 DRAM 而被上游拒绝。随后仅在临时 DTS 加入 QEMU 的 512 MiB 内存窗口，结合 c2q 的八核与 GIC 描述生成 out/integration/mock.adt。该混合样本只用于数据传递验证。单核 QEMU 不访问描述中的三星寄存器。
- 主机独立解析 ADT，逐项比对八核亲和性、前四个 E 核和后四个 P 核、计数器频率、PSCI 方法及 GIC 窗口。后四个核心的 P 标签来自上游 CPU 类型分类，没有单独模拟 Prime 调度。GIC reg 先通过 arm-io 的 ranges 还原为物理地址。仅允许 intc 出现在 arm-io 下。
- 固定版本生成 20 个节点，共 13,680 字节。上游每次生成随机种子，比较结构及关键字段即可。不要提交生成的二进制或日志。

## 运行时证据

独立的 upstream.bin 将三页测试窗口扩为七页，后四页只读，存放上游 ADT。测试程序在 EL1 从 x0 读取启动参数，以虚拟地址 0x100003000 访问 ADT，逐节点检查边界、节点总数和八个 cluster-type 的顺序。成功时返回 0xad7 并写回数据标记。检查 out/upstream-512.log 中的 UNIXNU ADT OK、MACHO RETURN OK 和 VIRT END。基础实验仍使用 [108 字节最小树](HANDOFF.md)。

这项结果无法确认真机的连续内存窗口、动态保留区、GOP 状态、UEFI 启动入口或真实内核交接。board.toml 继续保留 example = true。
