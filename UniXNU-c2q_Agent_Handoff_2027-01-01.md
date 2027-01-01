# UniXNU-c2q 项目交接手册

**Samsung Galaxy Note20 Ultra 5G · SM-N9860 · CHC · Qualcomm SM8250**  
2027-01-01（上海时间）｜面向下一位接手的 AI Agent 与项目维护者 TT

| 项目 | 交接基线 |
| --- | --- |
| 仓库 | [colin4k/UniXNU-c2q](https://github.com/colin4k/UniXNU-c2q) |
| 基线 | [main 在交接时的完整目录](https://github.com/colin4k/UniXNU-c2q/tree/7c6de4e9453e735a58421a81741dec8d11212ac5) · `7c6de4e9453e735a58421a81741dec8d11212ac5` |
| 固件 | `N9860ZCSDHYD1`，Android 13，安全补丁 2025-03-01 |
| 公开验证 | [GitHub Actions 第 63 次运行](https://github.com/colin4k/UniXNU-c2q/actions/runs/53109705416) 成功。工作流范围见第 6 节 |
| 本次本地复测 | 192 项单元测试，186 通过、6 跳过、0 失败。已有构建产物上的 QEMU 检查 307/307 通过 |
| 当前阶段 | 板级静态取证、可复现的早期启动实验、XNU 选定代码路径与多核并发验证 |
| 首要未决问题 | 如何在一个镜像中连续执行更长的 XNU 初始化链。如何取得并核对手机实际启动交接时的内存和设备信息 |

**快速定位**　接手摘要见第 1 节，真机与固件见第 2–3 节，技术边界及最近提交见第 4–5 节，复现见第 6–7 节，任务与可复制指令见第 8–10 节。附录 A–D 收录版本、区间、测试清单和固定链接。

## 1. 接手后先读这一页

**已经能在模拟器里执行部分真实 XNU 代码。尚未证明完整 XNU 内核能启动，尚未在这台手机上运行自制探针、内核或 iOS。没有可交付的手机刷机包。** 307 个场景分别测试不同入口、架构机制和异常条件，不能把各个镜像的终点顺次相加。

用户最初希望在 Android 设备运行 iOS。当前可操作的工程目标是研究 UniXNU 与 XNU 在 c2q 上的启动条件，逐步建立从板级证据、启动参数、内核早期执行到外设支持的验证链。先以可复现的最小内核进展衡量成果。即使未来进入内核调度，也仍需独立处理驱动、用户态、服务、图形栈和软件授权问题。配置里的 iPadOS 版本只指定上游配置来源。

**下一位 Agent 的默认首轮任务**建议先复现基线，解决产物混用风险，再做一个连续启动的小增量。并行梳理真机证据缺口。暂时拿不到新硬件数据时，模拟器方向仍可推进。没有必要为了增加测试总数继续堆叠同类调度用例。

### 1.1 进度与验收边界

| 工作流 | 已有成果 | 下一项可验收结果 |
| --- | --- | --- |
| 设备身份与固件 | 实机属性、AP 镜像摘要、版本与分区容量交叉核验 | 新固件单独建档，保留当前样本复现能力 |
| 板型 | 静态数据唯一选出 Kona v2.1 + REV07C 候选，已离线合并 | 由运行时设备树或独立板级记录确认实际选择与修订 |
| 内存 | 29 项固定区间、13 项动态请求，已有独立检查器 | 同一启动阶段的真实 RAM banks、保留区落点、交接对象范围与来源 |
| 显示与输入 | 已缩小面板候选，识别触控与笔的设备树节点 | 取得可信的交接显示缓冲描述及运行时面板标识 |
| 早期启动 | QEMU 上能验证 UEFI 探针、FDT、合成交接、页表、异常 | 标出同一镜像中最后一条真实执行的 XNU 指令及下一个真实调用 |
| XNU 代码 | 可应用补丁、构建选定对象，执行冷启动前缀及独立平台、时钟、内存、线程和 IPC 实验 | 在不重建中间状态的条件下延长同一条初始化路径 |
| SMP | 9 类镜像，108 种组合，覆盖并发调度、等待、跨核定时器和 CPU 热插拔 | 将近期轨迹问题和故障注入固化为可重复的回归测试 |
| 真机与系统 | 仅取得 Android 只读信息及用户提供的界面照片 | 先明确兼容的启动环境、可观察输出与可恢复性，再决定是否开展独立实验 |

### 1.2 约束与职责

- 本文的“已完成”只对应表内证据。第 9 节以后是建议的后续安排，尚未实施的改动均以任务形式描述。
- 用户已允许下载指定固件做离线解包分析。此前在三星下载警告页选择取消并重启。没有后续解锁记录，也没有授权执行厂商固件、清空数据或写入手机分区。
- 保持开发默认值 `example=true`。不把 `out/c2q.efi`、`*.dtb`、`out/virt/*`、合成 Mach-O 或 QEMU 地址直接用于手机。仓库尚未证明存在能加载该 EFI 应用、并能读到输出的手机启动环境。
- 需要运行时证据时，优先分析用户已有且已脱敏的材料。涉及新增设备操作、破坏性变更或对外公开私有文件时，单独说明影响与所需授权。无需收集 IMEI、序列号、账号、EFS 或个人数据。
- 这是手机 `c2q` 项目。平板 `SM-T970`、其他 UniXNU 板级移植和 Redmi `tornado` 的分区、面板、解锁状态与刷机流程均不可套用。Daybreak 已连接这一事实本身无法证明本提交已完成安全扫描。
- 本文以仓库根目录为相对路径基准。`out/` 是可重建或私有的本地目录，新的 Agent 不应假设它存在。仓库内 `HANDOFF.md` 专讲早期 Mach-O 交接实验。

## 2. 证据如何归类

每条关键结论都应记录来源、固件、启动阶段和验证环境。发生冲突时保留两组原始记录并解释差异，避免用低层级猜测覆盖实测数据。

| 证据 | 能回答的问题 | 不能据此推断 |
| --- | --- | --- |
| 用户提供的 Android 属性、系统服务与输入信息 | 设备型号、运行中的 Android 内核、驱动公开的能力 | 启动之前的物理内存图、UEFI 服务与 XNU 驱动可用性 |
| 出厂镜像与离线合并 FDT | 静态节点、候选覆盖层、地址约束、镜像间一致性 | 引导器最终选择、运行时改写、所有动态分配结果 |
| 构建、反汇编、主机单测、Unicorn | ABI、字段偏移、目标指令、指定初始状态下的函数行为 | 多核真实硬件上的时序、完整固件交接 |
| QEMU virt + TCG / EDK2 | 在该虚拟平台上真实执行到的代码、寄存器与异常、给定并发场景 | SM8250 电源管理、三星显示链、存储、电气与板级兼容性 |
| 尚待取得的手机启动交接记录 | 同一台设备、同一次启动的内存描述和实际交接环境 | 其他版本、其他启动阶段或其他设备自动等价 |

### 2.1 用户提供的实机基线

| 项目 | 记录及解释 |
| --- | --- |
| 身份 | `SM-N9860`，`c2q`，`kona`，`qcom`，`SM8250`。sales code、CSC、carrierid 均为 CHC |
| 软件 | `N9860ZCSDHYD1`，Android 13，Linux `4.19.113-964403`，aarch64 |
| 修订 | `ro.revision=10`，SoC revision `2.1`，platform_version `65536` 即 `0x10000`。后者不能当成 msm-id |
| 内存 | `MemTotal=10854448 kB`，Android `PAGE_SIZE=4096`。前者是操作系统统计值，无法给出 DRAM 起点、孔洞或尾地址 |
| 引导 | `sys.oem_unlock_allowed=1`、`ro.boot.flash.locked=1`、`verifiedbootstate=green`、`vbmeta.device_state=locked`、`warranty_bit=0`。KG 属性空值，状态未知 |
| 下载模式 | 界面显示长按音量增大可进入设备解锁模式，用户随后取消。此处记录的是上次观察，当前状态如有变化需重新取证 |
| 存储 | `1d84000.ufshc`、`soc/1d84000.ufshc`。Android 可见 boot、dtbo、recovery、super、vbmeta、vbmeta_samsung 等 |
| 显示 | 物理 1440×3088，系统覆盖 1080×2316，密度 420。SurfaceFlinger 摘录出现 48 与 60 Hz，GPU 为 Adreno 650，OpenGL ES 3.2 |
| 缓冲 | 一条 Android 图形缓冲记录显示宽 1440、行跨度 1472 像素、5888 字节且有压缩。不能从它构造线性 GOP 描述 |
| 触屏 | `sec_touchscreen`，10 个触点槽，X/Y 均为 0–4095。另有 `sec_touchpad`，须按设备名与 DIRECT 属性区分 |
| 笔 | `sec_e-pen`，X 0–7373、Y 0–15811、压力 0–4095、距离 0–255、两轴倾角 −63 至 63 |
| 读取限制 | `/proc/iomem`、`/proc/device-tree/{model,compatible}`、面板 lcd_type/window_type 读取被拒绝。tsp/chip_name 路径不存在。缺失值保留为未知 |

分区记录仅供离线核对文件尺寸。以下设备号来自用户这一台机器的 Android 快照。

| 名称 | 当时的块设备 | KiB |
| --- | --- | ---: |
| dtbo | sda22 | 10,240 |
| boot | sda23 | 69,632 |
| recovery | sda24 | 84,852 |
| super | sda29 | 9,730,048 |
| userdata | sda37 | 238,733,292 |
| vbmeta | sdd25 | 64 |

## 3. 从固件恢复板级信息

主要入口为 `HARDWARE.md`、`extract_ap.py`、`board_scan.py`、`boot_layout.py`、`verify_rev07c.py`。离线结果可直接读仓库 JSON，无需先取得 8.83 GB 原始固件。

### 3.1 镜像和覆盖层选择

1. 从目标 ZIP 的 AP 包取 boot、dtbo、recovery。核对 ZIP CRC、LZ4 解压、容量、结构、镜像摘要与重复内容。此链未验证厂商签名，检测到 AVB 页脚也不能证明签名有效。
2. boot、recovery 同为 Android header v2，封装页 4096 字节。两者内核与所附基础树一致。内核文件 53,231,628 字节，Image 声明 `image_size=72,134,656`、`text_offset=0x80000`。分析布局要区分文件占用和加载范围。recovery 内嵌的 3,095,161 字节 DTBO 与独立分区对应前缀一致。
3. boot 里有 Kona v2.1、v2、v1 和元数据四份 FDT。独立 DTBO 的第 0 条是版本信息，其他条目的 board-id 第二单元依次为 3、10、8、6、9、7。recovery 内 11 份 FDT 与上述组合逐字节相符。不要按文件排列顺序选板。
4. 以实机 SoC 修订和 revision 为约束，匹配 `qcom,msm-id=<0x164 0x20001>` 与 `qcom,board-id=<8 10>`，得到唯一候选 `SM-N9860_REV07C`。覆盖层的 187 个外部符号均可解析。经 libfdt 离线应用覆盖层，结果见 `rev07c-candidate.json`。实机引导器可能继续修改节点。
5. 把候选与显示模式、UFS 路径、输入设备交叉核对。最终确认仍需独立的运行时标识。遇到无匹配或多匹配应停止选板并保留候选差异。

### 3.2 已知板级资源及剩余风险

| 资源 | 静态候选与交叉证据 | 后续验证 |
| --- | --- | --- |
| CPU 与 PSCI | 8 个 reg，从 `0x000` 至 `0x700`，步长 `0x100`。PSCI 方法为 SMC | 实际 MPIDR、启动核、可用电源状态、离线后缓存与中断恢复 |
| GICv3 | Distributor `0x17a00000`，64 KiB。Redistributor `0x17a60000`，1 MiB | 每核亲和性映射、中断组与可访问性。禁止照抄 QEMU 的 MMIO |
| ARM 定时器 | 标称 19.2 MHz，PPI 索引 13、14、11、12，标志 `0xff08`。索引 11 对应 INTID 27 | 运行时频率、可用异常级与中断路由。62.5 MHz 是模拟对照 |
| UFS | `0x01d84000 + 0x3000`、`0x01d90000 + 0x8000`，第一段与 Android 启动设备一致 | 时钟、复位、PHY、IOMMU、供电及现有固件服务 |
| 触摸 | SE5 `0x994000`，地址 `0x48`，`sec,sec_ts`，GPIO 15。`st_fts@49` 禁用 | 总线别名、供电、引脚、实际中断属性和坐标变换 |
| S Pen | SE13 `0xa94000`，地址 `0x56`，`wacom,w90xx`，GPIO 59 | 实际控制器、协议、方向与压力曲线 |
| 显示 | `fragment@157` 中 `S6E3HAC_AMB687VX01` 的 1440×3088 与实机相符。另一候选 `S6E3HAB_AMB687TZ01` 为 1440×3200，树中也有 `PBA_BOOTING_FHD` | 运行面板 ID、实际启用的模式、物理缓冲与像素格式。分辨率只能筛选 |


### 3.3 内存是进入手机实验前的首要数据缺口

原始树与离线合并结果的 `/memory/reg` 均为全零占位。`MemTotal`、商品容量、启动图片地址和测试窗口均不能补齐它。缺少引导器改写后真实的 RAM banks，就无法确定哪里能容纳内核、页表、栈、ADT 和启动参数。

- `rev07c-reservations.json` 给出 29 条固定范围。按 `reg` 的实际起止值核对，节点名后缀可能与起点不同。`cont_splash_region` 占 `[0x9c000000,0x9e300000)` 共 35 MiB，只有保留范围，没有像素格式或线性可写证明。
- `rev07c-dynamic.json` 给出 13 项动态请求。相机池 1 GiB、32 MiB 对齐、窗口 `[0x180000000,0x200000000)`。其余请求逐项按 JSON 中的窗口与对齐检查。窗口是约束，真实分配地址仍为空缺。
- `no-map`、`reusable` 与实际归属分开记录。例子包括 128 KiB 邮箱和 216 MiB 受保护显示池。不能把可复用标记当作启动时可随意分配的许可。附录 B 列出每一项。
- 固定区间、动态请求、EFI 内存类型、运行时 FDT、载荷自身占用和有效期要分层管理。不同启动阶段的同名区域未必同时存在。若引入新的加载方案，须说明每项何时由谁持有、何时释放、由哪份证据确认。

### 3.4 两个检查器的实际合同

~~~bash
# 只在已具备完整、同一启动阶段的输入时运行
python3 check_map.py "$CONSOLE_LOG"
python3 check_map.py "$CONSOLE_LOG" --handoff
python3 check_placements.py "$PLACEMENTS_JSON"
~~~

| 工具 | 输入与判断 | 结果解释 |
| --- | --- | --- |
| `check_map.py` | 只接受一个 `MAP v1` 块，按 count、stride、MEM、END 核对范围、页对齐、描述符重叠及汇总。将非运行时类型 7 与静态保留区求交 | 冲突退出 2。无法解析会报错。零冲突仍有 unresolved |
| `--handoff` | 追加 `BANK` 起点和长度、`FDT END`、GOP 信息或 `GOP unavailable`。检查 RAM 覆盖、显示几何、类型 0/11 覆盖和区间 | 无 GOP 时 framebuffer 可为 null。另查 framebuffer.overlaps 和 inside_ram，不能只看程序退出码 |
| `check_placements.py` | JSON 中 `banks` 为区间数组，`placements` 为动态节点名到区间的映射。所有区间均用整数形式的字节起点和排他终点 | 缺项退出 2。未知节点、重叠、越界、长度或对齐错误应报错。即使全部符合也保留 `boot_validated=false` |

特别注意日志的 `BANK` 第二列为长度，输入 JSON 的第二个数为终点。`MEM` 与 `BANK` 的地址字段按十六进制读，JSON 数值按十进制整数写。后续工具应防止把长度当终点、把 KiB 当字节、把起止范围改成闭区间。没有真实值时使用单测已有的合成夹具，不提交仿造的手机内存图。

## 4. 软件方案与已验证执行边界

### 4.1 从仓库入口理解各层

| 层 | 核心文件 | 输入、输出与边界 |
| --- | --- | --- |
| 板级与配置 | `board.toml`、`configs/c2q_diag_defconfig`、`dts/c2q.dts`、`build_board.py` | schema 2，SM8250 公共 DTSI 与 c2q 诊断片段生成 `out/c2q-diagnostic.dtb`。未填实际 RAM，I²C 与 UFS 禁用 |
| 固件环境观察 | `probe.zig`、`build.sh`、`test_efi_runtime.py` | 生成 ARM64 PE 格式 `out/c2q.efi`。依赖现有 UEFI Boot Services 和 ConOut，只读输出后返回。该应用不加载诊断 DTB |
| 早期入口 | `early/entry.S`、`early/virt.c`、`early/fdt.c`、`early/build.sh` | 从 x0 取平台 FDT，限制大小、结构、地址单元和区间。PL011 串口属于 QEMU virt 环境 |
| 载荷与地址转换 | `early/macho.c`、`early/pack_fixture.py`、`early/payload.S`、`early/handoff.c`、`early/mmu.c` | 自建可信 Mach-O 样本、EL1 页表、权限检查、异常与返回值验证 |
| 上游与 ABI | `diagnostic_sources.py`、`upstream_check.py`、`adt_check.py`、`xnu_objects.py`、`xnu_entry.py`、`xnu_bootstrap.py` | 固定源码、补丁、生成 ADT、对象与结构偏移、Unicorn 验证 |
| 冷启动与平台 | `xnu_cold.py`、`xnu_platform.py`、`xnu_identify.py` | 构建不同入口的 EL1 诊断镜像，检查 MMU 开启、高地址执行、静态重定位、平台初始化子路径和异常 |
| 内存、线程与通信 | `xnu_context.py`、`xnu_pmap.py`、`xnu_task.py`、`xnu_ipc.py`、`trace_ipc.py` | 抽取所需代码段，构造页池、任务、线程、端口等前置状态，检查返回值、寄存器、队列、引用与定时事件 |
| 定时与并发 | `xnu_timer.py`、`xnu_queue.py`、`xnu_smp.py`、`xnu_*.py` 对应场景及 `early/` 下 C 与头文件 | 组合测试端初始化、真实 XNU 函数及受控的中断、锁、调度适配。主机检查串口和可选执行轨迹 |

`board.toml` 指定 `ipados-17.7.11-21H461` 配置与 4096 字节页。诊断配置启用 ARM DT 平台、ArmCpu 与架构定时器，禁用 16K 页、ARMVIRT 平台选项、原生 UFS、原生 Adreno 和 SHENG PMGR。板级配置、交叉编译用的头文件配置、QEMU 虚拟机类型是三个不同层次。不要把一个层次的名称解释成另一个层次的硬件事实。

### 4.2 诊断路径与合成交接

- EFI 探针用固定 64 KiB 缓冲调用一次 GetMemoryMap，使用固件给出的 descriptor stride 和 EFI 4 KiB 页。缓冲不足时报告需求值。缺少 GOP 也保留已有内存日志。控制台若滚屏或截断，检查器应拒绝不完整块。
- FDT 早期解析针对 v17 格式做边界检查，最大 8 MiB，诊断路径要求根地址与长度各两个单元。当前出厂 `/memory/reg` 占位应触发拒绝。EDK2 以 512 MiB ramfb 与 768 MiB 无显示环境验证两条输出路径。
- Mach-O 样本为自编译 `MH_EXECUTE`，含两个 `LC_SEGMENT_64` 和 `LC_UNIXTHREAD`，入口 `0x100000200`。按 AAPCS64 传参。正常样本写入 `0x8250` 并返回 `0xc2`，把 108 字节模拟 ADT 缩至 107 时应返回 `0xbad`。
- 页表测试同时验证正常映射、跨界、只读、禁止执行、空洞、EL1 异常与 6144 MiB 高内存场景。ARM64 早期代码保留严格对齐和通用寄存器选项，避免隐式引入当前阶段尚未准备的访存或 SIMD 状态。
- 上游实验使用 1152 字节 boot_args，通过 x0 交给测试载荷。已有样本含 20 个节点、13,680 字节 ADT，并注入专用于 512 MiB QEMU 的内存描述。这个 ADT 与板级 Linux FDT 的结构和用途不同，也不能当成真机交接快照。

### 4.3 XNU 源码、补丁和页表

1. `diagnostic-sources.json` 固定 6 组上游依赖，`xnu-source.json` 固定 Apple XNU `10063.141.1`。附录 A 含版本与压缩包 SHA-256。归档摘要核对后再解包，不在缓存中手工修补源码。
2. 63 个补丁按 arch、SoC、device、OS 顺序应用。设备层 `patches/xnu/before-os.series` 包含 c2q 页表容量调整，并在 OS 组之前引入 `sheng-platform-power.patch` 所需上下文。否则后续 `zzz-boot-progress.patch` 可能在 `bsd/kern/bsd_init.c` 失败。PMGR 配置保持关闭。
3. `xnu_entry.py` 使用 DEVELOPMENT、ARM64、BCM2837、iPhoneOS 的生成配置来满足诊断编译需求。通过 genassym 从目标汇编提取 138 个常量，检查 boot_args 字段和 C/汇编布局。现有流程覆盖 12 个 ARM64 汇编目标及选定 C 文件。BCM2837 不代表 c2q 的 SoC。
4. Unicorn 单独执行 5 个函数和启动汇编片段，核对指令、页表写入和进入 common_start 前的状态。QEMU 另外验证 MMU 切换，两者要分别记录。
5. 4 KiB 诊断配置的 bootstrap 容量从 16 页扩到 28 页，即 112 KiB，按 `2 + 13 × 2` 预留。测试涵盖 512 MiB、6/8/12 GiB 与非整齐边界场景，14 GiB 超界应受保护地失败。这里的上限由测试映射和页表预算决定，无法反推手机 RAM 布局。

### 4.4 当前最关键的代码分界

| 实验 | 实际到达的位置 | 接管点与依赖 |
| --- | --- | --- |
| `cold` | 执行 XNU `common_start`，启用 MMU，经高位虚拟地址进入 `_arm_init`。前 10 条指令建立 192 字节栈帧并保存参数，第 11 条 BL 调用 `arm_set_kernel_tbi` | 该配置下目标函数只有 `ret`。返回后测试代码接管。未跑完 arm_init |
| `coldfault` | 受控缺映射，捕获预期数据异常 `ESR=0x96000006` | 负例只有按预期异常才算通过 |
| `platform`、`platformempty` | 复用启动路径，进一步验证非零 slide、静态指针重定位、启动参数复制、`cpu_data_init`、`PE_init_platform`、`SecureDTInit` 相关路径 | 选择性链接与测试端提供的对象和环境。检查正常与空输入，须追踪每个外部替代函数 |
| `identify` 组 | 在受控设备树上调用 `pe_identify_machine`，覆盖时钟缺失、32/64 位、零值、范围及字段宽度 | 使用模拟属性。不能据此填写 c2q 的所有时钟参数 |
| timer、queue、context、SMP | 真实被测函数在独立测试镜像中配合中断入口、虚拟设备与初始化夹具运行 | 没有证明从真实内核入口自然执行到了调度器、进程或 Mach 服务 |

给下一位开发者的具体问题是，`arm_set_kernel_tbi` 返回后，原始 `arm_init.o` 在当前编译选项下的下一段基本块读写哪些符号，哪些属于真实全局数据，哪些需要平台环境，是否能在同一地址空间继续运行。优先用本次构建的反汇编和 relocation 回答。旧日志中的绝对地址不能当成跨构建的断点。


## 5. 多核与最近两次提交

### 5.1 307 个场景如何计数

| 类别 | 组合 | 通过数 |
| --- | --- | ---: |
| 多核 | 9 类 × 2/4/8 核 × HVC/SMC × 19.2/62.5 MHz | 108 |
| 单核 context | 83 类 × 2 频率，逐项索引见附录 C | 166 |
| 队列 | `irqqueue`、`irqcancel`、`irqrun` × 2 频率 | 6 |
| 定时中断 | `irq`、`irqhold` × 2 频率 | 4 |
| 时钟识别 | `missinghz`、`clock32`、`clock64`、`zerobus`、`widebus`、`badwidth` | 6 |
| 平台与冷启动 | `platform`、`platformempty`、`cold`、`coldfault` | 4 |
| XNU 与上游交接 | `xnu`、`upstream` | 2 |
| 早期与 EFI | EL1 trap、split、badargs、high、ro、gap、xn、两种 RAM 的 virt、ramfb、headless | 11 |
| **合计** | 同一轮 `qemu_check.py` 的成功记录 | **307** |

这些数字按场景组合统计，包含预期拒绝和预期异常。单元测试、完整指令轨迹复核、重复压力运行另计，不能再加到 307 中。未来扩充矩阵时同时更新预期集合和统计方法，避免重复日志掩盖漏跑。

### 5.2 九类多核实验

公共环境为 QEMU virt、Cortex-A72 模型、多线程 TCG、GICv3、SGI 0 和虚拟定时器 PPI 27。测试端负责平台初始化和可控同步。每一类有 12 种组合。SMC 和 19.2 MHz 更接近现有板级描述，CPU 模型和外设仍是虚拟平台。

| 镜像前缀 | 阅读入口 | 核心验收条件 |
| --- | --- | --- |
| `smp` | `SMP.md` | PSCI 上下电、核间中断、每核两条栈的 XNU 上下文切换和寄存器保存 |
| `migrate` | `MIGRATION.md` | MPSC 入队、目标核本地运行队列、批量 SGI 唤醒、线程迁移后沿用自身栈 |
| `parallel` | `PARALLEL.md` | 并行运行和核间抢占，核对任务归属、现场与执行次序 |
| `timeslice` | `TIMESLICE.md` | 定时器触发抢占、队列再平衡、保存现场后 ERET 返回 |
| `stream` | `STREAM.md` | 启动后各核独立推进，持续调度、空闲唤醒、任务窃取与到期处理 |
| `smpwait` | `SMP-WAIT.md` | 共享 FIFO 等待，跨核事件与本核超时竞争，每次等待只允许一个有效结果 |
| `interlock` | `INTERLOCK.md` | 独立线程锁与 WaitQ 锁，按 TH_RUN 状态检查切出前后唤醒、重试及单次入队 |
| `rearm` | `REARM.md`、`TIMER-QUEUE.md` | 迁移后重新登记、迟到回调、远端取消、异步出队、替代条目归属与执行次数 |
| `hotplug` | `HOTPLUG.md` | 辅助核逐核与批量下线、定时器移交、重新上线、并发修改与最终清空 |

### 5.3 最近的增量与需要保护的行为

- [99a1853](https://github.com/colin4k/UniXNU-c2q/commit/99a1853ae350607b2d0bf21d9a5bd93e502b3410) 增加移交方先取得锁时的下线竞争路径，重点是旧回调执行中、源队列摘除后、目标队列插入前后的取消与替换。
- [7c6de4e](https://github.com/colin4k/UniXNU-c2q/commit/7c6de4e9453e735a58421a81741dec8d11212ac5) 修正 QEMU 轨迹判读，将有直接证据的“尝试进入但在执行前停止”的翻译块从执行事件中排除。

检查 `early/hotplug.c`、`early/hotplug.h`、`early/rearm_timer.h`、`xnu_queue.py` 中的 `hotplug_unit`、`xnu_hotplug.py`、`xnu_smp.py` 和 `test_hotplug.py`。当前串口协议标识为 `0x43325148504c0004`。修改记录格式时同步更新生产端、解析器、正反例及文档，确认旧格式会被明确拒绝或按版本处理。

**CPU 热插拔时序**

1. CPU 0 保持在线。每个辅助核前两轮逐核下线，后两轮批量下线。期限分别为已到期、下线后 10 ms、已到期、整批开始后 20 ms。每轮重启后设置 1 ms 本地定时器并恰好回调一次。
2. 本地特有条目先取消。`ml_cpu_down` 清除运行状态，`timer_queue_shutdown` 把普通条目移交给 CPU 0。逐核检查队列指针、链表、优先队列、锁、期限、参数与执行核心。PSCI OFF 观察时间不能等同于实际断电时刻。
3. 逐核阶段在 CPU 1 增设一个可区分四版参数的条目。第 1 版已进入回调，取消返回假。新登记第 2 版、提前替换为第 3 版。CPU 1 先持条目锁移交，CPU 0 必须经历真实争锁再编辑。第一轮取消第 3 版，只有第 1 版执行。第二轮换成第 4 版，第 1 与第 4 版各一次。
4. 批量阶段多个 SGI 可共享一个挂起位。要分别核对取票、插入顺序以及到期派发顺序，不能要求所有同期限回调与写入顺序相同。检查所有辅助核完成 OFF 后再批量重启。
5. 最终下线不重启。CPU 0 先拿取消目标的条目锁，CPU 1 走异步出队。另有所有辅助核在 CPU 0 扫描回调期间写入的普通定时器。八核预期回调编码 `2468acedb97531`。最后一个可在原扫描、SGI 复扫或 PPI 复扫触发，但只能执行一次。收尾必须队列和锁状态干净，辅助核全部 OFF。

**计数自检**　令 N 为辅助核数量。单次启动有 4N 次重启、4N 次重启后本地回调、10N 个常规移交回调，其中 2N 在最后下线发生。八核分别为 28、28、70、14。额外竞争对象单独统计，不能重复并入普通移交计数。

### 5.4 压力记录和轨迹误判

此前本地一轮 `out/odoc2.log` 汇总如下。它是历史实验记录，原始文件未随仓库交付。本次交接单独复跑的是第 5.1 节矩阵和单测。可用 `HOTPLUG.md` 所附循环重新做 120 次压力验证。

| 历史观察 | 数值 |
| --- | ---: |
| 热插拔启动，12 种组合每种 10 次 | 120 |
| PSCI 重启 / 本地回调 | 1,760 / 1,760 |
| 常规移交 / 其中最终下线 | 4,400 / 880 |
| 批量轮次 / 等待者累计 | 240 / 640 |
| 扫描中写入核心累计 / 远端取消 | 440 / 120 |
| 旧回调运行中取消未命中 / 移交方先持锁竞争 | 240 / 240 |
| 移交后成功取消 / 第 4 版触发 | 120 / 120 |
| 最后一个在原扫描 / SGI / PPI 执行 | 59 / 21 / 40 |

最后一行只描述一次时序分布，三者之和应为 120。部分 HVC 场景人为延迟以覆盖分支，两种调用方式之间不能据此做性能排名。历史中临时故障注入的 16 个变异与 2 个对照不应计为永久测试覆盖，后续需把关键变异落实为可提交的最小夹具。

**遇到重复回调轨迹时的判定方法**

- QEMU 可在真正进入翻译块之前写出 `Trace`。只有下一行紧邻 `Stopped execution of TB chain before`，且宿主块地址与来宾 PC 都相符，当前实现才丢弃这次尝试。停止标记没有 CPU ID。
- 若夹有其他事件、地址不匹配或没有停止标记，保留原记录。禁止对相邻同名事件全局去重，也不能跨 CPU 猜测关联。处理器确实重试或重复回调必须可见。
- `HOTPLUG.md` 记载一份捕获日志修正后为 811 个事件。去掉停止标记或改动地址仍应拒绝重复回调。更早一次双核异常缺失原始轨迹，原因未定，不能追溯性宣告已修复。
- 复现异常后先备份配置、ELF、串口、原始 trace、失败目录和 QEMU 版本。相同参数再次执行可能覆盖日志。先分清来宾状态错误、事件顺序错误、记录器行为和主机解析器错误，再决定修复位置。

## 6. 新环境复现手册

### 6.1 选择工作目录与版本

维护者使用 Apple 芯片 Mac，轻量板级检查可用 macOS。完整复现优先选择 Linux x86_64、Python 3.12，与 `.github/workflows/check.yml` 一致。本次本地回归环境为 Python 3.12.16、QEMU 10.0.13。QEMU 版本会影响日志格式。记录工具版本比依赖旧会话的绝对路径更可靠。

~~~bash
# 新目录首次检出。已有仓库时先查看工作树，避免覆盖他人修改
git clone https://github.com/colin4k/UniXNU-c2q.git
cd UniXNU-c2q
BASE=7c6de4e9453e735a58421a81741dec8d11212ac5
git status --short --branch
git log -3 --oneline
git rev-parse HEAD
git diff --stat "$BASE" HEAD
~~~

若主分支已有后续提交，先比较差异。精确复现旧版时可用 `git worktree add --detach ../c2q-baseline "$BASE"` 在独立目录操作，后续开发回到经核对的最新分支。只有源码快照而无 `.git` 时，先从 GitHub 核对 SHA 与文件内容。不要把环境内的缓存和旧产物初始化为新仓库。

### 6.2 完整构建和回归

以下针对已提供 Python 3.12 的 Ubuntu 环境，使用 Bash。首次运行需要访问固定源码与公共 DTSI，标准模拟器验证无需手机、厂商固件或 IPSW。开始前查看磁盘余量，避免保留大量重复的完整轨迹。

~~~bash
set -euo pipefail
df -h .
sudo apt-get update
sudo apt-get install -y git build-essential python3.12-venv bison flex m4 tcsh \
  unifdef device-tree-compiler qemu-system-arm qemu-efi-aarch64 seabios
python3.12 -m venv .venv
source .venv/bin/activate
python3 -m pip install ziglang==0.13.0 unicorn==2.1.4 pefile==2024.8.26
mkdir -p out/repro
python3 --version
qemu-system-aarch64 --version
dtc --version
python3 -m ziglang version
python3 build_board.py
python3 diagnostic_sources.py --entry
python3 xnu_cold.py --platform --identify --timer --queue --context
sh early/build.sh --xnu
sh build.sh 2>&1 | tee out/repro/build-and-tests.log
python3 qemu_check.py --xnu --cold --platform --identify --timer --queue \
  --context --bios-dir /usr/share/seabios 2>&1 | tee out/repro/qemu.log
grep -c ' OK' out/repro/qemu.log
~~~

- `sh build.sh` 生成 EFI 并调用 `python3 -m unittest -v`。单独执行它时某些依赖产物的测试可能跳过。不要省略前面的构建再比较测试总数。
- `qemu_check.py` 默认读取 `/usr/share/qemu-efi-aarch64/QEMU_EFI.fd`。发行版布局不同可设 `QEMU_EFI` 或传 `--efi`。`--bios-dir` 指向当前安装的 BIOS 资源目录。路径与 RAM 选项优先参照 `EARLY.md`。
- CI 上传 `out/c2q.efi` 和 `out/c2q-diagnostic.dtb` 两项离线诊断产物。通过 CI 不代表自动完成私有固件复测、全部指令轨迹、重复压力验证或手机测试。
- macOS 只做轻量验证时可按 `DIAGNOSTICS.md` 安装 dtc 和 Python 3.12，创建相同 venv，再运行 `python3 build_board.py` 与 `sh build.sh`。报告跳过项。公共 DTSI 的禁用 USB 节点可能触发重复地址警告，检查其路径和状态，不要全局压制新警告。

### 6.3 单独复核执行轨迹

~~~bash
# 前提为完整 context 构建已通过
set -o pipefail
python3 xnu_smp.py --trace 2>&1 | tee out/repro/smp-trace.log
python3 trace_ipc.py 2>&1 | tee out/repro/ipc-trace.log

# 聚焦八核 SMC 19.2 MHz 的热插拔路径
python3 -c "from xnu_smp import boot; boot(8, 'smc', 19200000, trace=True, hotplug=True)"
python3 -m unittest -v test_hotplug test_xnu_smp test_rearm test_interlock
~~~

若只重建 SMP，先准备 `build_board.py` 和 `diagnostic_sources.py --entry`，再参照 `SMP.md` 执行 `python3 xnu_smp.py --build --trace`。新的空目录务必先对齐完整基线。局部通过只能说明这一组通过。

### 6.4 什么情况下基线不成立

| 现象 | 先查什么 | 建议处理 |
| --- | --- | --- |
| 源码下载被阻断 | `out/upstream/` 七个 tgz 是否与清单同摘要，DTSI 版本是否正确 | 在可访问的环境取得相同归档，校验后按附录 A 的文件名缓存。`python3 build_board.py --dtsi "$DTSI"` 可指定本地公共文件 |
| 补丁应用顺序异常 | 固定提交、`before-os.series`、失败 patch 与上下文 | 在独立干净目录复现。记录第一个失败，不跳过补丁 |
| 新 ADT 和旧镜像摘要不匹配 | 是否只运行了 `diagnostic_sources.py`，然后沿用旧 `cold` 或 `upstream` | 上游生成数据可能变化。重新执行依赖它的冷启动构建与 early 构建，再跑完整检查。保留校验 |
| 单测通过但跳过很多 | `out/xnu-objects`、`out/virt`、EFI 和私有输入是否齐全 | 按第 6.2 节重建，逐项分类解释 skipped |
| QEMU 停在早期 | EDK2、BIOS、GICv3、CPU 型号、TCG、串口与镜像类型 | 先核对单核 virt 和 cold，再切换单一参数定位 |
| SMP 偶发超时 | 首个异常核、串口 bad 标记、失败目录、抢占与主机资源 | 保全证据后同配置复测。区分等待超时和实际不变量错误 |
| 没有固件、没有真机 | 是否只影响私有输入和运行时证据 | 保留缺口标签，继续 QEMU 及解析器工作，避免将缺失字段写为零 |


## 7. 私有固件复测与证据补齐

本次交接没有重新取得或运行原始固件。下列测试在本次环境因缺少私有输入而跳过。仅在原始样本可用且仍符合用户授权范围时执行本节。固定版本摘要见附录 A。

| 测试 | 最少输入 | 检查内容 |
| --- | --- | --- |
| `test_board_scan.TestBoardScan.test_firmware` | `out/fw/images.zip` | 三个镜像的静态扫描结果与基准 JSON 一致 |
| `test_early.BootLayout.test_stock_sections` | 解压后的 boot、recovery、dtbo | 原始布局、区段与重复内容 |
| `test_early.Early.test_real_placeholder` | `out/fw/boot.img` | 真实样本的内存占位处理 |
| `test_rev07c.TestRev.test_selection` | boot、dtbo | 板级组合筛选 |
| `test_rev07c.TestRev.test_unknown` | boot、dtbo | 不存在的 revision 必须被拒绝 |
| `test_rev07c.TestRev.test_merge` | boot、dtbo、`LIBFDT` | 合并结果与当前候选基准相符 |

### 7.1 准备离线输入

需要原始固件 ZIP 或已提取的小 ZIP 二者之一。建议在独立私有目录准备。不要把用户 Google Drive 的共享链接、下载凭证、固件、原始日志或导出的镜像提交到仓库。

~~~bash
# 沿用第 6 节的 Python 虚拟环境，在仓库根目录运行
set -euo pipefail
python3 -m pip install lz4==4.4.5
mkdir -p out/fw out/repro

# 仅在手上是原始固件且目标不存在时执行。FACTORY_ZIP 指向用户的原始 ZIP
python3 extract_ap.py "$FACTORY_ZIP" out/fw/images.zip
~~~

如果只有已提取的 `images.zip`，将它放到上述位置并跳过 extract_ap。提取器会拒绝覆盖已有文件，且要求唯一符合 `AP_N9860ZCSDHYD1` 的 tar 或 tar.md5。版本不符时单独建档，不修改旧版期望值来取得通过。

~~~bash
python3 board_scan.py out/fw/images.zip > out/repro/report.json
diff -u N9860ZCSDHYD1.json out/repro/report.json
~~~

在前一步完全一致后，可以用下面的片段准备三个未压缩文件。只处理根目录三个已知成员，按解压后大小和 SHA-256 复核，已存在但内容不同则停止。此片段为交接便利提供，未在本轮用私有固件重跑。

~~~bash
python3 - <<'PY'
from pathlib import Path
from hashlib import sha256
from zipfile import ZipFile
import json
import lz4.frame

fw = Path("out/fw")
ref = json.loads(Path("N9860ZCSDHYD1.json").read_text())
with ZipFile(fw / "images.zip") as z:
    for part in ("boot", "dtbo", "recovery"):
        name = part + ".img"
        entries = [e for e in z.infolist() if e.filename in (name, name + ".lz4")]
        if len(entries) != 1:
            raise ValueError(name)
        e = entries[0]
        raw = z.read(e)
        if e.filename.endswith(".lz4"):
            dec = lz4.frame.LZ4FrameDecompressor()
            raw = dec.decompress(raw, max_length=ref[part]["size"] + 1)
            if not dec.eof or dec.unused_data:
                raise ValueError(e.filename)
        if len(raw) != ref[part]["size"] or sha256(raw).hexdigest() != ref[part]["sha256"]:
            raise ValueError("Image mismatch " + name)
        path = fw / name
        if path.exists():
            if path.read_bytes() != raw:
                raise FileExistsError(path)
        else:
            with path.open("xb") as f:
                f.write(raw)
        print(name, len(raw), "verified")
PY
~~~

### 7.2 生成与比较静态证据

Linux 选择实际安装的 libfdt 动态库，常见 x86_64 路径如下。macOS 可用 Homebrew 的 dtc 所带版本。下列命令的 `LIBFDT` 同时供环境变量读取和显式参数使用。

~~~bash
export LIBFDT=/usr/lib/x86_64-linux-gnu/libfdt.so.1
# macOS 改用下一行
# export LIBFDT="$(brew --prefix dtc)/lib/libfdt.dylib"
test -r "$LIBFDT"
python3 verify_rev07c.py out/fw --libfdt "$LIBFDT" > out/repro/rev07c-candidate.json
python3 reservations.py out/fw --libfdt "$LIBFDT" > out/repro/rev07c-reservations.json
python3 dynamic_regions.py out/fw > out/repro/rev07c-dynamic.json
python3 panel_modes.py out/fw > out/repro/panel-chc.json
python3 core_topology.py out/fw > out/repro/rev07c-core.json
python3 boot_layout.py out/fw > out/repro/boot-layout-chc.json
python3 - <<'PY'
import json
from pathlib import Path
for name in ("rev07c-candidate", "rev07c-reservations", "rev07c-dynamic",
             "panel-chc", "rev07c-core", "boot-layout-chc"):
    p = Path(name + ".json")
    if json.loads(p.read_text()) != json.loads((Path("out/repro") / p).read_text()):
        raise SystemExit("Mismatch " + name)
    print(name, "OK")
PY
python3 -m unittest -v test_board_scan test_early test_rev07c
python3 -m unittest -v
~~~

六项先前跳过的测试应实际执行。若仍有跳过，逐项查看装饰器、文件路径及环境变量。对 JSON 差异先定位路径、摘要、工具版本与输入版本，不直接覆盖仓库中的基准文件。

### 7.3 后续真机只读数据需求

`survey.sh` 内有型号和代号检查，可在用户同意、已连接正确设备时读取指定属性、输入设备路径与 ID、屏幕信息和逻辑/物理块大小。多设备环境先在本地指定目标，分享时删除任何唯一标识。权限不足保留 unavailable 结果。已有的 Android 读数足够推进当前模拟器任务。

下一批真正有价值的材料按优先级排列如下。

1. 已有的、能判明取样阶段的运行时 FDT 或等效导出，重点为 `/memory`、`/reserved-memory`、根部身份、启用节点与修订信息。如只能取得 Linux 运行时视图，应标注它与固件交接的时间差。
2. 若日后确认存在兼容的 UEFI 观察环境，再考虑同次启动的完整 MAP、MEM、END、BANK、FDT END、GOP 输出。仅有 Android 的 `/proc/iomem` 也不能替代这组证据。
3. 对 13 项动态请求逐一记录实际落点或为何不适用，附来源、阶段、地址单位、所属 bank、释放时机。缺失的请求不自动视为空闲。若某项由 Linux 后分配，需说明替代启动方案是否也需要它。
4. 面板的运行时标识、缓冲起点和大小、行跨度、像素格式、压缩/平铺属性。输入设备则补充总线路径与控制器 ID。先做记录一致性检查，再讨论驱动。
5. 可用的观测通道、当前启动环境支持的装载格式、异常级与调用约定，以及失败后可恢复方式。这些条件未确认前，设备侧只保留方案与数据需求。

## 8. 下一位 Agent 的阅读顺序和工作方法

### 8.1 按目标找文件

| 想回答的问题 | 先读 | 再定位 |
| --- | --- | --- |
| 项目为何分成这么多镜像 | `README.md`、`XNU.md` | `qemu_check.py` 的选项、镜像组合和判断条件 |
| 板型和内存可信度如何 | `HARDWARE.md`、`DIAGNOSTICS.md` | `verify_rev07c.py`、`check_map.py`、`check_placements.py` 及对应 JSON |
| 早期加载器实际传了什么 | `EARLY.md`、`HANDOFF.md`、`UPSTREAM.md` | `early/`、`adt_check.py`、`upstream_check.py` |
| 如何延长 XNU 启动路径 | `XNU.md` 的冷启动和平台章节 | `xnu_entry.py`、`xnu_cold.py`、`xnu_platform.py`、`out/xnu-objects/arm_init.o`、`out/virt/cold_source.S` |
| 单核 IPC 和调度断言在哪里 | `XNU.md` 相应表格 | `xnu_context.py`、`xnu_task.py`、`xnu_ipc.py`、`trace_ipc.py` |
| 最近两次变更会影响什么 | `HOTPLUG.md`、`TIMER-QUEUE.md`、`REARM.md` | `xnu_smp.trace_events`、`xnu_hotplug.py`、`test_hotplug.py` 和来宾端代码 |
| 如何验证结论进入共享基线 | `.github/workflows/check.yml` | 对比目标提交、实际 CI 运行、私有测试跳过与轨迹证据 |

### 8.2 每次接手的最短闭环

1. 核对仓库、分支、HEAD 与工作区已有改动，查看适用的仓库指令。不要替用户清理未提交文件。
2. 建立独立运行目录，保存主机、依赖、构建参数和提交信息。先建立能重复的旧基线再改代码。
3. 用一句话写明本轮要证明的行为、目前证据不足之处及能推翻它的负例。先观察失败，再做最小实现。
4. 同步检查来宾端产生的状态、主机解析条件和负例。对代码提取类改动另外核查链接符号、重定位与实际执行 PC，防止测试代码自己生成了期望结果。
5. 局部测试后重跑受影响矩阵。修改公共启动、共用头文件或检查器时做完整回归。记录频率、核心数、PSCI 方式、日志与第一次失败。没有运行的部分明确列出。
6. 只有在用户要求提交时才按当次范围执行 Git 操作。提交前检查 `git diff --check`、`git diff --cached --stat` 与文件清单，排除私有固件、构建目录、下载凭据和未经脱敏日志。提交、推送、CI 成功分别报告。

## 9. 后续路线与任务卡

以下为建议优先级。**最值得优先交付的是可复核的连续执行证据**，真机数据收集可与其独立推进。下表的编号用于交接，不代表 GitHub 上已创建 issue。

| 顺序 | 任务 | 依赖 | 完成的判据 |
| --- | --- | --- | --- |
| P0-1 | 建立可复现基线和产物一致性检查 | 源码、工具链 | 干净构建可复现，同一批产物可定位。故意混用新旧 ADT 或旧对象时在启动前明确失败 |
| P0-2 | 梳理 `arm_init` 后继依赖 | P0-1 | 能逐符号说明当前执行边界、原始指令、替代实现与预期状态 |
| P0-3 | 建立真机证据清单与输入校验 | 独立，先用合成夹具 | 未知、冲突和阶段不一致均可见。私有输入缺失时仍可测试 |
| P1-1 | 延长同一 QEMU 镜像的连续启动 | P0-2 | 至少跨越一个新的真实基本块或外部调用，并用独立状态和故障注入证明 |
| P1-2 | 固化热插拔与轨迹负例 | 可独立开展 | 永久测试覆盖丢失、重复、错序、错误归属和不合法重试 |
| P1-3 | 多核亲和性与设备树适配 | 基线稳定 | 虚拟拓扑和候选手机拓扑被分开校验，错误映射会失败 |
| P2 | 从分段实验向持续内核最小配置收敛 | 连续启动路径、依赖清单 | 同一镜像初始化更多真实子系统，逐步缩减替代代码 |
| P3 | 评估硬件实验前提 | 真机证据、独立授权与恢复条件 | 输出可审计的可行性结论和剩余阻塞，不以解锁或写入作为验收 |
| P4 | 若条件成立，分阶段研究显示、输入、存储和用户态 | P2、P3 | 每项有独立的实测证据及回退条件，逐项标注未支持能力 |

### P0-1　首先避免混用构建结果

**动机**　历史上重生成 ADT 后，旧镜像嵌入的内容与当前检查器读取的文件不再匹配。校验失败有价值。单纯重新运行到成功会掩盖产物之间的依赖关系。

- 先检查 `diagnostic_sources.py`、`xnu_cold.py`、`early/build.sh`、`qemu_check.py` 已有校验，避免重复实现。对比同提交两次干净生成的结果，标出随机字段与应稳定字段。
- 建议在 `out/` 内生成构建清单，关联提交、工作区差异摘要、工具版本、上游归档、补丁序列、配置、ADT、关键对象、镜像和实际选项的摘要。对可能变化的字段记录本次真实值，跨构建比较稳定结构，不要求每次随机字节相同。
- 在运行前验证镜像关联的输入与当前清单一致。缺文件、旧文件、错 profile、错误 QEMU 配置分别报出具体依赖和最小重建命令。不可把实验主机绝对路径写入可共享基准。
- 负例至少包括替换 ADT、缺少目标 ELF、复用不同配置生成的对象和篡改输入摘要。阳性对照为未改产物重复运行，以及完整重建后恢复通过。
- 首个提交建议限于一致性检查、测试和文档。若已有机制覆盖上述行为，交付差异证明并直接推进 P0-2。

### P0-2 / P1-1　主线任务，延长真实初始化链

1. 在当前基线重新编译 `arm_init.o`，检查 `_arm_init` 附近原始反汇编、重定位表、链接后 `cold.elf` 与 `platform` 的映射。Linux 下可选择能识别 ARM64 Mach-O 和 ELF 的 LLVM 工具。保持原始对象与最终镜像分开分析。
2. 建立逐符号清单，列出原对象、调用点、重定位类型、真实实现、测试替代、读写全局、所需寄存器和副作用。对内联、条件编译、空函数和断言路径分别标注。不能用函数同名证明执行了真实实现。
3. 选择 `arm_set_kernel_tbi` 返回后的最短可执行区段。优先纳入实际代码和全局对象，缩小测试替代范围。无法实现的外设依赖使用显式失败或边界停点，避免统一返回成功。
4. 保留原 `cold`、`coldfault` 和独立 `platform` 作对照。建议增设独立场景，从同一 common_start、同一套页表和 boot_args 连续执行，不在两个阶段之间由主机重置寄存器或伪造完成状态。
5. 用至少两类互相独立的证据验证新阶段，例如新 PC 顺序加实际全局写入，或返回地址加页表访问结果。串口标记只作为辅助。注入缺失映射、错误重定位或错误参数后，必须在预定位置失败，且成功标记不能出现。
6. 交付一张更新的执行边界表。写清上一版终点、当前终点、真实经过的函数、仍由测试端提供的实现、最先阻塞的下一个依赖、正反例和完整回归结果。如果新阶段只是走过一个空函数，应按实际效果报告。

~~~bash
# 可选分析命令，需另装 LLVM 并使用本机对应的版本化命令名
llvm-objdump -dr out/xnu-objects/arm_init.o > out/repro/arm_init.dis
llvm-nm -u out/xnu-objects/arm_init.o > out/repro/arm_init.undefined
llvm-objdump -d out/virt/cold.elf > out/repro/cold.dis
grep -nE 'arm_init|arm_set_kernel_tbi|common_start' out/repro/*.dis
~~~

### P0-3　让真机证据进入可核对的流程

- 建议在现有两个检查器之上增加输入来源记录，至少含设备代号、固件、采集阶段、匿名运行编号、数据类型、单位、完整性和摘要。把“未采集”“不可读”“确认无此项”“确有此项但未定位”分开表示。
- 对齐静态保留区、运行时 FDT、EFI 描述符、动态落点、显示区、载荷占用的区间。遇到相同区间不同解释，输出双方来源与交集，不自动删除一方。
- 增加相邻无重叠、跨 bank、零长度、64 位溢出、误用长度、重复节点、半份 MAP、错固件、跨启动拼接、GOP 容量不足、无 GOP 等测试。覆盖已有用例前先检查 `test_placements.py` 与 `test_efi_runtime.py`。
- 真实输入不可得时，明确给出缺口清单和可运行的合成测试。保留 `addresses_confirmed=false` 和 `boot_validated=false` 的含义。运行时数据完整也需要另行评估能否装载和执行。

### P1-2 / P1-3　并发正确性与可移植性

- 先盘点 `test_hotplug.py` 已有的停止标记和顺序变异。将尚未覆盖的历史故障缩减为小型可读夹具，避免仓库依赖整份 QEMU trace 或 `out/` 中临时脚本。
- 重点验证不同 CPU 共用来宾 PC、非相邻停止标记、错误宿主地址、真实重复执行、丢失异步标记、旧参数触发、移交后双重入队、提前宣布 OFF 与未清空队列。含正对照与故意失败的反对照。
- 若继续并发研究，可在现有单编辑者模型后增加两个编辑者，分开设计取消先完成、替换先完成、回调已经进入三类时序。先写出每版允许回调次数、参数归属和持锁顺序，再写来宾，避免只验证某个偶然调度。
- 核对现有 QEMU 拓扑、MPIDR 与 `rev07c-core.json` 静态 reg 的差异。独立验证逻辑 CPU、PSCI 目标、GIC redistributor 和 SGI 目标的映射。增加重复亲和性、稀疏编号、缺失 redistributor 和跨簇路由负例。若模拟器不能表达目标拓扑，仅报告映射逻辑的测试结果。

### P2 至 P4　长期推进条件

| 阶段 | 建议推进顺序 | 停止或回退条件 |
| --- | --- | --- |
| 内核整合 | 收敛链接依赖，持续执行平台与时钟初始化，再评估 pmap、分配器、调度、IPC 的自然初始化顺序 | 测试端仍直接预置关键成功状态时，只能报告受控子路径通过 |
| 硬件预研 | 识别真实启动协议、可观测输出、异常级、内存来源、硬件身份和恢复路径 | 无法证明兼容或需未经授权的设备修改时，保持离线 |
| 显示 | 先确认已有显示服务和缓冲描述，后评估显示控制器与 DSI | 仅凭 splash 地址、Android stride、分辨率匹配均不足 |
| 输入 | 验证控制器、总线、供电、中断和只读输入事件，再做触摸与笔坐标映射 | 设备身份或引脚未核对时不直接操作寄存器 |
| 存储 | 优先研究可信启动环境已有的只读服务，再评估 UFS、PHY、IOMMU 与电源依赖 | 没有独立恢复能力或读写隔离时，不进行存储写入实验 |
| 用户态 | 独立评估可合法取得的运行时、最小用户程序、系统调用和图形服务 | XNU 片段、核心启动、用户态可用与完整 iOS 分别验收，不承诺可刷 iOS |

## 10. 可直接交给下一位 AI Agent 的任务说明

~~~text
请接手 colin4k/UniXNU-c2q。设备是 SM-N9860 / CHC / c2q / SM8250，
固件 N9860ZCSDHYD1。交接基线 7c6de4e9453e735a58421a81741dec8d11212ac5。
先核对当前 HEAD、仓库指令和用户未提交改动。若 HEAD 已更新，先比较差异，
沿用新进展，不覆盖别人工作。阅读 README.md、XNU.md、HOTPLUG.md、
HARDWARE.md、DIAGNOSTICS.md 和 .github/workflows/check.yml。

当前仅做离线开发和 QEMU 验证。原始厂商固件限授权的离线解包分析。
不操作手机、不解锁、不写分区、不上传私有镜像或完整原始日志。
保持 board.toml 的 example=true，不能猜测真实 RAM、GOP 和动态保留区。

先复现交接基线。原记录为 192 项单测中 186 通过、6 项依赖私有固件跳过，
QEMU 307 项通过。指令轨迹、压力循环与普通矩阵分开报告。
如环境缺少源码或工具，说明实际阻塞并推进其余可做的离线分析。

优先检查生成 ADT、已编译对象和旧镜像混用问题，补必要的一致性测试。
随后比较 arm_init.o 的原始反汇编、重定位与 cold/platform 的执行路径，
建立真实函数及测试替代函数清单。选择 arm_set_kernel_tbi 返回后的下一段，
让同一个 QEMU 镜像连续执行更多真实 XNU 指令，保留旧场景作对照。
同时用执行 PC 与独立状态变化验证，并加入会导致预期失败的负例。
不要把独立镜像的通过次数解释成完整内核、真机或 iOS 启动成功。

交付时报告当前 SHA、变更文件、精确命令、通过/失败/跳过项、真实执行终点、
依旧存在的替代实现、真机证据缺口和下一个最小可验收任务。
仅在用户明确要求时提交或推送，分别核实提交、远端和 CI。
~~~

### 每轮交付最少保留的信息

| 字段 | 应填写的内容 |
| --- | --- |
| 身份 | 仓库、分支、改动前后 SHA、工作树状态、输入与工具版本 |
| 假设 | 本轮要证明的行为、对照组、能推翻结论的负例 |
| 实现 | 修改文件、真实对象、替代函数、寄存器与数据结构、协议变化 |
| 执行 | 完整命令、镜像、核数、频率、PSCI、运行次数、首个失败位置 |
| 结果 | 单测、跳过原因、普通矩阵、轨迹、压力、固件和真机分别报告 |
| 证据 | 可共享的脱敏摘要、稳定文件路径、复现方法、仍属私有的材料 |
| 结论 | 最后真实执行位置、未知事项、下一项任务与验收条件 |

## 附录 A　可复现输入与摘要

### A.1 上游依赖

归档放在 `out/upstream/`。本次逐个核对本地 7 份 tgz，全部与清单一致。每个项目链接固定到清单中的提交。摘要针对原始归档字节，重新打包后不能沿用。

**[UniXNU/UniXNU](https://github.com/UniXNU/UniXNU/tree/bd69c18a676cbd106c6b0ec2ca0903cbbac884a1)**　`UniXNU.tgz`

~~~text
commit  bd69c18a676cbd106c6b0ec2ca0903cbbac884a1
sha256  2e6d5745d4a7277bdbd0dfde7792c3a7e24b512db853103e995e41785437873b
~~~

**[FFT-infra/UniXNU-sm8250-common](https://github.com/FFT-infra/UniXNU-sm8250-common/tree/a67a9bf33e44b29c275d13225633ec3475c38461)**　`UniXNU-sm8250-common.tgz`

~~~text
commit  a67a9bf33e44b29c275d13225633ec3475c38461
sha256  937a43195e59f4a91702cfeaf7ddc7dd4512d2b304a8ccf417b3804508fcaab1
~~~

**[UniXNU/ArmCpu](https://github.com/UniXNU/ArmCpu/tree/42c850d574d20ad2f4e0eda483b2238875b57111)**　`ArmCpu.tgz`

~~~text
commit  42c850d574d20ad2f4e0eda483b2238875b57111
sha256  688a03c181b7bd4a2f31cc127c78fc2988d923b14bbe252972322bc61ca1b34d
~~~

**[UniXNU/ArmDTPlatform](https://github.com/UniXNU/ArmDTPlatform/tree/e8bd8d5de395c6cbc00d762c1bef57dbd15a448d)**　`ArmDTPlatform.tgz`

~~~text
commit  e8bd8d5de395c6cbc00d762c1bef57dbd15a448d
sha256  617702c090bde449cca0275609e8f6d56d013bee2bbff24c5a5e14c6f48502b6
~~~

**[UniXNU/SoftwareAES](https://github.com/UniXNU/SoftwareAES/tree/f0a748968973a1eb865d431e358cf1be902dbb11)**　`SoftwareAES.tgz`

~~~text
commit  f0a748968973a1eb865d431e358cf1be902dbb11
sha256  a95b73881bccefd3bf77148f5d0724da6901bb91daf053ff9ca3b689858e4fee
~~~

**[UniXNU/XnuPrelink](https://github.com/UniXNU/XnuPrelink/tree/dde468a0dc0b9b876c60a4697f8a761c9fd59ddf)**　`XnuPrelink.tgz`

~~~text
commit  dde468a0dc0b9b876c60a4697f8a761c9fd59ddf
sha256  381a2ef467febe6d5efbc994fe5f7cd2b6486a55737b94a029fc8a062c25d776
~~~

**[apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu/tree/d8b80295118ef25ac3a784134bcf95cd8e88109f)**　`xnu.tgz`

~~~text
commit  d8b80295118ef25ac3a784134bcf95cd8e88109f
sha256  6b1804a1e7414bf81d349c564653859b4d465215eccb3351c2ac5dcd88cd2a12
~~~

公共板级输入 [sm8250.dtsi](https://github.com/FFT-infra/UniXNU-sm8250-common/blob/a67a9bf33e44b29c275d13225633ec3475c38461/dts/sm8250.dtsi) 单文件 SHA-256 为 `28da88eb2a7e1442dad7d0fbad8f293f203c472618b6871e32d75ea427495621`。

### A.2 私有固件基准

以下摘自仓库 `N9860ZCSDHYD1.json`，为解压后镜像的基准值。本轮没有私有镜像可供重算。

| 镜像 | 字节 | SHA-256 |
| --- | --- | --- |
| `boot.img` | 71,303,168 | `36f7515c6aad76a98fa12357265e37c6454fe9883672c38e49ccb339269e24cd` |
| `dtbo.img` | 10,485,760 | `a87a65af792b6cbb3b451ac60481e0c0b77dd02c5e28271e26cfa989fd5778c5` |
| `recovery.img` | 86,888,448 | `f5b3bf0376b479b40c0e964704bd7603fd26ed662a9a165d3fefa868d7636da2` |

## 附录 B　REV07C 保留内存明细

所有终点均不包含在范围内。下面的数字来自离线候选，不得直接作为加载地址。

### B.1 固定范围

数据来自 `rev07c-reservations.json`。起止值以十六进制字节表示。

| 节点 | 起点 | 排他终点 | 长度 |
| --- | --- | --- | --- |
| `hyp_region@80000000` | `0x80000000` | `0x80600000` | 6 MiB |
| `xbl_aop_region@80700000` | `0x80603000` | `0x80860000` | 2,420 KiB |
| `reserved-memory@80860000` | `0x80860000` | `0x80880000` | 128 KiB |
| `smem_region@80900000` | `0x80900000` | `0x80b00000` | 2 MiB |
| `removed_region@80b00000` | `0x80b00000` | `0x86e00000` | 99 MiB |
| `pil_slpi_region@88c00000` | `0x89200000` | `0x8a700000` | 21 MiB |
| `pil_adsp_region@8a100000` | `0x8a700000` | `0x8d300000` | 44 MiB |
| `pil_spss_region@8be00000` | `0x8d300000` | `0x8d400000` | 1 MiB |
| `pil_npu_region@86900000` | `0x8d400000` | `0x8d900000` | 5 MiB |
| `pil_video_region@86e00000` | `0x8d900000` | `0x8de00000` | 5 MiB |
| `pil_cvp_region@87300000` | `0x8de00000` | `0x8e300000` | 5 MiB |
| `pil_cdsp_region@87800000` | `0x8e300000` | `0x8fd00000` | 26 MiB |
| `pil_camera_region@86200000` | `0x8fd00000` | `0x90200000` | 5 MiB |
| `pil_wlan_fw_region@86700000` | `0x90200000` | `0x90300000` | 1 MiB |
| `pil_ipa_fw_region@86800000` | `0x90300000` | `0x90310000` | 64 KiB |
| `pil_ipa_gsi_region@86810000` | `0x90310000` | `0x9031a000` | 40 KiB |
| `pil_gpu_region@8681a000` | `0x9031a000` | `0x9031c000` | 8 KiB |
| `cdsp_secure_heap@8bf00000` | `0x90400000` | `0x90a00000` | 6 MiB |
| `cont_splash_region@9c000000` | `0x9c000000` | `0x9e300000` | 35 MiB |
| `disp_rdump_region@9c000000` | `0x9c000000` | `0x9d200000` | 18 MiB |
| `dfps_data_region@9e300000` | `0x9e300000` | `0x9e400000` | 1 MiB |
| `sec_debug_region@0` | `0x9f000000` | `0x9f800000` | 8 MiB |
| `ss_plog_region@9F800000` | `0x9f800000` | `0x9fa00000` | 2 MiB |
| `ramoops@9FA00000` | `0x9fa00000` | `0x9fb00000` | 1 MiB |
| `hdm_region@9FB00000` | `0x9fb00000` | `0x9fb01000` | 4 KiB |
| `kaslr_region@A0001000` | `0xa0001000` | `0xa0002000` | 4 KiB |
| `tima_region@B0100000` | `0xb0100000` | `0xb0200000` | 1 MiB |
| `rkp_region@B0200000` | `0xb0200000` | `0xb0400000` | 2 MiB |
| `sec_debug_rdx_bootdev@0` | `0x100000000` | `0x10ad00000` | 173 MiB |

### B.2 动态请求

数据来自 `rev07c-dynamic.json`。为便于阅读，低窗口表示 `[0x0, 0xffffffff)`，高窗口表示 `[0x180000000, 0x200000000)`。保留源文件的精确边界。

| 节点 | 大小 | 对齐 | 窗口 | reusable | no-map |
| --- | --- | --- | --- | --- | --- |
| `adsp_region` | 12 MiB | 4 MiB | 低 | 是 | 否 |
| `camera_mem_region` | 1 GiB | 32 MiB | 高 | 否 | 否 |
| `cdsp_region` | 4 MiB | 4 MiB | 低 | 是 | 否 |
| `cnss_wlan_region` | 28 MiB | 4 MiB | 低 | 是 | 否 |
| `linux,cma` | 32 MiB | 4 MiB | 低 | 是 | 否 |
| `mailbox_region` | 128 KiB | 4 MiB | 低 | 否 | 是 |
| `mem_dump_region` | 40 MiB | 未指定 | 低 | 是 | 否 |
| `qseecom_region` | 28 MiB | 4 MiB | 低 | 是 | 否 |
| `qseecom_ta_region` | 48 MiB | 4 MiB | 低 | 是 | 否 |
| `sdsp_region` | 8 MiB | 4 MiB | 低 | 是 | 否 |
| `secure_display_region` | 216 MiB | 4 MiB | 低 | 是 | 否 |
| `sp_region` | 16 MiB | 4 MiB | 低 | 是 | 否 |
| `user_contig_region` | 16 MiB | 4 MiB | 低 | 是 | 否 |

## 附录 C　83 类单核 context 场景

按本次回归日志中的前缀分组。每个基础名各加 `-62500000` 和 `-19200000` 两个后缀。此索引用于快速定位日志，精确断言以 `XNU.md`、`xnu_context.py` 和对应模块为准。

| 分组 | 基础数 | 场景名 |
| --- | --- | --- |
| 上下文、IRQ、调度与优先级 | 5 | `ctxpair`、`ctxirq`、`ctxwaking`、`ctxfifo`、`ctxprio` |
| 时间片、唤醒与事件 | 5 | `ctxslice`、`ctxwake`、`ctxequal`、`ctxevent`、`ctxone` |
| 空闲、取消与同时到期 | 5 | `ctxidle`、`ctxcancel`、`ctxlate`、`ctxtieevent`、`ctxtietimeout` |
| 页池、堆、栈及驻留页 | 7 | `ctxpool`、`ctxpages`、`ctxheap`、`ctxvmstack`、`ctxresident`、`ctxreslow`、`ctxresstack` |
| pmap 与别名 | 3 | `ctxpmap`、`ctxpvalias`、`ctxpmapstack` |
| VM、zone、映射与缺页 | 6 | `ctxvmboot`、`ctxzone`、`ctxmap`、`ctxfault`、`ctxhash`、`ctxrefault` |
| 任务、线程及回收 | 7 | `ctxktask`、`ctxktaskvm`、`ctxkthread`、`ctxkthreadvm`、`ctxkreap`、`ctxnative`、`ctxretry` |
| IPC 权限与消息容量 | 5 | `ctxipc`、`ctxrights`、`ctxmsg`、`ctxfull`、`ctxshort` |
| 直接交付、重排与发送 | 4 | `ctxdirect`、`ctxrequeue`、`ctxsend`、`ctxsendshort` |
| 定时接收 | 4 | `ctxrcvearly`、`ctxrcvlate`、`ctxrcvtiewin`、`ctxrcvtielose` |
| 定时发送 | 4 | `ctxsndearly`、`ctxsndlate`、`ctxsndtiewin`、`ctxsndtielose` |
| IRQ 定时接收 | 4 | `ctxrcvearlyirq`、`ctxrcvlateirq`、`ctxrcvtiewinirq`、`ctxrcvtieloseirq` |
| IRQ 定时发送 | 4 | `ctxsndearlyirq`、`ctxsndlateirq`、`ctxsndtiewinirq`、`ctxsndtieloseirq` |
| 双等待者与非队首处理 | 6 | `ctxdualb`、`ctxdualc`、`ctxdualexpireb`、`ctxdualexpirec`、`ctxdualnonheadb`、`ctxdualnonheadc` |
| 链式等待与优先级调整 | 4 | `ctxchain`、`ctxchainrekey`、`ctxchainleaf`、`ctxchainmid` |
| 竞争与优先级继承 | 5 | `ctxinvert`、`ctxinherit`、`ctxdrop`、`ctxrestore`、`ctxurgent` |
| IRQ 下的竞争与优先级继承 | 5 | `ctxinvertirq`、`ctxinheritirq`、`ctxdropirq`、`ctxrestoreirq`、`ctxurgentirq` |

## 附录 D　基线文件直达

链接固定在交接提交。后续版本应先对比提交差异。

| 用途 | 文件 |
| --- | --- |
| 总览与 CI | [README.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/README.md) · [.github/workflows/check.yml](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/.github/workflows/check.yml) |
| 板级与硬件 | [HARDWARE.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/HARDWARE.md) · [DIAGNOSTICS.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/DIAGNOSTICS.md) · [board.toml](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/board.toml) · [configs/c2q_diag_defconfig](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/configs/c2q_diag_defconfig) · [dts/c2q.dts](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/dts/c2q.dts) |
| 证据检查 | [check_map.py](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/check_map.py) · [check_placements.py](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/check_placements.py) · [survey.sh](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/survey.sh) |
| 早期执行 | [EARLY.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/EARLY.md) · [HANDOFF.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/HANDOFF.md) · [UPSTREAM.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/UPSTREAM.md) · [XNU.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/XNU.md) |
| 真实代码与构建 | [patches/xnu/before-os.series](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/patches/xnu/before-os.series) · [patches/xnu/c2q-bootstrap-capacity.patch](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/patches/xnu/c2q-bootstrap-capacity.patch) · [xnu_entry.py](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/xnu_entry.py) · [xnu_cold.py](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/xnu_cold.py) · [xnu_platform.py](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/xnu_platform.py) |
| 并发与调度 | [SMP.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/SMP.md) · [MIGRATION.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/MIGRATION.md) · [PARALLEL.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/PARALLEL.md) · [TIMESLICE.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/TIMESLICE.md) · [STREAM.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/STREAM.md) |
| 等待与定时器 | [SMP-WAIT.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/SMP-WAIT.md) · [INTERLOCK.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/INTERLOCK.md) · [REARM.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/REARM.md) · [TIMER-QUEUE.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/TIMER-QUEUE.md) · [HOTPLUG.md](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/HOTPLUG.md) |
| 最近变更 | [early/hotplug.c](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/early/hotplug.c) · [early/hotplug.h](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/early/hotplug.h) · [early/rearm_timer.h](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/early/rearm_timer.h) · [xnu_smp.py](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/xnu_smp.py) · [xnu_hotplug.py](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/xnu_hotplug.py) · [test_hotplug.py](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/test_hotplug.py) |
| 运行与判定 | [qemu_check.py](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/qemu_check.py) · [xnu_context.py](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/xnu_context.py) · [trace_ipc.py](https://github.com/colin4k/UniXNU-c2q/blob/7c6de4e9453e735a58421a81741dec8d11212ac5/trace_ipc.py) |
