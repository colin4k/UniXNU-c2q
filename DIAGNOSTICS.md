# c2q 0.3 · 离线诊断

当前交付两个独立产物。c2q.efi 在已经初始化的 ARM64 UEFI 中运行，c2q-diagnostic.dtb 供主机核对拓扑。程序不加载该 DTB。两者均不能写入手机分区。无需解锁设备。

## 构建

在 macOS 上安装 dtc 和 Python 3.12 后执行以下命令。Linux 使用 device-tree-compiler。
~~~sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install ziglang==0.13.0 unicorn==2.1.4 pefile==2024.8.26
python build_board.py
sh build.sh
~~~

build_board.py 首次读取固定提交的 [SM8250 DTSI](https://github.com/FFT-infra/UniXNU-sm8250-common/blob/a67a9bf33e44b29c275d13225633ec3475c38461/dts/sm8250.dtsi)，核验 SHA-256。离线可用 --dtsi 指定同版文件。DTC 1.7.2 对上游两个禁用的 USB 节点报告重复地址 0xa600000，保留警告。I²C 和 UFS 均禁用，校验只比较 UFS 第一段寄存器。诊断树只标记 splash 保留范围，不能用来分配内存。

board.toml 采用 [SM-T970](https://github.com/rui12366B/UniXNU-gts7xlwifi/blob/c7e2944c15122790c0bf8bcef392e2e7f3686793/board.toml) 的设备树路径约定。example=true，仅接入公共 DTSI。未配置完整的 UniXNU kernel、payload 或 UEFI 工程。平板的 RAM、供电、触控、分区和固件均不继承。

## EFI 和内存核对

程序仅向 ConOut 输出文本。若固件发布 FDT，还会输出 BANK 行，分别为物理起点及字节长度（十六进制）。使用 64 KiB 固定缓冲和固件报告的描述符步长读取一次 GetMemoryMap，按 4 KiB EFI 页输出半开区间。MEM 列为十进制 EFI 类型、十六进制起点、终点和属性。END 汇总非运行时的 ConventionalMemory，数值是快照中的描述符计数结果，不能作为 DRAM 总容量或加载窗口。缓冲不足时返回错误和需要的字节数。缺失 GOP 也保留内存输出。屏幕可能滚动，需要具备完整文本捕获能力的 UEFI 控制台。

~~~sh
python check_map.py console.log
~~~

仅接受一个完整 MAP 块。遇到截断、描述符相交、计数错误会拒绝。与静态保留范围重叠时退出码为 2。即使零冲突也不批准启动。检查不涵盖全部动态分配、引导器修订、FDT reserve map 或 EFI 退出后的变化。

## 真实固件复测

按 HARDWARE.md 准备本地 out/fw 下的 images.zip、boot.img 和 dtbo.img，使用相同的 LIBFDT 环境变量并安装 lz4。执行以下命令。
~~~sh
python reservations.py out/fw --libfdt "$LIBFDT" > out/ranges.json
diff -u rev07c-reservations.json out/ranges.json
sh build.sh
~~~

从候选合并树的 /reserved-memory 直接子节点获得 29 段固定 reg 和 13 个未确定节点。按 reg 取值，不从节点名字猜位置。CI 不持有私有固件，自动跳过私有镜像测试。模拟器执行真实 PE 指令，使用合成的 GetMemoryMap、LocateProtocol 和 ConOut 回调，未模拟三星硬件。

下一项依赖为同机型可运行的 UEFI 启动环境，或可验证的三星启动阶段内存图。先核对运行时 FDT 和面板交接，再定义实际内存节点并测试加载器。

## 证据清单与汇总

`device-evidence.json` 是仓库内只读的基线清单，`evidence.py` 只读汇总。两者只使用标准库，不联网、不调用设备工具、不写文件，只读取清单、清单列出的文件，以及仓库内的 `c2q.json`、`rev07c-reservations.json`、`rev07c-dynamic.json` 三份固定表。字段、状态、比较矩阵与错误词表以已批准的规格 r2 为准，下面只列使用要点。

清单固定记录 `schema`、`device`、`firmware`、`sources` 和 `failures`。设备与固件必须等于 `c2q.json` 的 `device` 与 `bootloader`。来源包含 `id`、`stage`、`run`、`type`、`unit`、`complete`、`file` 和 `sha256`；`id` 为唯一的 `s0001` 形式；`stage` 为 `bootloader`、`uefi`、`linux`，`efi-console` 只用于 `uefi`；`type` 只接受 `efi-console` 和 `ranges`；`unit` 固定为 `bytes`。`run` 是本次启动的随机匿名编号，由 16 个随机字节写成 32 位小写十六进制，不得由设备标识或序列号派生；一份清单只描述一次启动，除无法归属的历史失败外，所有来源与失败的 `run` 必须一致。失败记录只说明读取失败，原因为 `denied`、`unavailable` 或 `read_error`，不能携带地址或状态；历史失败可使用 `run: null`，它不与任何来源匹配，也不会被同阶段的成功数据消除。

清单共 18 项：`efi_memory_map`、`ram_banks`、`runtime_reserved`、`framebuffer`、`payload`，以及 `rev07c-reservations.json` 的 13 个动态请求名。固定区和静态请求来自 `firmware-image` 阶段，不属于任何 `run`。`ranges` 文件记录半开区间角色 `bank`、`reserved`、`dynamic`、`framebuffer`、`payload`，每条同时给出 `start`、`bytes` 和 `end_exclusive`，要求 `0 < start < end_exclusive = start + bytes <= 2^64`，不接受零起点、零长度、溢出或把长度当终点。`negatives` 是人工转录的逐项否定记录，只允许显示缓冲、载荷和 13 个动态请求，要求填写完整枚举材料的摘要、范围、目标、逐条核对条数与排除依据；当前没有真实材料支持，只接收合成转录，也不能把未见节点推断为不存在或可用。

状态区分五种：`not_collected` 表示没有任何记录；`unreadable` 表示尝试过但没有取得可用数据；`absent` 只来自同一 `run`、同一阶段、`complete=true` 的合格否定记录；`unlocated` 是 13 个动态请求在没有运行数据时的默认状态；`located` 只来自通过校验的数据文件。日志中的失败提示只表示这次没有取得数据：`GOP unavailable`、`FDT not supplied`、`FDT memory unavailable`、`MAP error=`、`MAP invalid header`、`MAP invalid descriptor` 都只产生 `unreadable` 并保留原因，不能产生 `absent` 或 `located`。`complete=false` 的文件仍须通过文件、摘要和语法检查，但每个所涉项记为 `unreadable` 并在 `unchecked` 中留一条 `partial`，不能支持 `located` 或 `absent`。清单不能手写状态；同一项在同一阶段同时出现 `located` 和 `absent` 时按冲突报告并保留双方。缺口按项、`run` 和阶段分别计算，不同阶段之间只列 `differences`，不会互相消缺。

退出码优先级为 1、2、0：输入无效（参数、固定表、清单、路径、摘要、编码、JSON、结构、控制台日志规则）退出 1，stdout 为空，stderr 只输出一行含受控来源和原因的 JSON，不回显路径、日志内容、任意输入键值或异常栈；有缺口、冲突或未核对项退出 2；三者均为空退出 0，但单独的阶段差异不阻塞。无论退出码为何，`addresses_confirmed` 与 `boot_validated` 始终为 `false`，退出 0 也不代表地址已确认、可以装载或可以启动。数据文件只接受清单真实父目录内的相对路径，返回的区间、冲突与未核对项按规范 JSON 稳定排序，重复运行和仅重排输入顺序都得到相同字节输出。

真实采集的数据文件、包含这些文件的清单以及由它们生成的汇总只能放在已忽略的 `out/` 目录下，仓库只保存不含数据文件的基线清单；公开样本全部由测试在临时目录合成，不涉及手机、解锁、厂商固件执行或任何分区写入。保留以下限制：`survey.sh` 输出的 `unavailable` 无法区分无权限与路径不存在，只能记为 `unreadable`；工具只核对结构与一致性，摘要不能证明人工转录属实，自洽但错误的人工标注无法识别；把两次启动的文本拼进同一个日志后，只要几何仍然自洽就会通过；日志末行的 `bytes` 数字被截短后，如果剩余数值仍满足几何规则也会通过；一个动态区同时违反多项约束时只报告 `check_placements.py` 的第一条原因，但所有原区间与全部交集仍由汇总列出。本交付不部署，也不包含真机操作。
