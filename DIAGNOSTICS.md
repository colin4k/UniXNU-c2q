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

`device-evidence.json` 是仓库内只读的基线清单，`evidence.py` 只读汇总。两者只使用标准库，不联网、不调用设备工具、不写文件，只读取清单、清单列出的文件，以及仓库内的 `c2q.json`、`rev07c-reservations.json`、`rev07c-dynamic.json` 三份固定表。字段、状态、比较矩阵与错误词表以已批准的[规格 r2](https://github.com/colin4k/UniXNU-c2q/issues/3#issuecomment-8277885449)为准（依据[Plan r2](https://github.com/colin4k/UniXNU-c2q/issues/3#issuecomment-8277689539)、[架构评审 r2 PASS](https://github.com/colin4k/UniXNU-c2q/issues/3#issuecomment-8277727163)与[规格评审 r2 PASS](https://github.com/colin4k/UniXNU-c2q/issues/3#issuecomment-8277921063)），下面只列使用要点。

清单固定记录 `schema`、`device`、`firmware`、`sources` 和 `failures`。设备与固件必须等于 `c2q.json` 的 `device` 与 `bootloader`。来源包含 `id`、`stage`、`run`、`type`、`unit`、`complete`、`file` 和 `sha256`；`id` 为唯一的 `s0001` 形式；`stage` 为 `bootloader`、`uefi`、`linux`，`efi-console` 只用于 `uefi`；`type` 只接受 `efi-console` 和 `ranges`；`unit` 固定为 `bytes`。`run` 是本次启动的随机匿名编号，由 16 个随机字节写成 32 位小写十六进制，不得由设备标识或序列号派生；一份清单只描述一次启动，除无法归属的历史失败外，所有来源与失败的 `run` 必须一致。失败记录只说明读取失败，原因为 `denied`、`unavailable` 或 `read_error`，不能携带地址或状态；历史失败可使用 `run: null`，它不与任何来源匹配，也不会被同阶段的成功数据消除。

清单共 18 项：`efi_memory_map`、`ram_banks`、`runtime_reserved`、`framebuffer`、`payload`，以及 `rev07c-reservations.json` 的 13 个动态请求名。固定区和静态请求来自 `firmware-image` 阶段，不属于任何 `run`。`ranges` 文件记录半开区间角色 `bank`、`reserved`、`dynamic`、`framebuffer`、`payload`，每条同时给出 `start`、`bytes` 和 `end_exclusive`，要求 `0 < start < end_exclusive = start + bytes <= 2^64`，不接受零起点、零长度、溢出或把长度当终点。`negatives` 是人工转录的逐项否定记录，只允许显示缓冲、载荷和 13 个动态请求，要求填写完整枚举材料的摘要、范围、目标、逐条核对条数与排除依据；当前没有真实材料支持，只接收合成转录，也不能把未见节点推断为不存在或可用。

状态区分五种：`not_collected` 表示没有任何记录；`unreadable` 表示尝试过但没有取得可用数据；`absent` 只来自同一 `run`、同一阶段、`complete=true` 的合格否定记录；`unlocated` 是 13 个动态请求在没有运行数据时的默认状态；`located` 只来自通过校验的数据文件。`efi-console` 日志严格按 MAP、FDT、GOP 三段顺序解析，只允许开头一次 `probe` 标题行，禁止缺段、乱序、多余行、重复头尾或半行；日志中的失败提示只表示这次没有取得数据：`GOP unavailable`、`FDT not supplied`、`FDT memory unavailable`、`MAP error=`、`MAP invalid header`、`MAP invalid descriptor` 都只产生 `unreadable` 并保留原因，不能产生 `absent` 或 `located`。`complete=false` 的文件仍须通过文件、摘要和语法检查，但每个所涉项记为 `unreadable` 并另保留 `partial`，在 `unchecked` 中留一条 `partial`，不能支持 `located`、`absent` 或可信 bank。清单不能手写状态；同一项在同一 `run`、同一阶段同时出现 `located` 和 `absent` 时按冲突报告并保留双方；跨阶段的 `located` 与 `absent` 只记入 `differences` 的 `phase_presence`，不会互相消缺；相同状态的跨阶段观察（`located`/`located` 或 `absent`/`absent`）本身不产生该差异，异值按逐对象 `value_difference` 报告，集合差异按 `map_difference` 或 `bank_difference` 报告。缺口按项、`run` 和阶段分别计算。跨阶段的几何重叠与异值仍按比较矩阵计入 `conflicts` 并标 `same_stage=false`，不能据此认定同时占用；阶段不同本身不算冲突。占用组内部的相交一律报 `overlap`（`fixed` 之间及同一对象同值除外）；`F`（type 7 且属性最高位为 0）对固定区、保留区、动态区和显示区相交报 `overlap`，对载荷正常；`G`（type 0/11）与其他 MEM 类型只作背景覆盖，不产生占用冲突；相邻不报。逐对象 `value_difference` 只比较跨来源的保留区、动态区、显示区和载荷的同对象；显示区仅在两侧都给出 GOP 时另比模式、尺寸、步长和格式。动态候选只在同一 `run`、同一阶段存在完整且一致的非空 bank 集合时才核对，无 bank 或同阶段集合不一致时保持 `unlocated` 并在 `unchecked` 记 `no_bank` 或 `bank_disagreement`；违反 `check_placements.py` 约束时只记该候选一条 `constraint` 并保留首个原因，所有原区间与交集仍独立列出。观察内的 `reasons`、`values` 以及报告中的其余数组都按规格 r2 的规范串稳定排序，先排序观察内的数组再排序观察本身。

退出码优先级为 1、2、0：输入无效（参数、固定表、清单、路径、摘要、编码、JSON、结构、控制台日志规则）退出 1，不输出报告，stdout 为空，stderr 只输出一行含受控来源和原因的 JSON，不回显原路径、日志内容、任意输入键值、异常文本或栈；有缺口、冲突或未核对项退出 2；三者均为空退出 0，但单独的阶段差异不阻塞。仅退出 0 与 2 时 stdout 输出单个规范 JSON 对象加换行，报告中的 `addresses_confirmed` 与 `boot_validated` 始终为 `false`；退出 1 没有报告，退出 0 也不代表地址已确认、可以装载或可以启动。CLI 在唯一的最外层保护内依次完成参数、汇总构建、序列化、编码和写出：先得到完整输出字节再写入 stdout；错误行由预先编码的分段拼出，兜底时直接写预先编码的 `global/internal` 行，不再序列化或分配大对象；内存不足、深递归和写出失败都不打印异常栈、路径或输入内容。错误按规格 r2 的 R9 从上到下、行内从左到右首错即停：参数与三份固定表先于清单，清单字段与重复检查先于来源文件；成功输出的稳定排序不用于选择报错来源。清单、三份固定表和数据文件都经同一条只读路径：每个文件在读取前只取得一次身份，以非阻塞方式打开，先把打开后的文件身份与这次取得的身份核对一致，再读取原始字节，之后才解码与解析。三份固定表和每个数据文件在一次执行中各自只打开一次并缓存为已校验快照，首次加载之后包括 `check_placements.py` 动态约束判定在内的全部判定都只使用内存中的快照，不再访问任何文件。数据文件只接受清单真实父目录内的相对路径，拒绝绝对路径、盘符、反斜线、空段、点段、父段和 NUL，严格解析后不得越出该目录；解析到父目录本身不算越界，按非普通文件归 `file`，只有解析到父目录之外才归 `path`，逃逸链接（含逃逸目录别名）同样归 `path`；断链、环、目录、管道和设备归 `file`。读取前的普通文件确认与文件身份核对失败，以及 `stat`、`open`、`fstat`、`read`、`close` 失败，无法取得真实位置时归 `file`，存在且解析后越界优先于文件类型归 `path`；清单自身读取失败归 `global/file`。同一数据文件的别名（符号链接与硬链接）每次执行只读一次并共享原始字节，每个来源独立先核 SHA-256，再从这份字节解码解析；摘要不符先于编码、日志与区间错误。三份固定表同样经上述非阻塞读取与身份核对，加载时校验结构、类型、窗口和相互一致性：`rev07c-reservations.json` 的 `fixed` 必须是恰好 29 段的数组，`unresolved` 与 `rev07c-dynamic.json` 的 `requests` 必须各为 13 个不重复名称，二者与五个非动态项不重名且一一对应，`unknown` 为空数组且 `addresses_confirmed` 为 `false`；`c2q.json` 只消费其中的 `device` 与 `bootloader` 两个非空字符串，其余板级字段不属于本清单契约。任一固定表缺失、非普通文件、不可读、编码或 JSON 错误或校验不一致，一律归 `global/repository`。返回的区间、观察、原因、交集及其他数组按规范 JSON 稳定排序；同输入以及仅重排来源、对象键、区间或失败列表（不重写文件字节）都得到逐字节相同的输出，若重写数据文件须同步更新清单摘要，比较时只剔除变更的摘要字段。

真实采集的数据文件、包含这些文件的清单以及由它们生成的汇总只能放在已忽略的 `out/` 目录下，仓库只保存不含数据文件的基线清单；公开样本全部由测试在临时目录合成，不涉及手机、解锁、厂商固件执行或任何分区写入。保留以下限制：`survey.sh` 输出的 `unavailable` 无法区分无权限与路径不存在，只能记为 `unreadable`；工具只核对结构与一致性，摘要不能证明人工转录属实，自洽但错误的人工标注无法识别；包含两个完整 MAP 块或多段拼接的日志会被拒绝，但把两次启动的片段拼进单个自洽的 MAP、FDT、GOP 序列时可能漏检；日志末行的 `bytes` 数字被截短后，如果剩余数值仍满足几何规则也会通过；一个动态区同时违反多项约束时只报告 `check_placements.py` 的第一条原因，但所有原区间与全部交集仍由汇总列出。本交付不部署，也不包含真机操作。
