# SM-N9860 CHC / N9860ZCSDHYD1 固件分析

来源为该版本 AP 中的 boot、dtbo、recovery。记录的是未经引导器修订的静态数据。校验覆盖 ZIP CRC、LZ4 解码、分区容量、设备树表和镜像间一致性，不验证厂商签名。

## 复现

在仓库根目录运行以下命令。原始 ZIP 保留在忽略目录中，公开文件仅包含选定字段和镜像摘要。

~~~sh
python3 -m pip install lz4==4.4.5
mkdir -p out/fw
cp ~/Downloads/c2q-images.zip out/fw/images.zip
python3 board_scan.py out/fw/images.zip > out/report.json
diff -u N9860ZCSDHYD1.json out/report.json
python3 -m unittest test_board_scan
~~~

## 核对结果

- boot 和 recovery 均使用 Android boot header v2、4096 字节封装页。该值不约束 XNU 的内存页大小。
- boot 含 Kona v2.1、v2、v1 三份基础树和一份元数据。DTBO 表第 0 项为版本信息，其余六项的 qcom,board-id 第二个单元按文件顺序为 3、10、8、6、9、7。不能按索引确定实机板型。recovery 中按顺序检出的 11 个 FDT 与 DTBO 和 boot 的组合逐字节一致。
- 三份基础树的 UFS 主寄存器区为 0x01d84000、长度 0x3000，第二段为 0x01d90000、长度 0x8000。与 Android 的启动设备路径一致。尚未验证 XNU 下的初始化和读写。
- 六份覆盖层的触控均指向 QUPv3 SE5 I²C 地址 0x48，sec,sec_ts，IRQ GPIO 15。SE13 上的 st_fts@49 被禁用。应保留平板的 HID 事件层作为参考，独立验证三星控制器上电、复位及报文协议。不要套用平板触控固件。
- 笔设备为 SE13 I²C、0x56、wacom,w90xx、IRQ GPIO 59。该兼容串不能确定具体芯片子型号。GPIO 数字来自 IRQ 属性的引脚单元，不能作为 GIC 中断号。
- 两种 WQHD 面板候选为 S6E3HAB_AMB687TZ01 和 S6E3HAC_AMB687VX01，另有 PBA_BOOTING_FHD 节点。先查实机面板再选择初始化序列。
- 基础树 cont_splash_region 为 [0x9c000000, 0x9e300000)，35 MiB。该范围仅供保留区核对，不能作为已验证的线性帧缓冲使用。/memory/reg 全零，禁止据此分配地址或推断连续 12 GB DRAM。

## 下一步只读核验

~~~sh
adb shell getprop ro.revision
adb shell cat /sys/class/lcd/panel/lcd_type
adb shell cat /sys/devices/soc0/revision
adb shell cat /sys/devices/soc0/platform_version
~~~

这些属性可能不可读。需结合引导器实际选择的 FDT 确认板号，不能直接将 Android revision 当成 board-id。下一步应先核对最终保留区、运行时内存图和显示交接信息，再制作可启动板级配置。

## REV07C 候选组合的离线合并

真机 ro.revision 为 10，soc0/revision 为 2.1，platform_version 为 65536（0x10000）。只用前两个读数匹配当前固件。平台版本保留为原始读数，不当作 SoC 修订号。基础树 qcom,msm-id = <0x164 0x20001>，覆盖层 qcom,board-id = <8 10>，分别唯一命中 Kona v2.1 和 SM-N9860_REV07C。覆盖层 187 个外部符号全部可解析。该组合通过离线合并，尚无运行时 FDT 证明引导器实际选用了它。

verify_rev07c.py 仅接受摘要符合基线的已解压 boot.img 和 dtbo.img。使用系统 libfdt（本地验证版本 1.7.2），不保存完整合并树。将两份文件放入 out/fw 后，在装有 dtc 的 Mac 执行：

~~~sh
export LIBFDT="$(brew --prefix dtc)/lib/libfdt.dylib"
python3 verify_rev07c.py out/fw --libfdt "$LIBFDT" > out/merged.json
diff -u rev07c-candidate.json out/merged.json
python3 -m unittest test_rev07c
~~~

合并后 SE5 控制器为 0x994000，SE13 为 0xa94000。sec_ts 与 UFS 状态为 ok，st_fts 为 disabled，Wacom 节点没有显式 status。两个 WQHD 面板均有声明，不能根据板号选定。/memory/reg 全零，禁止以此构造 UEFI 内存图。若 sysfs 拒绝访问，保留未确认状态即可。

## 用实机显示模式筛选 REV07C 面板

运行 `python3 panel_modes.py out/fw > out/panel.json`，再执行 `diff -u panel-chc.json out/panel.json`。脚本用已登记的 Boot 和 DTBO 哈希及板号选择候选，逐个比较未合并覆盖层中同一面板下的完整时序。见 [比对结果](panel-chc.json)。

| 面板 | 48 Hz 和 60 Hz 时的宽高 | 与 SurfaceFlinger 两个模式均匹配 |
|---|---|---|
| S6E3HAB_AMB687TZ01 | 1440×3200 | 否 |
| S6E3HAC_AMB687VX01 | 1440×3088 | 是 |

fragment@157 是唯一匹配项。1080×2316 是 Android 覆盖尺寸，未参与筛选。静态时序无法证明启动时选中的面板、供电状态和扫描缓冲区位置。Boot 头中的 video=vfb:640x400,bpp=32,memsize=3072000 也不能提供物理屏幕的地址和行跨度。保留运行时未确认状态，禁止据此直接初始化 DSI 或写入 splash 保留区。

## REV07C 动态保留内存

执行 `python3 dynamic_regions.py out/fw > out/dynamic.json`，用 `diff -u rev07c-dynamic.json out/dynamic.json` 复核。可设置 LIBFDT 指向共享库。结果见 [13 个动态请求](rev07c-dynamic.json)。窗口均采用左闭右开区间，alignment 为 null 表示节点未提供该属性。

- camera_mem_region 请求 1 GiB，在 [0x180000000, 0x200000000) 内按 32 MiB 对齐。窗口左端不能直接用作相机地址。
- 其余 12 项的窗口均为 [0, 0xffffffff)。其中 mailbox_region 为 128 KiB 且带 no-map，secure_display_region 为 216 MiB 且带 reusable。后者不能用作启动画面的地址依据。
- 合并覆盖层后，qseecom_region 从 20 MiB 变为 28 MiB，qseecom_ta_region 从 16 MiB 变为 48 MiB。只读基础树会低估这两项合计 40 MiB。

这些请求描述原厂系统的分配约束。没有运行时证据时，不应把整个窗口标成已占用，或把请求大小直接从可用 RAM 扣除。EFI 检查仍将这些节点列为 unresolved。

## SM8250 CPU、GIC 与定时器

使用已合并的 REV07C 候选树生成 [平台参数](rev07c-core.json)。运行 `python3 core_topology.py out/fw > out/core.json` 后用 `diff -u rev07c-core.json out/core.json` 核对。构建诊断 DTB 时也会独立解析并比较这些值。

- 8 个 CPU 的 reg 从 0x0 到 0x700，间隔 0x100。每个 CPU 声明 PSCI，调用方式为 SMC。
- GICv3 分发器窗口始于 0x17a00000，长度 64 KiB。再分发器窗口始于 0x17a60000，长度 1 MiB。
- 原厂 /soc/timer 声明 19200000 Hz。诊断树将无 MMIO 的定时器放在 /timer，显式指向 GIC。保留 PPI 索引 13、14、11、12 的原始顺序和标志 0xff08。通用树每条中断使用四个单元，第四项填零，原厂树每条使用三个单元。

这些是静态参数。尚未在手机上读取 CNTFRQ_EL0、调用 PSCI 或验证中断投递。诊断 DTB 仍不含可供分配的 RAM。

### 动态地址离线核对

运行 `python3 check_placements.py out/placements.json`。输入 JSON 的 banks 是物理内存段列表，placements 是节点名到区域的映射。每段均用十进制整数字节对 [起点, 排他终点] 表示。脚本不生成地址。它要求每项完整落在单个内存段内，并核对容量、显式对齐、窗口、固定区域冲突和动态区域相互重叠。未提供的节点列入 unresolved，退出码为 2。即使全部匹配也不证明输入来自手机或可以安全启动。测试中的地址均为合成数据。
