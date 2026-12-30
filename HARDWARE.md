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
