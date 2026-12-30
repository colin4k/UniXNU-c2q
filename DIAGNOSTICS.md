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
