# UniXNU-c2q · SM-N9860

[UniXNU 上游配置和 ADT 交接](UPSTREAM.md) 已在 QEMU 验证。[XNU 源码与 ARM64 验证](XNU.md) 覆盖补丁应用、启动参数布局、12 个汇编目标文件和 5 个函数的模拟执行。[ARM64 入口实验](XNU.md#arm64-入口与启动页表) 还在 Unicorn 中执行了 XNU 的启动汇编，验证了最大 12 GiB 测试窗口的启动页表。

[QEMU 冷启动实验](XNU.md#qemu-冷启动与地址切换) 已执行 XNU 的 common_start，启用 MMU 并经高位虚拟地址进入 arm_init 的函数开头。[平台初始化实验](XNU.md#平台初始化实验) 在此基础上验证了静态指针重定位、启动参数复制、cpu_data_init 和 SecureDTInit。[时钟识别实验](XNU.md#时钟识别实验) 用两组模拟频率执行 pe_identify_machine，并验证了缺值和异常输入下的停止条件。

[GICv3 与虚拟定时器实验](XNU.md#gicv3-与虚拟定时器实验) 在 QEMU 以 19.2 MHz 和 62.5 MHz 两种计数频率运行 XNU 的 setPop，验证中断 27 的触发、屏蔽后恢复和再次触发。GIC 初始化和中断入口由测试程序提供。

[定时器队列实验](XNU.md#定时器队列实验) 将中断交给 XNU 的 rtclock_intr 和 timer_intr，验证到期回调、触发前移除事件和处理器定时器的截止时间选择。

[ARM64 线程切换实验](XNU.md#arm64-线程切换实验) 已在单核 QEMU 中接入 XNU 运行队列。三个同优先级线程可以按入队顺序轮转，并在六次连续时间片中断后恢复各自的现场。同时运行了 XNU 传统调度器的抢占判断和选线程函数，验证同优先级线程在时间片到期前继续运行，以及定时唤醒高优先级线程后的切换。

[等待队列与空闲恢复](XNU.md#等待队列与空闲恢复) 使用 XNU 的普通 FIFO 等待队列，验证 64 位事件匹配、单次唤醒和广播唤醒。两条工作线程都等待时，测试空闲线程执行 WFI。定时器中断唤醒工作线程后恢复调度。

[定时等待与取消](XNU.md#定时等待与取消) 覆盖事件先到、超时先到及相同截止时间的两种入队顺序，验证旧事件不会唤醒下一次等待。[工作线程的创建与回收](XNU.md#工作线程的创建与回收) 使用 XNU 分配位图、线程模板和 ARM64 栈管理函数，在两个槽位上反复创建和回收工作线程。

[动态页映射与线程栈](XNU.md#动态页映射与线程栈) 在 QEMU 中保留 XNU 启动页表，用测试程序分配页框和更新 ARM64 页表。工作线程在动态映射的栈上完成 24 次切换。测试通过实际读写检查只读权限、保护页和解除映射后的访问异常。

[XNU 物理页初始化与线程栈分配](XNU.md#xnu-物理页初始化与线程栈分配) 运行固定版本的 vm_page_bootstrap、pmap_startup、vm_page_grab 和 vm_page_release。34 页测试内存中的 2 页用于启动元数据，其余 32 页用于分配。工作线程和实验页表共申请并归还 34 页次。锁、启动映射及部分内核服务由单核测试环境提供。完整内核与 SM-N9860 真机启动仍未验证。

[XNU 内核页表映射与反向映射](XNU.md#xnu-内核页表映射与反向映射) 在预建的页表上执行 pmap_enter 和 pmap_remove，验证只读写入异常、同一物理页的两个虚拟地址及动态栈回收。[Zone 与 VM 对象初始化](XNU.md#zone-与-vm-对象初始化) 在四页固定存储上运行 zone_bootstrap、vm_object_bootstrap 和 vm_map_init。注册和供页由测试代码完成，元素分配和回收使用 XNU 的非缓存路径。

[Zone 分配、映射查找与按需清零](XNU.md#zone-分配映射查找与按需清零) 验证了 220 个槽位的耗尽与复用、红黑树查找及地址空洞合并。一次 EL1 读缺页通过 vm_fault_zero_page 和 vm_fault_pmap_enter 建立只读映射后，CPU 重试原指令。同步异常入口由单核测试程序提供。

[驻留页哈希与内核任务](XNU.md#驻留页哈希与内核任务) 执行了 XNU 的 vm_page_insert、vm_page_lookup、vm_page_remove、task_init 和 task_create_internal。在 kernel_task 持有的映射表中撤销只读页的映射，再次读取可恢复原数据，两次缺页只清零一次。任务控制端口、账本和部分分配服务仍由测试程序适配。内核持续运行和手机启动均未验证。

[内核工作线程与跨线程缺页](XNU.md#内核工作线程与跨线程缺页) 在单核 QEMU 中通过 XNU 的 kernel_thread_start 和 kernel_thread_start_priority 创建工作线程。B 撤销页映射后，C 再次缺页仍能读回同一驻留页中的数据。每次运行核对 16 个线程的任务归属、优先级、栈和回收结果。线程对象使用两个预留槽位。

[线程终止与延迟回收](XNU.md#线程终止与延迟回收) 验证了 XNU 内核线程主动退出、切离原栈、进入终止队列及最后一次引用释放。ctxkreap 保留创建者引用，先让 B 和 C 退出，再以 C、B 的顺序释放，验证两个线程的对象和栈不会提前回收。测试程序在单核上同步处理队列。

[XNU 匿名读缺页](XNU.md#xnu-匿名读缺页) 在单核 QEMU 中让 vm_fault_internal 处理两个工作线程的读缺页。首次分配并清零一页，撤销映射后第二个线程读回同一页的标记。模拟一次对象锁升级失败时，映射表多查一次，页框仍只分配一次。另验证了只读页写入和空洞读取的返回码。

[Mach IPC 端口与权限](XNU.md#mach-ipc-端口与权限) 在同一个任务中由线程 B 分配端口，线程 C 检查接收权和发送权后销毁端口。连续八轮复用同一槽位，旧端口名始终被拒绝。这两个场景单独验证名称和权限管理。

[Mach 消息队列](XNU.md#mach-消息队列) 在单核 QEMU 中让线程 B 发送内联消息、C 按入队顺序取回并核对内容。验证满队列发送超时、空队列接收超时，以及缓冲区不足时保留或取走消息的两种行为。这三个场景都采用零超时。

[Mach 端口阻塞接收](XNU.md#mach-端口阻塞接收) 让 B 在空端口上睡眠，由 C 发送并唤醒 B。缓冲区足够时，消息直接交给 B。容量少一个字节且指定 MACH_RCV_LARGE 时，B 先收到所需长度，再从队列取回同一条消息。两条路径都在同一任务内运行，尚未执行用户态 mach_msg 调用。

[Mach 端口阻塞发送](XNU.md#mach-端口阻塞发送) 验证满队列的空位分配。B 的第 6 条消息因队列已满而阻塞。C 取走一条后，XNU 为 B 预留空位，C 此时抢先发送会超时。若 C 仅查询消息所需长度且保留队首，B 会继续等待。

[双发送者竞争与优先级恢复](XNU.md#双发送者竞争与优先级恢复) 让 B、C 同时阻塞在一个满端口，检查等待顺序与优先级变化。队首超时后，接收方继承剩余发送者的优先级。非队首超时则保留原值。测试使用 XNU 等待队列和继承队列，接收方采用简化的固定优先级策略。

[跨端口优先级传递](XNU.md#跨端口优先级传递) 让 B 等待 C 腾出第一个端口的空位，同时 C 等待 A 腾出第二个端口的空位。四个场景检查优先级能否从 B 传到 A，以及 B 或 C 超时后，哪些线程还需要保留继承的优先级。

[优先级反转与抢占](XNU.md#优先级反转与抢占) 用第四个线程 D 检查优先级继承能否影响执行顺序。屏蔽接收方 A 的提升时，D 抢在 A 收消息之前运行。A 继承到 25 后，两次阻塞发送都能在优先级 20 的 D 之前完成。另有一个高优先级对照组检查内核紧急抢占。

[Mach IPC 定时等待](XNU.md#mach-ipc-定时等待) 在单核 QEMU 中检查收发双方的超时和重试。把对端操作排在 4 毫秒截止时间之前、之后或同一时刻，确认每轮只唤醒一次。同一组用例分别使用轮询和 GICv3 虚拟定时器中断。完成上下文镜像构建后，可运行 `python3 trace_ipc.py` 逐轮核对中断和回调顺序。

[Mach-O 入口交接实验](HANDOFF.md) 使用自编译 ARM64 程序检查段映射、启动参数传递和错误参数拒绝。

QEMU virt 的直接入口现可验证 EL1 页表、权限异常与 4 GiB 以上的物理地址。复测见 [MMU 验证](EARLY.md#el1-地址转换与页面权限)。

当前版本 0.3。见 [ARM64 早期入口与 EDK2 验证](EARLY.md)。参见 [诊断构建、EFI 模拟测试与内存冲突检查](DIAGNOSTICS.md) 和 [原厂固件分析](HARDWARE.md)。
三星 Galaxy Note20 Ultra 5G（国行 CHC，kona / SM8250）早期硬件研究。当前版本提供离线设备树检查和独立 ARM64 UEFI 应用。已接入 UniXNU 配置和设备树生成工具，没有手机端 UEFI 固件、XNU 启动或 iOS 桌面验证。请勿将 EFI 文件写入 boot、recovery 或其他分区。

## 构建和测试

在 macOS 或 Linux 使用 Python 3.12。构建不需要手机，也不需要解锁。

~~~sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install ziglang==0.13.0
# 测试还使用 dtc 和主机 C 编译器。macOS 可用 brew install dtc
sh build.sh
file out/c2q.efi
~~~

probe.zig 依赖已启动的 ARM64 UEFI、Boot Services 和文本控制台。先输出 UEFI 内存图，再读取第一个 GOP 的当前模式、行宽（像素）、格式及缓冲区信息后返回，不设置显示模式、不写存储。多屏时不保证选中内屏。没有控制台时看不到输出。不能用它初始化三星面板。测试覆盖 PE 头和合成设备树样本，不能证明手机可启动。

## 获取板级数据

可选执行 sh survey.sh（需 adb），仅查询 SM-N9860。c2q.json 为 Android 实测基线。1440×3088、5888 字节行宽来自压缩缓冲，不能推导 UEFI 物理地址。4 KiB 为 Android 页大小。触摸与笔的坐标上限来自输入事件，不能据此判定芯片或总线。

使用与 N9860ZCSDHYD1 匹配的自有原厂 AP 包，在仓库外解包。若成员带 .lz4 后缀，先用 lz4 -d 解压。安装 dtc 后可自动生成 DTS。每次指定新目录。

~~~sh
python3 inspect_c2q.py dtbo ../dtbo.img out/dtbo
python3 inspect_c2q.py boot ../boot.img out/boot
python3 inspect_c2q.py recovery ../recovery.img out/recovery
~~~

工具按实测分区容量检查上限，扫描未压缩 FDT v17，记录 SHA-256、偏移、长度和 dtc 状态。unchecked 仅通过头部筛选。零命中可能源自嵌套压缩。工具不会根据 board ID 自动选择或合并 overlay，容量匹配也不证明固件适用。

## 真机集成仍需确认

1. 对照 DTB 和 DTBO 中的板号，确定 DRAM、reserved-memory、显示和触摸节点。拒绝套用平板的物理地址。
2. 与 [SM-T970 记录](https://unixnu.com/devices/gts7xlwifi) 和 [SM8250 common](https://github.com/FFT-infra/UniXNU-sm8250-common) 对照，核实三星镜像封装、调试输出和存储布局，再更新 c2q 板级描述。
3. 在可用 UEFI 环境中先核对 GOP 和内存保留区，再评估 XNU。不得将本仓库视为通过真机测试的刷机包。

请勿提交原厂固件、设备标识、分区备份或个人日志。
