# ARM64 Mach-O 入口交接实验

[上游集成路径](UPSTREAM.md) 另有七页测试窗口，以下为三页基础实验。

本实验在 QEMU virt 直接启动路径上运行仓库自带的 [ARM64 测试程序](early/payload.S)。它借用加载器的 EL1 栈，按 AAPCS64 返回。EFI 探针保持独立。没有加载 Apple 内核、iOS 固件或三星启动代码。

## 复测

按 [EARLY.md](EARLY.md) 配置依赖，在仓库根目录运行以下命令。

~~~sh
sh early/build.sh
file out/virt/fixture.macho
python3 -m unittest test_macho
python3 -c 'from qemu_check import boot; boot(512); boot(512, badargs=True); boot(6144)'
~~~

完整回归还应执行 `python3 build_board.py`、`sh build.sh` 和 `python3 qemu_check.py --bios-dir /usr/share/seabios`。在 out 目录查看 virt-512.log、badargs-512.log、high-6144.log。构建时将测试程序编译得到的机器码打包为 Mach-O，再生成汇编字节列表以避免 .incbin 的增量构建缓存问题。每个成品都要包含且仅包含一份与本次测试程序一致的镜像。

## 加载路径

1. [pack_fixture.py](early/pack_fixture.py) 封装 64 位小端 ARM64 MH_EXECUTE。只使用两个无节表的 LC_SEGMENT_64 和一个包含 ARM_THREAD_STATE64 的 LC_UNIXTHREAD。入口 PC 为 0x100000200。
2. [macho.c](early/macho.c) 对这种固定格式做边界检查，包括命令顺序、段偏移、文件范围、权限和入口位置。只运行随构建嵌入的可信测试代码。解析器不负责来源认证，也没有接受外部镜像的命令行接口。
3. [handoff.c](early/handoff.c) 从分配器申请连续三页并清零，复制两个段的文件内容，构建启动参数和测试设备树。[mmu.c](early/mmu.c) 分配十页页表空间，完成映射和指令缓存同步后启用地址转换。
4. 加载器从解析出的 PC 调用程序，x0 指向参数页。程序独立核对虚拟地址、地址转换后的物理页、参数布局、命令行、树长度和部分树内容。随后检查数据初值及零填充区首尾，写回 0x8250 并返回 0xc2。两个值都符合预期才输出 MACHO RETURN OK。

| 虚拟地址 | 内容 | EL1 权限 |
|---|---|---|
| 0x100000000 | Mach-O 头、命令和程序代码 | 读、执行 |
| 0x100001000 | 8 字节初值及零填充 | 读、写 |
| 0x100002000 | 启动参数与最小设备树 | 只读 |

## 参数的含义和限制

字段偏移参考 [XNU xnu-10002.1.13 ARM64 boot.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-10002.1.13/pexpert/pexpert/arm64/boot.h)。测试选用 revision 2、version 2、1024 字节命令行，参数结构共 1152 字节。memSize 只覆盖三个测试页，memSizeActual 为当前分配器登记的内存段长度之和。视频、机型、标志均置零。设备树指针为当前映射的虚拟地址。

按 [公开设备树结构](https://github.com/apple-oss-distributions/xnu/blob/xnu-10002.1.13/pexpert/pexpert/device_tree.h) 构造 108 字节的小样本，仅包含 device-tree 根节点和 chosen 子节点各自的 name 属性。badargs.bin 故意把声明长度减至 107 字节，只有收到程序返回的特定错误码 0xbad 且没有成功标记时才输出 ARGS REJECTED。普通异常或超时算失败。

512 MiB 和 6144 MiB 场景应分别在 0x4021c000 和 0x18000c000 放置测试镜像。两者使用相同虚拟入口。所有数值仅用于虚拟机。尚未处理真实内核集合、重定位、完整 Apple 设备树或真实 XNU 的入口 CPU 状态，也没有针对 SM-N9860 的可刷写产物。
