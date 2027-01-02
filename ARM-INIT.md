# arm_init 连续执行链清单（ARM-INIT）

本文件是 Issue #2 / T-2-arm-init-chain 的依赖清单与结果记录，已按代码评审 r1 的 10 条、r2 的 7 条、r3 的 4 条与 r4 的 2 条 findings 修正并更新到实现 r5：九对象、布局断言、严格链接器与完整指令字契约、固定字面量布局与反向解码的独立预期、阶段化实际代码区间轨迹核对、严格收工契约、串口帧、五例 QEMU 核对、qemu_check 集成、报告阶段 rewind 记录的位置约束、替身子进程的启动方式及文档校正均在本轮范围内。

**唯一报告终点：`arm_init+0x6c4`，即 `bl _thread_bootstrap` 之前。** 到达该点只表示 QEMU 多执行了一段 XNU 启动代码；不等于完整内核、设备或 iOS 启动。`+6c4` 的 BL 在测试镜像中链接到专属测试停点，用停点入口、原 BL 编码和 LR（`arm_init+0x6c8`）联证；线程自举实现未执行。

## 证据等级

| 等级 | 含义 |
|---|---|
| 静态 | 由本轮编译的原始对象、反汇编、重定位记录和已打补丁源码直接读出并逐条核对。 |
| 模拟 | 分析用 Unicorn 原型（平坦映射，从 `_arm_init` 开始）得到的结果，仅用于设计阶段定位，不作为验收证据。 |
| QEMU | 由完整镜像在 QEMU virt 真实连续执行得到的执行轨迹、内存窗口与串口帧；本机 QEMU 11.2.0 五例与 CI QEMU 10.2.1 均实际运行并逐项核对。 |

除特别说明外：偏移均为函数内十六进制；`A`=arm_init，`P`=PE_init_platform，`So`=pe_arm_get_soc_base_phys；调用为 `BL`（BRANCH26）；`GOT` 指 `GOT_LOAD_PAGE21`/`GOT_LOAD_PAGEOFF12` 一对；`PAGE21+PAGEOFF12` 指 ADRP/ADD 或访存一对；`ADDEND` 指紧邻的 `ARM64_RELOC_ADDEND`。

## 构建输入与产物（B）

- 基线与补丁树相同：XNU `d8b80295118ef25ac3a784134bcf95cd8e88109f` 应用 63 个补丁，`xnu_entry.build` 内现有 `compile_arm` 参数，`-O2`，4K 页、native timer、无 PAC、无 boot progress、非 fileset。
- `sources --entry` 在原有 40 个对象类输出之外新增 9 个 Mach-O 对象：`machine_routines_apple`、`debug`、`pe_gen`、`bootargs`、`pe_bootargs`、`pe_identify_machine`、`dt_reader`、`loose_ends`、`cpu_common`。
  - kernel 组：`osfmk/arm/machine_routines_apple.c`、`osfmk/kern/debug.c`、`osfmk/arm64/loose_ends.c`、`osfmk/arm/cpu_common.c`。
  - pe 组：`pexpert/gen/pe_gen.c`、`pexpert/gen/bootargs.c`、`pexpert/arm/pe_bootargs.c`、`pexpert/arm/pe_identify_machine.c`。
  - `dt_reader` 源为 `pexpert/gen/device_tree.c`，按 `xnu_identify.compile_readers` 相同边界仅去掉 `SecureDTEnterEntry` 与 `SecureDTExitEntry`（保留原 `dt_view` 的裁剪方式），输出为 Mach-O 目标文件。
  - 九个新对象改用稳定相对源路径 `xnu-src/<源文件>` 编译，中间对象只含该相对路径（`bootargs.o` 的 `__FILE__` 不再含本机临时路径）；原有 40 个对象与原有镜像不受影响，旧镜像不链接这九个对象。
- `early/arminit_layout.c` 只编译检查（kernel 参数），不登记、不链接、不进 `out/xnu-objects`。它用 `_Static_assert` 对照真实头文件核实 `sizeof`/`offsetof`：
  `cpu_data_t` 0x500、`cpu_data_entry_t` 0x10、`PE_state_t` 0xb0、`clock_frequency_info_t` 0xc8、`ml_topology_info_t` 0x58、`ml_topology_cpu_t` 0x78、`ml_topology_cluster_t` 0x48、`boot_args` 0x480，`MAX_CPUS=8`、`MAX_CPU_CLUSTERS=2`、`CPU_TOPOLOGY_VERSION=1`；此外用 `WIDTH` 断言模型写入/读取字段的宽度（`cpu_data_t`/`cpu_data_entry_t`/`PE_state_t`/`ml_topology_*`/`boot_args` 各字段，含 `cpu_number` 2、`intstack_top` 8、`rtcPop` 8、`rtclock_datap` 8、`cpu_sleep_token` 4、`cpu_pmap_cpu_data.cpu_number` 4、`PE_state_t.initialized` 4、`video` 0x90、`video.v_pixelFormat` 64、`video.v_rotate/v_scale` 1、`boot_args.CommandLine` 1024 与 `deviceTreeLength` 4；r3 补齐 `clock_frequency_info_t` 的 `dec_clock_rate_hz`、`bus_clock_rate_num`、`bus_clock_rate_den`、`bus_to_dec_rate_num`、`bus_to_dec_rate_den`、`bus_frequency_min_hz`、`bus_frequency_max_hz`、`cpu_frequency_min_hz`、`cpu_frequency_max_hz` 九个 64 位字段与 `boot_args.Video` 的 `v_baseAddr`/`v_display`/`v_rowBytes`/`v_width`/`v_height`/`v_depth` 六个成员，各 8 字节），用嵌套 `AT(boot_args, Video.v_baseAddr…v_depth, 0x28…0x50)` 固定 `Boot_Video` 取值位置，并用 `VALUE` 断言 `kBootVideoDepthMask=0xff`、四个 depth 移位 0/8/16/24、`kPEICanHasAssertions/Statistics/DiagnosticAPI=1/2/4`、`CLUSTER_TYPE_*=0/1/2` 及 `MACH_ASSERT && (DEVELOPMENT || DEBUG)` 的默认配置位。`test_xnu_entry.ArmInitHeaderConstraints` 按类型与字段名逐项核对全部 94 个 `WIDTH` 断言，不用数量代替覆盖。
- 构建记录计数（T-2-1 后）：`sources` 输出 41→50（`object` 类 40→49），`early` 文件 95→96，总目标 177→186；cold 98、smp 27、early 10、efi 1 不变。`P_MODULES`/`Q_MODULES` 不扩。
- 旧 40 个对象类输出的 SHA-256 与本轮基线构建完全一致（`mock.adt` 每次随机生成，不参与比较）。

## 3.1 `PE_init_platform`（`pe.o`，0x37c 字节，`vm_initialized=false`）

| 偏移 | 指令与重定位 | 目标 / 分类 | 条件 | 读写与副作用 | 异常 | 证据 |
|---|---|---|---|---|---|---|
| 0xc/0x18 | PAGE21+PAGEOFF12 `_PE_state` | 真实全局 | 首条 | 读 `initialized`（0 时不跳过初始化） | — | 静态 |
| +0x28 | BL `_pe_arm_init_interrupts` | 真实（间接依赖 `_io_map` 尾跳） | 仅 `vm_initialized=true` | **本轮未走** | — | 静态 |
| +0x3c | B（尾跳）`_pe_arm_init_debug` | 真实；在测试镜像中链接到**停点 6** | 仅 `vm_initialized=true` | **本轮未走** | — | 静态 |
| +0x40 | BL `_ml_page_protection_type` | 真实（routines.o） | 无条件 | 返回 0 | — | 静态 |
| +0x44/0x48 | PAGE21+PAGEOFF12 `_PE_state` | 真实全局 | 无条件 | 写 `PE_state` 参数字段 | — | 静态 |
| +0x4c/0x60 | PAGE21+PAGEOFF12 `_page_protection_type` | 真实全局（pe.o Z） | 无条件 | +0x60 写入 0 | — | 静态 |
| +0x54/0x58 | PAGE21+PAGEOFF12 `l_.str.17` | 常量串 `BBBBBBBBGGGGGGGGRRRRRRRR` | — | +0xc0 `strlcpy` 源 | — | 静态 |
| +0xc0 | BL `_strlcpy`（`strings.o`） | 真实 | 无条件 | 写 `PE_state.video.v_pixelFormat`（字段容量 64） | — | 静态 |
| +0xc8/0xcc | ADDEND 0x98（152） + PAGE21 + PAGEOFF12 `_PE_state` | 真实全局 | 无条件 | 取 `&PE_state + 0x98`（`deviceTreeHead` 地址）；+0xd0/+0xd4 从该地址读取 `deviceTreeHead` 与偏移 +0x10 的 `deviceTreeSize`，供 +0xd8 `SecureDTInit` 使用 | — | 静态 |
| +0xd8 | BL `_SecureDTInit`（dt_reader.o） | 真实 | 无条件 | 唯一 dt_reader 状态：写 `DTRootNode`、`DTSize`、`DTEnd`、`DTInitialized`；不解引用树 | — | 静态 |
| +0xe0 | BL `_pe_identify_machine` | 真实（pe_identify_machine.o） | 无条件 | 写时钟、SoC 三项；见下 | 断言在识别 +0x350、+0x368 | 静态 |
| +0xf8…+0x14c | PAGE21/PAGEOFF12 `name`/`device-tree` → `SecureDTFindEntry`、`SecureDTGetProperty`、`_gTargetTypeBuffer`、`_memmove` | 真实 | 两组查找（+0xf8、+0x16c） | 根 `target-type` 经 `SecureDTFindEntry`/`find_entry` 写 `startingP`，复制 min(size,16) 后末字节清零 | 复制为 0 长度时跳过 `memmove` | 静态 |
| +0x16c…+0x1c0 | 同上，串 `model`、`_gModelTypeBuffer` | 真实 | 同上 | 根 `model` 复制，上限 32，末字节清零 | — | 静态 |
| +0x1dc | BL `_SecureDTLookupEntry`（`l_.str.22`=`/chosen`） | 真实 | 无条件 | 在局部 `cur` 上按组件与子节点查找，只更新局部结果，**不写 `startingP`** | 失败不 panic（此处忽略返回值） | 静态 |
| +0x1fc、+0x244、+0x298、+0x2ec、+0x334 | BL `_SecureDTGetProperty` | 真实 | 条件（5 个属性） | 查 `debug-enabled`、`firmware-version`、`system-firmware-version`、`unique-chip-id`、`dram-vendor-id` | 本轮 ADT 均缺，不复制 | 静态 |
| +0x204→+0x230、+0x2f4→+0x320、+0x33c→+0x368 | B 条件边 | 真实 | 属性缺失时取跳转边 | 跳过 +0x22c、+0x31c、+0x364 的 `memmove`（目标 `_debug_enabled`、`_gPlatformECID`、`_gPlatformMemoryID`） | 三处汇合点各一次，不弹栈 | 静态 |
| +0x24c→+0x284、+0x2a0→+0x2d8 | B 条件边 | 真实 | 属性缺失 | 目标 0x284、0x2d8 非观测候选（对应未走 `memmove` +0x278、+0x2cc，写入 `_iBoot_version`、`_iBoot_Stage_2_version`） | — | 静态 |
| +0x1e4→+0x368 | B 条件边 | 真实 | 仅 `/chosen` 缺失时取，本轮未走 | 直达 +0x368 | — | 静态 |
| +0x368 | BL `_pe_init_debug` | 真实（pe_gen.o） | 无条件（汇合后） | 4 个参数调用点；`debug_enabled=0` 跳过 `diagnostic_api`，实际解析 `assertions`、`statistics`、`cpu-factor`；写 `_gPEKernelConfigurationBitmask`；缺 `cpu-factor` 再查根 `target-is-fpga`，两者均缺使 `debug_cpu_performance_degradation_factor` 保持初值 1 | — | 静态 |
| +0x36c | 返回点 | — | — | 返回到 A+0x5c0 之前 | — | 静态 |
| +0x350、+0x368（识别内） | `Assert` 调用 | 真实 | 查 `/cpus`、建迭代器失败 | 本轮成功，不进入 | 断言 | 静态 |

`pe_identify_machine`（`pe_identify_machine.o`，`__text` 起点，大小 0x36c）：

| 偏移 | 目标 / 分类 | 说明 | 证据 |
|---|---|---|---|
| +0x1c | BL `_pe_arm_get_soc_base_phys` | 真实（同对象 +0x36c） | 静态 |
| +0x28/0x30 | GOT `_gPEClockFrequencyInfo` | 识别函数先清结构，再按唯一 running 的 cpu0 写三组频率；`bus_to_cpu_rate_num/den = (2H/B)/2`（24/2），`bus_to_dec_rate = 1/(B/T)`，其余保持清零 | 静态 |
| +0x38/+0x3c、+0x58/0x5c | 串 `l_.str`=`/cpus`、常量 `lCPI0_0` | 查找路径串；16 字节常量（`100000000`、`400000000` 等） | 静态 |
| +0x70、+0x84、+0x98、+0x108 | `SecureDTLookupEntry("/cpus")`、`SecureDTInitEntryIterator`、`SecureDTIterateEntries` | 枚举 `/cpus` 子节点 | 静态 |
| +0xa4…+0xe4 | 串 `l_.str.3`…`l_.str.10` | 依次为 `state`、`running`、`timebase-frequency`、`bus-frequency`、`memory-frequency`、`peripheral-frequency`、`fixed-frequency`、`clock-frequency` | 静态 |
| +0x124、+0x154、+0x19c、+0x1f0、+0x238、+0x280、+0x2bc | BL `_SecureDTGetProperty` | 读上述 CPU 属性；本轮仅 cpu0 `running` | 静态 |
| +0x13c | BL `_strncmp`（`strncmp.o`） | 比较 `state` 与 `running` | 静态 |
| +0x2f0/0x2f8 | PAGE21+PAGEOFF12 `lCPI0_1` | 16 字节常量（2/1） | 静态 |
| +0x33c/+0x340、+0x344/+0x348 | 串 `l_.str.1`=`pe_identify_machine.c`、`l_.str.2`=`err == kSuccess` | 断言消息串（不是 So 调用） | 静态 |
| +0x350、+0x368 | BL `_Assert` | 查 `/cpus` 失败与建迭代器失败时进入；本轮均成功，不进入 | 静态 |

`pe_arm_get_soc_base_phys`（`So`，同对象 +0x36c，长 0xb8）：+0x0c/+0x10 串 `name`，+0x14/+0x18 串 `arm-io`，+0x20 BL `_SecureDTFindEntry`（普通调用，非尾跳；内部尾调用 `find_entry`）；+0x2c/+0x30 读 `_gPESoCDeviceType`，非空时 +0x38/+0x3c 读 `_gPESoCBasePhys` 返回；+0x50/+0x54 串 `device_type`，+0x60 BL `_SecureDTGetProperty`，+0x68/+0x6c 取 `_gPESoCDeviceTypeBuffer` 地址，+0x78 BL `_strlcpy`（容量 32）复制设备类型，+0x90 写 `_gPESoCDeviceType` 指针；+0x80/+0x84 串 `ranges`，+0x94 BL `_SecureDTGetProperty`，+0xa0/+0xa4 把 ranges 第二个 uintptr_t 写入 `_gPESoCBasePhys`（本轮 0x17000000）。三个 SoC 全局在 `pe_identify_machine.o` 的 `__bss`；`_gSocPhys`/`_gPicBase`/`_gTimerBase` 在 `__common`，本轮未写。

## 3.2 `arm_init`（`arm_init.o`，0xab4 字节）

`_arm_init` 为私有外部符号（private extern），在测试镜像中入口位于 `V+0x38780`。

| 偏移 | 指令与重定位 | 目标 / 分类 | 条件 | 读写与副作用 | 异常 | 证据 |
|---|---|---|---|---|---|---|
| +0x28 | BL `_arm_set_kernel_tbi`（调用点编码 `0x94000000`） | 真实（`arm_vm_init.o`）；被调函数自身是单 `ret`（0xd65f03c0），调用点仍是 BL；TTB 辅助 16 字节取 `machine.o` 的 `_set_mmu_ttb` | 无条件 | 调用后无副作用（被调函数只返回；原实现被裁剪） | — | 静态 |
| +0x2c…+0x64 | GOT `__mh_execute_header`、`section$start/end$__TEXT$__thread_starts`、PAGE21 `_static_kernelcache` | 合成 Mach 头与空表（起止相等，不跑链修复）；`_static_kernelcache` 初值 0 | 无条件 | 读表首尾比较得 0；`_static_kernelcache` 保持 0 | — | 静态 |
| +0x53c…+0x574 | +0x53c BL `_PE_set_kc_header`；+0x540…+0x55c GOT `_segLOWESTKC`/`_segHIGHESTKC`/`_segLOWESTROKC`/`_segHIGHESTROKC`；+0x574 BL `_kernel_collection_adjust_mh_addrs` | fileset 分支；`HAS_APPLE_PAC`、fileset 不在本构建路径 | 仅在 [0xf4,0x578) 的 fileset 分支内 | **本轮不执行**（[0xf4,0x578) 整段填 BRK，含 +0x53c…+0x574） | — | 静态 |
| +0x578/+0x584 | GOT `_vm_kernel_slide` | 真实全局（arm_vm_init.o） | 无条件 | 读改写（初值 0 → V−LINK）；写入保持 | — | 静态 |
| +0x58c/0x590 | PAGE21+PAGEOFF12 `_const_boot_args` | 真实全局（arm_init.o 的 `__const`） | 无条件 | 取地址 | — | 静态 |
| +0x598 | BL `_memcpy`（bcopy.o，与 `_memmove` 共址于节内 +0x10） | 真实 | 无条件 | 复制原参全部 1152 字节到 `_const_boot_args`；**复制入口 Cpy 计一次** | — | 静态 |
| +0x59c | PAGE21 `_BootArgs` | 真实全局（`__const`） | 无条件 | 写 `_BootArgs = &_const_boot_args` | — | 静态 |
| +0x5a0/0x5a8 | GOT `_percpu_slot_cpu_data` | 真实全局（cpu_common.o `__percpu`，大小 0x500，即 `BootCpuData` 的 per-cpu 槽） | 无条件 | x19 指向该槽；后续读写用它 | — | 静态 |
| +0x5b0 | BL `_cpu_data_init`（cpu.o） | 真实 | 无条件 | 按 `cpu_data_init` 写初值：flags=0、AST=0、int_state=0、cache_dispatch=0、rtcPop=`0xffffffffffffffff`、rtclock_datap=`&RTClockData`、signal=`SIGPdisabled`(0x80000000)、sleep_token=`0x50535553`、pmap cpu_number=`0xffffffff`，idle/reset/phys/cluster/coresight 等清零、`cpu_cluster_type=CLUSTER_TYPE_SMP` | — | 静态 |
| +0x5bc | BL `_PE_init_platform` | 真实（pe.o）；进入 P | 无条件 | 见 3.1 | 断言在 P 内 | 静态 |
| +0x5c0 | BL `_configure_timer_apple_regs` | **空函数**（machine_routines_apple.o，单 ret） | 无条件 | 无 | — | 静态 |
| +0x5c4 | BL `_wfe_timeout_configure` | 真实（routines.o） | 无条件 | 经 `_PE_parse_boot_argn` 读 `wfe_events_sec`（缺省 10⁶，限 [1,10⁶]）与时基；写 `_arm64_eventi`（u32，初值全 1），由 flsll 公式得 e | — | 静态 |
| +0x5c8 | BL `_wfe_timeout_init` | 真实（routines.o，事件流设置已内联） | 无条件 | 内部 +0x10/+0x1c 读改写 `CNTKCTL_EL1`（原值 OR (e<<4) OR 15）；`eventi>=64` 转 +0x50 panic | 本轮不 panic | 静态 |
| +0x5cc | BL `_configure_misc_apple_boot_args` | **空函数**（单 ret） | 无条件 | 无 | — | 静态 |
| +0x5d4 | BL `_configure_misc_apple_regs` | **空函数**（单 ret，参数 true） | 无条件 | 无 | — | 静态 |
| +0x5d8/0x5dc | PAGE21+PAGEOFF12 `l_.str.2`=`/chosen` | 真实常量串 | 无条件 | +0x5ec `SecureDTLookupEntry` 的串地址 | — | 静态 |
| +0x5ec | BL `_SecureDTLookupEntry` | 真实（dt_reader.o） | DEVELOPMENT，无条件 | 只读树并返回局部结果，不修改 `startingP`；`startingP` 保持此前 `SecureDTFindEntry`/`find_entry` 最后设置的值 D+根 name 属性之后 | 失败走 +0x5f4→+0xa18→+0xa50→+0xaac→+0xab0 BL `_panic`（停点 2） | 静态 |
| +0x60c | BL `_SecureDTGetProperty`（`l_.str.4`=`xnu_platform_stall`） | 真实 | 非条件；属性存在才写 | 当前 ADT 无该属性，跳过 +0x628 GOT 写 `_xnu_platform_stall_value` | — | 静态 |
| +0x630 | BL `_platform_stall_panic_or_spin`（debug.o） | 真实 | 无条件 | 读停顿值按位测试；为 0 直接返回（另可 +0x30 paniclog 后 WFE 或 +0x50 panic） | 本轮返回 | 静态 |
| +0x638/0x640 | GOT `_PAGE_SHIFT_CONST` | 真实全局（arm_vm_init.o） | 无条件 | 写 u32 = 12（经 GOT） | — | 静态 |
| +0x644/+0x64c | PAGE21+PAGEOFF12 `_page_shift_user32` | 真实全局（arm_init.o `__common`） | 无条件 | 直接写 u32 = 12（`ARM_PGSHIFT`） | — | 静态 |
| +0x654 | BL `_ml_parse_cpu_topology`（routines.o） | 真实 | 无条件 | 读 `cpus`/`cpumask` 与 ADT `/cpus`；写 `_topology_info`、`_topology_cpu_array`、`_topology_cluster_array`、`_cluster_offsets`，写 `TPIDR_EL0`/`TPIDRRO_EL0`；`_cpu_config_correct` 同给或屏蔽启动核才清零，本轮保持 true；断言/panic 在 +0x848、+0x8c0…+0xb84 | — | 静态 |
| +0x658 | BL `_ml_get_boot_cpu_number` | 真实 | 无条件 | 读拓扑，返回启动 CPU 编号（叶函数） | — | 静态 |
| +0x65c/0x660 | GOT `_master_cpu` | **测试存储**（processor.c 缺 `mach/processor.h`） | 无条件 | 写 `master_cpu`（非零哨兵）为从输入拓扑推出的启动 CPU 编号（本轮 0），随后回读 | — | 静态 |
| +0x670 | BL `_ml_get_max_cpu_number` | 真实 | 无条件 | 读拓扑最大号（叶函数） | — | 静态 |
| +0x67c/0x688 | GOT `_intstack_top` | **测试地址**（`V+0x36000`，与启动一致；地址即栈顶，不再解引用） | 无条件 | 读 GOT 槽值后直接使用 | — | 静态 |
| +0x680/0x690 | GOT `_excepstack_top` | **测试地址**（`V+0x32000`） | 无条件 | 同上 | — | 静态 |
| +0x684/0x698 | GOT `_CpuDataEntries` | 真实全局（cpu_common.o `__common`，`cpu_data_entry_t[8]`） | 无条件 | 表基址 | — | 静态 |
| +0x68c | 重读 `master_cpu` | 测试存储 | 无条件 | 取编号 i=启动 CPU 编号（本轮 0），作为表索引 | — | 静态 |
| +0x694 | `str` 到 `BootCpuData+0x18`（`intstack_top`） | 真实全局（percpu 槽） | 无条件 | 写 `V+0x36000` | — | 静态 |
| +0x69c | `str` 到 `BootCpuData+0x10`（`istackptr`） | 真实全局 | 无条件 | 写 `V+0x36000` | — | 静态 |
| +0x6a0/+0x6a4 | ADDEND 8 + PAGE21/PAGEOFF12 `_const_boot_args` | 复制体的 `virtBase`/`physBase` 地址（+8 加数配对） | 无条件 | 取复制参数 `virtBase`、`physBase` | — | 静态 |
| +0x6a8 | 半字写 `BootCpuData+0x0`（`cpu_number`） | 真实全局（percpu 槽） | 无条件 | 写 u16 编号 0 | — | 静态 |
| +0x6b4 | `str` 到 `BootCpuData+0x20`（`excepstack_top`） | 真实全局（percpu 槽） | 无条件 | 写 `V+0x32000` | — | 静态 |
| +0x6c0 | `STP` 写 `CpuDataEntries[i]` 起始的 16 字节 | 真实表项：先物理后虚拟 | 无条件 | 写 `(physBase + C − virtBase, C)`，C=`K(percpu_slot_cpu_data)`，i 为从输入推出的启动 CPU 编号（本轮 0）；`CpuDataEntries` 为 `cpu_data_entry_t[8]`（0x80 字节），其余 7 项不变 | map 例在此写异常：ELR=`A+0x6c0`，FAR=`V+M`，ESR=`0x96000046` | QEMU |
| **+0x6c4** | BL `_thread_bootstrap` → **停点 1** | **停止点** | — | 不执行线程自举实现；LR=`A+0x6c8` | — | 静态 |
| +0x6d0 | BL `_machine_set_current_thread` | 真实可用（cswitch.o） | 未执行 | 设置线程寄存器 | — | 静态 |
| +0x6d8 | BL `_cpu_bootstrap` | **空函数**（单 ret） | 未执行 | 无 | — | 静态 |
| +0x6dc | BL `_rtclock_early_init` | 可编译（rtclock.o） | 未执行 | 注册时基回调 | — | 静态 |
| +0x6e8 | BL `_kernel_debug_string_early` | 当前参数编译失败（kdebug.c 类型冲突、缺头） | 未执行 | — | — | 静态 |
| +0x6ec | BL `_kernel_startup_bootstrap` | `startup.c` 缺 `mach/thread_act.h`，且需整内核链接启动表 | 未执行 | — | — | 静态 |
| +0x70c、+0x770 | `PE_parse_boot_argn` | 未执行（+0x6f8…+0x780 远端摘要补列） | 未执行 | — | — | 静态 |
| +0x6f0、+0x6f4、+0x6f8、+0x730、+0x758、+0x780 | `timer_call_init`、`cpu_init`、`processor_bootstrap`、`PE_get_default`、`nanoseconds_to_absolutetime`、`arm_vm_init` | 未逐项分析，均未执行 | 未执行 | — | — | 静态 |

### arm_init 断言与 panic 位置（未进入）

- `master_cpu >= 0 && master_cpu <= ml_get_max_cpu_number()`：负数或超界到 `A+0x9d0`，再 `+0x9e4` BL `_Assert`（停点 3）。
- `ml_parse_cpu_topology`：`+0x848`、`+0x8c0` 至 `+0x980` 每 0x18 一个 Assert；panic 在 `+0x99c/0x9c4/0x9ec/0xa14/0xa3c/0xa64/0xa94/0xac4/0xaf4/0xb24/0xb54/0xb84`；`ml_readprop` 在 `+0x74`/`+0xdc`，另有 DT 边界 panic。
- `/chosen` 查找失败链：`+0x5f4 → +0xa18 → +0xa50 → +0xaac → +0xab0` BL `_panic`（停点 2），`LR=A+0xab4`。`A+0xab4` 与 `_arm_init_cpu` 同址；reloc 例只核对 LR 等于该值，未进入该 PC。
- `wfe_timeout_init`：`eventi>=64` 转 `+0x50` panic。

## 3.3 条件编译、未走路径与编译失败

- `HAS_APPLE_PAC` 代码和 `boot_progress_init` 不在本构建中。`[0xf4,0x578)` 是 fileset 分支，静态内核缓存不走；测试镜像只保留 `[0,0xf4)`、`[0x578,0x6c8)` 及断言可达尾部 `[0x9d0,0x9e8)`、`[0xa18,0xa28)`、`[0xa50,0xa68)`、`[0xaac,0xab4)`，其余位置填 BRK。
- 平台要求：EL1、MMU 已开、可访问 `CNTKCTL_EL1`。端点之前不需要中断控制器、串口或其它外设。
- 无法编译的原因：`thread.c`、`startup.c` 缺 `mach/thread_act.h`；`processor.c` 缺 `mach/processor.h`；`timer_call.c` 缺 `mach/resource_notify.h`；`kdebug.c` 有类型冲突及缺头。当前工具链没有 MIG。`data.s` 可用已有 `assym.s` 的生成目录与现有汇编参数编译（含 `RTClockData` 和两个栈顶），本轮仍按仅取地址、复用既有栈布局保留占位，不引用其实现。

## 入口与测试布局（L，已实现）

以 `early/cold.S`、`xnu_bootstrap.relocate(cold=True)`、`xnu_cold.helper/read_constants/vm_setup` 和 `xnu_platform.platform_args` 为准，单独生成（不修改现有文件）：

| 偏移 | 职责 |
|---|---|
| 0…0x1000，0x1000…0x4000 | 合成 Mach 头（静态、非 fileset），测试 EL1 入口（x0=R+0x9000）；`thread_starts` 为明列空表（起止相等），不跑链修复 |
| 0x4000…0x8000，0x8000…0x9000 | `start.o` 真实 `__start` 至冷返回，保留低向量与分支；`machine.o` 的 `set_mmu_ttb` 16 字节 |
| 0x9000…0x9480，0xa000…0xa010，0xb000…0xc000，0xc000…0x10000 | 原参、测试 `sysreg_restore`=TCR 与 `cpu_ttep`=0、测试向量（16×128，EL1t 同级同步取槽 0）、当轮 `clock32` 嵌入树 |
| 0x10000…0x2c000，0x2c000…0x32000，0x32000…0x36000 | 按 `arm_vm_init.o` 和 assym 校验的测试页表池 28×4 KiB、异常栈预算、向下中断栈；保护字位于 0xfff8（池前）、0x2c000（池尾与异常栈底）、0x32000（异常栈顶与中断栈底）、0x36000（中断栈顶），不覆盖有效栈；停点 SP 由帧字段核对 |
| 0x36000…0x38780，0x38780…0x39234 | 保留及保护；`A` 大小 0xab4；仅上述可达片段，其余填 BRK，所有分支与保留区出边经静态核对（唯一例外是 0x38 的 TBZ 指向被裁掉的 fileset 分支入口 0xf4，该路径对本输入不执行，运行轨迹会拒绝该空洞） |
| 0x39400…0x50000，0x50000…0x60000，0x60000…0x7c000，0x7c000…0x80000 | 代码/只读常量预算、连续可写全局窗 `W`、独立输出缓冲预算（报告栈底 0x60100、行缓冲 0x60408/0x60510、帧缓冲 0x60510/0x60610 的保护字，均在窗口外）、GOT/空表/停点及报告程序预算 |

停点表共 7 项，依次为停点 1 `_thread_bootstrap`、停点 2 `_panic`、停点 3 `_Assert`、停点 4 `_kprintf`、停点 5 `_paniclog_append_noflush`、停点 6 `_pe_arm_init_debug`、停点 7 `_io_map`（均不可返回）；`_startup_phase` 为测试存储槽。

测试代码只出现在入口前、异常向量、停点和停止后的记录输出；不在主机侧改写客体寄存器、内存或 PC。`_strlen` 在 `strnlen.o` 的 `__text` 节内 +0xc0，其函数内 +0x10（即节内 +0xd0）的 `adr x3` 指向节首，链接器必须保留节首掩码及其与 `_strlen` 的相对布局，不能只截函数体。`intstack_top`、`excepstack_top` 的 GOT 槽值就是栈顶地址，取出后直接使用，不再解引用。

### 边界保护字（F6）

`early/arminit.S` 在八个位置放 8 字节保护字 `0x5a5aa5a55a5aa5a5`：`0xfff8`（页表池前）、`0x2c000`（池尾与异常栈底）、`0x32000`（异常栈顶与中断栈底）、`0x36000`（中断栈顶）、`0x60100`（报告栈底）、`0x60408`（报告栈顶/行缓冲低边界）、`0x60510`（行缓冲高边界/帧缓冲低边界）、`0x60610`（帧缓冲高边界）。它们都在 `W` 窗口之外，不覆盖有效栈：实际停点栈深只用到 0x35d90 以上，报告程序栈远高于 0x60100。报告程序按 8 字节整字与 `GUARD_MAGIC` 比较，把 8 位命中掩码作为帧字段 `guards` 输出（全好为 `0x00000000000000ff`），主机先核对 ELF 初值、再核对帧字段。当前测试的覆盖范围是：ELF 核对翻转八个保护字各自的首字节均被拒；帧协议逐位翻转 `guards` 的 8 个位均被拒；保护字整字比较由报告程序执行。并未对每个保护字的全部 8 个字节逐一翻转，这里不作超出实际测试的声明。

### 进程收工规则（F1）

`boot()` 先 `build_manifest.require`，再读取本轮镜像并调用 `check_elf` 反解确认（同时绑定 ELF `.report` 节的实际结束地址）后才启动进程。守护循环在总时限内用 selector 并行排空 stdout 与 stderr；只有串口帧出现 `ARM-INIT-END\n` 且轨迹文件最后一条完整行的入口 PC 为 `REPORT_END`（`0x4007cc40`），并确认子进程仍存活、两路管道未关闭且稳定一个观察周期（0.05 秒）后，才向 QEMU 发送 `SIGTERM`。若两路管道在发信号前都到达 EOF，则按自行退出路径等待子进程退出。两种结束严格区分：

1. 自行退出：退出码必须为 0 且 stderr 必须为空；
2. 主动 `SIGTERM`：退出码必须为 0，stderr 必须整体等于 `qemu-system-aarch64: terminating on signal 15 from pid <本进程 pid> (<发送者进程名>)\n`（前缀、原始名字字节与单个 `)\n` 后缀逐字节比较，名字字节本身不含 LF 时即单行）；空诊断、缺失行尾、多一个 LF、额外字节、错误 pid、错误信号或 stderr 噪声一律拒绝。

括号里的名字是**发送信号的本进程**的进程名，由 QEMU `qemu_kill_report` 调 `qemu_get_pid_name(shutdown_pid)` 得到，不是 QEMU 自己的名字：Linux（CI QEMU 10.2.1）用 `g_file_get_contents` 读整个 `/proc/<pid>/cmdline`，`printf("%s")` 止于第一个 NUL，所以打印的是本进程 `argv[0]` 的**原始字节**（CI 以 `python3 -m unittest -v` 启动时为 `python3`）；macOS（本机 QEMU 11.2.0）没有 `/proc`，`qemu_get_pid_name` 返回 NULL，输出固定写法 `<unknown process>`。实现按同一来源在运行时从自己的 `/proc/self/cmdline` 取首字段原始字节，用**按字节比较整行**的方式核对：固定前缀、已知本进程 pid、该首字段原始字节、固定后缀 `)\n`，`data == prefix + name + suffix`。因此**不限制字符集**、**不排除括号**、**不设 128 字节上限**，只保留整条诊断 4096 字节的总量上限（`SENDER_DIAGNOSTIC_LIMIT`，与 stderr 捕获上限一致）；缺行尾、多一个 LF、任何多余字节都由前缀加原始名字字节加 `)\n` 后缀的整行字节相等比较拒绝。名字部分是该首字段的原始字节，因此名字本身含 LF 时整行内部可以出现 LF，这里只承诺上述三段精确匹配，不再声称“唯一行尾”。无法读取 `/proc/<pid>/cmdline`（无 `/proc` 的平台或读取失败）时只允许 QEMU 的固定写法 `<unknown process>`；能读取时允许首字段原始字节（首字段为空则允许空名字，对应 QEMU 输出 `()`；同一行中后续参数不参与），非 UTF-8 字节原样保留。测试覆盖：中文路径、带括号路径、154 字节以上路径均被接受；错误名字、错误 pid、错误信号、多余字节、多一行均被拒绝；`/proc` 缺失、首字段为空、多参数与长名字、非 UTF-8 字节的 `_sender_names` 回退与解析，以及经替身进程以原始字节写出中文/括号/长名字诊断的 `boot()` 路径。CI 日志不打印 stderr 原文，故 10.2.1 的原始行未直接展示，只能由本规则的严格校验在 CI 通过来印证。

`arm` 串口输出拒绝任何 `\r`，只接受客体按约定发出的 LF 行尾，不做全局 CR 删除；帧后余字节、非 ASCII、非 0 退出、超时、需要强杀或缺失 `REPORT_END` 一律失败。替身测试把 QEMU 替身写成普通 Python 源文件，由测试里的 Popen 包装器以 `[sys.executable, 替身路径, 其余原参数]` 启动真实子进程，不再把解释器写进 shebang，也不再靠 `PATH` 找到替身：解释器路径含空格或括号（例如 `test (copy)/bin/python3`）时解析仍然正确，`PATH` 中同名程序被调用次数为零（`test_boot_fixture_ignores_path_decoy` 每次运行都用含空格与括号的解释器符号链接与只记次数的同名后备程序复核，`test_boot_process_contract` 的 `PATH` 前置目录里不再有可执行的替身）。替身在输出任何字节之前就安装最终的信号处理方式（合法处理器、静默退出处理器或 `SIG_IGN`），每个用例都读取替身写出的实际退出码与是否收到信号，而不依赖固定短延时排序；覆盖合法收工（运行时允许的全部发送者写法）、缺行尾、多 LF、额外字节、错误 pid、空 stderr、错误进程名、stderr 噪声、自行退出 0（stderr 空）、自行以 7 退出、帧插 CR、帧后余字节、无输出 exit 7、仅尾标记、延迟写轨迹后正常收工、缺 `REPORT_END` 超时、忽略 `SIGTERM` 与纯静默挂起。相关测试在本机连续运行 20 次全部通过。

### 轨迹与 `cpu_io_recompile`（F5）

`parse_trace` 先逐行校验原始文本：必须以 LF 结尾、无 `\r`、无空行和未知行；只允许 CPU 0 的 `Trace` 行（格式 `Trace 0: 0x<host> [<f1>/<PC>/<f3>/<f4>]`，可带 QEMU 11.2 追加的符号名）、紧邻配对的 `Stopped execution of TB chain before 0x<host> [<PC>]` 与 `cpu_io_recompile: rewound execution of TB to <16hex PC>`。**PC 位数**：`Trace` 行与取消行的 host 和客体 PC 正则接受**变长十六进制**（可省略低位前导零），按数值解析和比较；rewind 目标固定为 16 位十六进制。所有客体 PC（`Trace`、取消行 PC、rewind 目标）必须 4 字节对齐。取消配对按原始字符串严格比较 host 地址，不做大小写折叠，错配即拒绝。校验原始行后只调用一次 `xnu_smp.trace_events` 完成取消/重试配对，不另写配对逻辑，也不修改 `xnu_smp.py`。随后用**一条单向的六阶段顺序**约束全部 TB（观测点与可忽略 TB 都受约束；进入后一阶段不能回到前一阶段，且高别名 TB 只能出现在 `A:entry` 观测之后）：局部低位入口链 → A 入口之后的高位执行 → 停点或向量 → 捕获 → 低位报告 → 结束。每个阶段只接受该阶段的真实代码区间（低位/高位别名分别限定）：入口阶段为 entry stub `[0x1000,0x1020)`、`start.o` 实际文本 `[0x4000,0x4000+len(start_text))`、TTB 16 字节；高位阶段为已放置函数的真实函数体（不含对齐 NOP 填充）和保留的 A 六段；停点/向量阶段为停点表 7 个 8 字节表项与向量入口 `[V+0xb000,V+0xb004)`；捕获阶段为高别名 `trap_entry` `[V+0x7c880,V+0x7c89c)`、`stop_entry..identity` `[V+0x7c8c0,V+0x7c90c)` 与低位 `identity_entry` `[0x4007c90c,0x4007c96c)`；报告阶段为最终 ELF 符号表给出的 `.report` 指令函数区；结束阶段为低 `report_end` 桩 `[0x4007cc40,0x4007cc48)`。**报告程序的指令区与只读数据区分离**：链接脚本把 `.text`/`.text.*`/`.rodata`/`.rodata.*` 合入同一个 `.report` 节，因此 `report_code_layout` 从最终 ELF 的 `.symtab` 读取 `.report` 内的 `STT_FUNC` 符号作为可执行区间（本机为 `report_main`/`hash_region`/`text`/`field`，即 `[0x4007d000,0x4007d854)`），并要求 `$d` 映射符号与 `STT_OBJECT`（`GUARD_ADDR`、`HEX`）不与指令区重叠；`check_elf` 把已绑定的报告代码结束地址与代码区间和本次解析结果逐项比较、不一致即拒绝，并每次重新写入节结束地址与数据起始地址（这两项按当前 ELF 重新赋值，不做与上次结果的交叉比较），区间不写成预算常量。`.report` 的只读数据（例如 `R+0x7d858` 的 `$d.1`/`GUARD_ADDR` 与 `R+0x7d98c`）不属于任何可执行区间，直接或带 rewind 的 TB 都被拒绝；rewind 目标必须落在报告指令函数区间内且紧跟同 PC 的 `Trace` 行。**rewind 记录按位置单独约束**：`parse_trace` 保留每条 `cpu_io_recompile` 记录在投影事件序列中的位置（其前面已投影的 `Trace` 事件条数），`verify_trace` 按该位置核对当时所处阶段，只有低位报告阶段（报告阶段开始之后、`report_end` 之前）允许出现 rewind 记录，紧随其后的执行尝试是否被相邻 `Stopped` 行抵消都不影响这项检查；报告阶段内“rewind 行 + 同 PC `Trace` 行 + 配对 `Stopped` 行”的三行组合仍然接受且投影事件数不变。因此把该三行组合插在首条低位事件之后、高位阶段、停点或向量之后、捕获阶段或 `report_end` 之后，五例全部因 `TB rewind outside the report stage` 被拒绝（`test_trace_rewind_keeps_its_place_and_needs_the_report_stage`）。观测点也按标签映射到阶段并核对落在该阶段真实代码区间，缺失或倒退一律拒绝。填充（如高地址 `+0x7cb80`、`trap_entry` 后填充、函数间 NOP `+0x395cc`）、常量字面量（如高地址 `+0x7cb00`）、另一别名（高地址 `+0x7cc40`、低/高别名混用）与对齐错误（如 `R+0x7d001`、`V+A+0x6c6`）全部拒绝；首个低位事件后插入高别名捕获地址 `V+0x7c8c4`、五例在停点或向量之后插入 `V+A+0x4` 均因进入后一阶段后回到前一阶段或区间不符被拒绝；正向样本不再在 A 之前插入停点地址，改为 A 入口之后的高位可忽略 TB。**跨阶段例外**：合法执行在捕获阶段内部从高别名停点/trap 桩切到低位 `identity_entry`（页表切换发生在 `stop_entry..identity` 的 `br x25` 之后），本实现把两种别名都限定在“捕获”阶段并限定到上述具体地址区间，因此不需要任何跨阶段例外；`arm_initreloc`、`arminitmap`、`arminittree` 三个负例显式拒绝观测到 `A+0x6c4`、停点 1 或成功标记；正例允许 `+0x6c4` 作为保留区内可忽略 TB。它不进入观测点集合，不会造成观测点重复或丢失（本机 11.2.0 实测约 14 万行，配对后事件数不变；CI 10.2.1 同样通过）。轨迹文件末行换行必须完整，截断直接拒绝。

## T-2-2 实现（含 r3、r4、r5 返工）

- 文件：`xnu_arminit.py`（严格链接器、固定布局、固定字面量独立模型与反向解码、串口帧解析、阶段化原始轨迹解析、QEMU 启动与严格收工核对）、`early/arminit.S`（入口/向量/报告与停点骨架，数据由构建脚本替换）、`test_xnu_arminit.py`（主机模型、契约变异、五类生成器变异、阶段轨迹与五例真实快照）、`build_manifest.py` 新增 `arminit` 阶段（`sources → cold → smp → arminit → early → efi`）、`.github/workflows/check.yml` 在 `xnu_cold` 之后执行 `python3 -c "import xnu_arminit; xnu_arminit.build()"`。
- 清单：`arminit` 阶段 5 个 `image-adt` 目标（`out/virt/arminit.elf`、`arminitargs.elf`、`arminitmap.elf`、`arminitreloc.elf`、`arminittree.elf`），选项集合为空；输入 = 本轮早期文件 97 + `out/xnu-objects` 49（O2）+ `out/integration/mock.adt`（由 `sources` 阶段生成，非 `build_board.py`） + `P_MODULES` 16 个 `.py` + `xnu_arminit.py`，共 164 项（P/Q 模块表未扩充）。全阶段 191 条记录，其中 `image-adt` 105；`sources` 50 项（`adt` 1 + `object` 49），`early` 97 个输入。旧 40 个对象输出哈希不变。
- 链接规则（F3）：每个对象单元用声明式 `RELOC_CONTRACT` 固定节、符号作用域、逐站点偏移、目标、重定位种类、pcrel、extern、宽度、B/BL、加数以及**原对象中该站点的完整 32 位指令字**（共 776 条记录，含 26 条紧邻同一站点的 ADDEND；ADDEND 记录也逐项比较 offset、种类 10、pcrel=0、extern=0、宽度=2 与有符号 24 位加数，站点记录的 pcrel/extern/宽度/分支方向/符号名/指令字全部逐字段比较）。白名单只含 43 个函数单元（`strnlen.o` 整节 `__text`，含节首掩码与 `_strlen` 相对位置）、98 个同对象只读字面量、42 个数据符号、15 个 GOT 槽。校验实际重定位表序列与契约逐条相等、完整消费、无重复/重叠、ADDEND 只紧邻合法同址站点且所有重定位字段一致；校验每个站点的原指令字与契约完全相等并拒绝在可重定位位域中带有非零立即数，GOT 低 12 位站点强制为 64 位 `LDR`；用 CFG 数据流跟踪 ADRP/GOT 页寄存器到 ADD/LDR/STR 的低 12 位消费者（允许共享页基址，拒绝中途覆盖、缺基址与错误目标/加数）；检查所有本地条件/无条件分支留在本单元、自调用规则与保留区出边；`_topology_info` 的 UNSIGNED 64 数据重定位按原加数（契约要求为 0）计算并检查全宽、对齐、重复与溢出；每条补丁重新反解目标并与原指令保留位对照。`arm_init` 只保留评审过的六段范围，其余填 BRK；仅 `arminitreloc` 在 `/chosen` 的 ADRP/ADD 加数上加 2。`ttb` 取 `machine.o` 的 16 字节；页表池由 `xnu_bootstrap.expected_tables` 独立生成；`start.o` 经 `xnu_bootstrap.relocate(cold=True)` 搬至 0x4000。ELF 为单 `PT_LOAD`，入口 `0x40001000`，报告代码链在 `0x4007d000` 之后，`ASSERT . <= 0x40080000`。构建按 F4 校验 ELF 架构、入口、每个 PT_LOAD 的物理/虚拟地址、文件与 BSS 大小、对齐、重叠；把低区期望镜像（头、入口、start、ttb、参数、sysregs、向量、树、保护字、A 块原始字节、代码原始布局、初始窗、GOT）与最终 ELF 逐字节比对（重定位字按反向解码核对），比对停点表/拼接命令区域并反解每个重定位、数据指针与 GOT 槽，再核对五例注入差集（args/args 树指针/A 块 0x5d8–0x5df/GOT 槽），全部通过后才 `finish` 发布记录。
- 契约表的来源与人工复核：`RELOC_CONTRACT` 的每条记录由本轮九个对象的 Mach-O 重定位表与 `.text` 指令字直接读出后以字面量固定在源码中，运行时绝不从待验对象回填。人工复核可按下面步骤逐条重放（只用本轮对象与公开源码，不依赖本机绝对路径）：
  ```sh
  python3 - <<'PY'
  import struct, xnu_arminit as a
  L = a.Layout()
  for key, recs in a.RELOC_CONTRACT.items():
      m = L.modules[key[0]]
      if key[0] == 'arm_init':
          base = a.find_symbol(m, '_arm_init')[2]
      elif key[0] == 'strnlen':
          base = 0
      else:
          base = a.function_span(m, key[1])[0]
      for rel, kind, pcrel, extern, width, branch, target, addend, word in recs:
          if kind == a.ADDEND:
              print(key, hex(rel), 'ADDEND', pcrel, extern, width, addend)
              continue
          pos = m['sections'][0]['offset'] + base + rel
          actual, = struct.unpack_from('<I', m['data'], pos)
          print(key, hex(rel), kind, pcrel, extern, width, branch, target,
                addend, hex(actual), 'OK' if actual == word else 'MISMATCH')
  PY
  ```
  复核要点：逐单元核对重定位表顺序与站点、原指令字、目标符号是否为同对象局部定义或已声明导入、ADDEND 与同址站点配对及加数一致性；每条期望值应打印 `OK`。对象字节本身由 `sources` 阶段按固定补丁树和 `compile_arm` 参数生成，其 SHA-256 记录在 `out/manifest/sources.json`。
- 串口帧：1060 行固定编码——`ARM-INIT-BEGIN`、19 个 `key=16hex` 字段（`scenario/version/length/kind/ok` + 13 个寄存器 + `guards` 保护字命中掩码）、13 个区域哈希（`args/copy/header/sysregs/vectors/tree/pool/got/empty/arminit/code/start/ttb`，滚动 `h=h*33+b mod 2^64`）、`DATA-BEGIN`、1024 行、每行 128 个小写十六进制字符（64 KiB 可写窗 `W` 全字节，每行 64 字节）、`DATA-END`、`ARM-INIT-END`。正例 `kind==1` 时 `ok=1`（`arminit` 与 `arminitargs` 都要求成功标记恰好一次），三个负例恒 `ok=0` 且禁止出现成功标记。解析器逐项校验字段名、顺序、长度、小写与结尾换行，拒缺项、重复、重排、余字节和未知行。窗口比较由生产函数 `compare_window` 直接按字节比较，失败时指出首处差异及所属符号。
- 独立预期与共享函数（F2/F8，r4 更新）：`Expectation` 的布局全部来自字面量固定表 `FIXED_UNITS`/`FIXED_FUNC`/`FIXED_LITERALS`/`FIXED_DATA`/`FIXED_GOT`/`FIXED_CODE_END`/`FIXED_WINDOW_END` 以及期望哈希字面量 `HASH_LITERALS`，不调用 `align_up`，不调用 `Layout` 的任何放置或编码函数；它按固定偏移把原对象函数体与字面量拼成原始镜像，独立计算符号目标、窗口初值、数据指针（含原加数）、GOT 槽、事件、寄存器与期望帧。对最终 ELF 的核对改为反向进行：除重定位站点外的全部低区字节与固定布局原始镜像逐字节比较，站点则从 ELF 机器字解码出实际目标地址并与“固定偏移表 + 原符号”推出的地址比较（分支、ADRP 页、PAGEOFF 低 12 位、GOT 槽、数据指针分别解码），不再维护第二份编码代码；**PAGEOFF12 的访问宽度与缩放不再使用任何共用表**，`pageoff_scale(word)` 只从机器字编码位推出（ADD/SUB 立即数为 1；无符号偏移访存按 size 位取 `1<<size`；SIMD&FP 的 size=00 且 opc=1x 为 16 字节 Q，其余按 `1<<size`，非零 size 配 opc=1x 拒绝），`check_instruction`、`patch_pageoff`、`verify_patched`、`verify_linked` 全部调用它；`PAGE_OFF_SCALE` 表已删除。生成器的 `align_up`、布局规划、GOT 生成、符号解析、指令编码被分别单独改坏时，模型期望值保持不变且 `check_elf` 一律拒绝（五类各有测试，见 `test_generator_mutations_leave_expectation_unchanged_and_fail_check_elf`）；共享的 `pageoff_scale` 被改坏（64 位 LDR 缩放改 4、STR W/LDR Q 缩放减半）时生成与反向解码会同步漂移，但 `build()` 的固定哈希在 `finish` 之前拒绝且不发布记录（见下）。仍然共享的函数与数据只有：原对象解析（`parse_macho`、`find_symbol`、`function_span`，读入 Mach-O 节/符号/重定位并由上面固定契约与字面量表约束）、指令解码（`decode_insn`、`decode_adr`、`pageoff_scale`，用于 CFG 与 ELF 反向解码；解码错误或缩放改动由契约、固定哈希与对应测试发现；其中 `pageoff_scale` 同时供生成器与反向解码使用，改坏时两侧同步漂移、独立模型不会报警，兜底是 `build()` 在 `finish` 之前的固定哈希 `HASH_LITERALS` 与 `test_fixed_elf_hashes_match_literals`）、共享的输入与镜像构造函数（`case_args`、`header_bytes`、`entry_stub_bytes`、`vector_bytes`、`harness_bytes`、`cpu_slot_pair`、`hash_bytes`，由 `test_boot_args_contract_from_fixed_fields`、`test_header_model_derivations`、`test_shared_input_oracles_from_original_objects` 以及构建前的固定镜像与固定哈希核对发现其变异）、声明式常量（`FUNCTIONS`、`W_SYMBOLS`、`RELOC_CONTRACT`、`DATA_RELOC_CONTRACT`、`STOPS`、`SYNTHETIC`、`TEST_ADDR`、`ALIASES`、`GUARD_*`、`HARNESS_HEX`、`STOP_TABLE_HEX`、`FRAME_ORDER`、`HASH_LITERALS` 等）、ELF 报告布局解析（`report_code_layout`，从最终 ELF 符号表得指令区与数据区分界并绑定到 `Expectation`，其变异由报告边界测试与 `test_report_code_layout_comes_from_elf_symbols` 发现）、未改动的项目输入模块（`xnu_bootstrap.relocate/expected_tables`、`xnu_cold.read_constants/helper`、`xnu_platform.platform_args`、`xnu_identify.clock_tree`、`adt_check.read_adt`）以及规范要求复用的 `xnu_smp.trace_events`。这些共享项只提供原对象、输入或固定字面量，不参与生成器的布局与编码计算；两边各自独立的偏移表、反向解码与固定哈希路径不会因同一处布局/编码修改而同步漂移。启动 CPU 编号由拓扑输入推出并用作 `master_cpu` 与 `CpuDataEntries` 索引；物理别名按 `physBase + C − virtBase` 从本轮参数推出；配置位按头文件常量 `kPEICanHasAssertions/Statistics/DiagnosticAPI` 与 `MACH_ASSERT`、`DEVELOPMENT` 推出（本轮 3），未写表项保持原值。五例期望高位事件数（停点前）为 80/80/80/75/14。
- **固定哈希与构建前核验（r4）**：`build()` 在 `finish` 前对每个最终 ELF 按实际加载地址取出 code 段（`[0x39400,0x3cf7e)`）和 A 段（`[0x38780,0x39234)`），用与客体 `hash_region` 相同的滚动公式 `h=h*33+b mod 2^64` 计算哈希，并与固定字面量 `HASH_LITERALS['code']`（五例均为 `0xc3c32e3aad978a9c`）及 `HASH_LITERALS['arminit']`（`base=0x241bc51b983492a7`，`arminitreloc=0xd55fadbe4caa48af`）比较；任何不符都抛错且不调用 `finish`、不发布任何 `arminit` 构建记录。评审 r3 的三类反例都有对应测试（`test_build_rejects_scale_and_stack_top_counterexamples`）：共用 `pageoff_scale` 令 64 位 LDR 缩放为 4、令 STR W 与 LDR Q 缩放减半，以及仅把原 `arm_init.o` 的 `A+0x694` 从 `f9000e68` 改为 `f9400108`（取栈顶后再读），均在 `build()` 阶段被拒且 `finish` 未调用。
  固定哈希可由独立脚本只读原对象重算（不调用 `Layout`、`Expectation` 或 `RELOC_CONTRACT` 的补丁代码）：脚本按下表读取 `out/xnu-objects/*.o` 的节字节与 Mach-O 重定位表，按 `FIXED_*` 放置函数、字面量、数据与 GOT，用自写的编码与 `pageoff_scale` 等价位推导逐条重定位，再按同一滚动公式对 code 段与 A 段求值。复核方法（在仓库根目录执行，输出两行 `base`/`arminitreloc` 与 `True True`）：
  ```sh
  python3 - <<'PY'
  # independent-hash-recompute
  import struct
  import xnu_arminit as a

  def scale_from_word(w):
      if (w & 0x1f000000) == 0x11000000:
          return 1
      if (w & 0x3b000000) == 0x39000000:
          size = (w >> 30) & 3
          if w & 0x04000000:
              opc = (w >> 22) & 3
              if opc >= 2:
                  if size == 0:
                      return 16
                  raise ValueError('bad fp width')
          return 1 << size
      raise ValueError('bad pageoff')

  def glob_addr(obj, name):
      if name in a.FIXED_FUNC:
          return a.FIXED_FUNC[name]
      if name in a.ALIASES:
          return a.FIXED_FUNC[a.ALIASES[name]]
      if name in a.FIXED_DATA:
          return a.WINDOW + a.FIXED_DATA[name]
      if name in a.STOPS:
          return a.STOP_TABLE + 8 * (a.STOPS[name] - 1)
      if name in a.SYNTHETIC:
          return a.SYNTHETIC[name]
      if name in a.TEST_ADDR:
          return a.TEST_ADDR[name]
      if (obj, name) in a.FIXED_LITERALS:
          return a.FIXED_LITERALS[(obj, name)]
      raise KeyError(name)

  def build(kind):
      mods = {o: a.parse_macho((a.ROOT / ('out/xnu-objects/%s.o' % o)).read_bytes())
              for o in a.OBJECTS}
      code = bytearray(a.FIXED_CODE_END - a.CODE)
      arm = bytearray(a.A_SIZE)
      cursor = [a.CODE]

      def place_blob(addr, blob):
          for pos in range(cursor[0], addr, 4):
              struct.pack_into('<I', code, pos - a.CODE, 0xd503201f)
          code[addr - a.CODE:addr - a.CODE + len(blob)] = blob
          cursor[0] = addr + len(blob)

      def place_unit(obj, name):
          m = mods[obj]
          sec = m['sections'][0]
          text_off = sec['offset']
          if obj == 'strnlen':
              fstart = 0
              base_off = a.FIXED_FUNC['_strnlen'] - 0x20
              place_blob(base_off, m['data'][text_off:text_off + 0x124])
              spans = [(0x20, 0xc0), (0xc0, 0x124)]
          elif obj == 'arm_init':
              _, sec, fstart = a.find_symbol(m, '_arm_init')
              base_off = a.A_OFF
              for x, y in a.A_RANGES:
                  arm[x:y] = m['data'][text_off + fstart + x:text_off + fstart + y]
              for i in range(0, a.A_SIZE, 4):
                  if not any(x <= i < y for x, y in a.A_RANGES):
                      struct.pack_into('<I', arm, i, 0xd4200000)
              spans = [(fstart + x, fstart + y) for x, y in a.A_RANGES]
          else:
              start, end, _ = a.function_span(m, name)
              fstart = start
              base_off = a.FIXED_FUNC[name]
              place_blob(base_off, m['data'][text_off + start:text_off + end])
              spans = [(start, end)]

          def local_target(sym):
              if sym['sect'] < 1:
                  return None
              ssec = m['sections'][sym['sect'] - 1]
              if ssec['sect'] in ('__cstring', '__literal16'):
                  return a.FIXED_LITERALS[(obj, sym['name'])]
              if ssec['sect'] == '__text':
                  return base_off + (sym['value'] - ssec['addr'] - fstart)
              if sym['name'] in a.FIXED_DATA:
                  return a.WINDOW + a.FIXED_DATA[sym['name']]
              raise ValueError('unexpected section')

          addends = {}
          for addr, kindnum, extern, width, pcrel, low in m['relocs'][1]:
              if kindnum == 10:
                  val = low & 0xffffff
                  if val & 0x800000:
                      val -= 1 << 24
                  addends[addr] = val
          for addr, kindnum, extern, width, pcrel, low in m['relocs'][1]:
              if kindnum in (-1, 10) or not any(x <= addr < y for x, y in spans):
                  continue
              sym = m['syms'][low]
              if kindnum in (5, 6):
                  target = a.FIXED_GOT[sym['name']]
              else:
                  try:
                      target = glob_addr(obj, sym['name'])
                  except KeyError:
                      target = local_target(sym)
                  target += addends.get(addr, 0)
                  if kind == 'arminitreloc' and obj == 'arm_init' and \
                          sym['name'] == 'l_.str.2' and (addr - fstart) in (0x5d8, 0x5dc):
                      target += 2
              rel = addr - fstart
              pc_off = base_off + rel
              word, = struct.unpack_from('<I', m['data'], text_off + addr)
              if kindnum == 2:
                  delta = target - pc_off
                  new = (word & 0xfc000000) | ((delta // 4) & 0x3ffffff)
              elif kindnum in (3, 5):
                  pages = (target >> 12) - (pc_off >> 12)
                  new = (word & 0x9f00001f) | ((pages & 3) << 29) | \
                      (((pages >> 2) & 0x7ffff) << 5)
              else:
                  scale = scale_from_word(word)
                  imm = target & 0xfff
                  if imm % scale:
                      raise ValueError('misaligned pageoff')
                  new = (word & 0xffc003ff) | ((imm // scale) << 10)
              if obj == 'arm_init':
                  struct.pack_into('<I', arm, rel, new)
              else:
                  struct.pack_into('<I', code, pc_off - a.CODE, new)

      for obj, name in a.FUNCTIONS:
          place_unit(obj, name)
      place_unit('arm_init', '_arm_init')
      for (obj, sym), addr in sorted(a.FIXED_LITERALS.items(), key=lambda kv: kv[1]):
          m = mods[obj]
          _, sec, off = a.find_symbol(m, sym, kinds=(0xe,))
          if sec['sect'] == '__cstring':
              end = m['data'].index(b'\0', sec['offset'] + off)
              blob = m['data'][sec['offset'] + off:end + 1]
          else:
              blob = m['data'][sec['offset'] + off:sec['offset'] + off + 16]
          if cursor[0] > addr:
              raise ValueError('literal overlap')
          code[addr - a.CODE:addr - a.CODE + len(blob)] = blob
          cursor[0] = addr + len(blob)
      if cursor[0] != a.FIXED_CODE_END:
          raise ValueError('code end mismatch')
      return bytes(code), bytes(arm)

  def rolling(data):
      h = 0
      for b in data:
          h = (h * 33 + b) & a.M64
      return h

  for kind in ('base', 'arminitreloc'):
      code, arm = build(kind)
      ch, ah = rolling(code), rolling(arm)
      want = a.HASH_LITERALS['arminit']['arminitreloc'
                                         if kind == 'arminitreloc' else 'base']
      print(kind, hex(ch), hex(ah), ch == a.HASH_LITERALS['code'], ah == want)
  PY
  ```
  脚本输出为 `base 0xc3c32e3aad978a9c 0x241bc51b983492a7 True True` 与 `arminitreloc 0xc3c32e3aad978a9c 0xd55fadbe4caa48af True True`；`test_documented_independent_hash_recompute` 在测试中抽取并执行同一段脚本以防文档漂移。
- 轨迹与收工：见上文“轨迹与 `cpu_io_recompile`”和“进程收工规则”。`-d exec,nochain -D <本轮私有临时文件> -dfilter 0x40000000..0x4007ffff,0xfffffff008000000..0xfffffff00807ffff`；观测点由入口、保留区全部 `BL+4`（含未走调用返回点）、自调用返回点、`_memcpy`/`_find_entry`、七个停点、向量与 `REPORT_END` 构成；事件必须与模型逐项相等，`REPORT_END` 只出现一次且为最后一项。守护循环用 `WFI`。

## 本机 QEMU 11.2.0 实测（五例，单独报告）

以下为 macOS 本机 QEMU 11.2.0 运行结果，与 CI 10.2.1 分开记录；全部经 `boot()` 完整核对（原始轨迹事件逐项相符、串口帧逐字节相符、`guards=0x00000000000000ff`、清单 `require` 通过、退出方式为可接受的 `SIGTERM` 收工，退出码 0）：

| 例 | kind | 关键寄存器/状态 | 事件总数（高位） |
|---|---|---|---|
| `arminit` | 1（停点 1） | LR=`V+A+0x6c8`，SP=`V+0x35f40`，CNTKCTL=`0x4f`，`arm64_eventi=4`，8 核拓扑，表项已写，`ok=1` | 87（80） |
| `arminitargs` | 1（停点 1） | CNTKCTL=`0x7f`，`arm64_eventi=7`，4 核拓扑，`cluster_offsets=(0,-1)`，未选 4 核表项保持清零 | 87（80） |
| `arminitmap` | 8（数据中止） | ELR=`V+A+0x6c0`，LR=`V+A+0x674`，ESR=`0x96000046`，FAR=`F`，`_CpuDataEntries` 保持全零，`ok=0` | 87（80） |
| `arminitreloc` | 2（panic 停点） | LR=`V+A+0xab4`，CNTKCTL=`0x4f`，无拓扑/表写入，`ok=0` | 82（75） |
| `arminittree` | 8（数据中止） | ELR=`V+find_entry+0x44`，LR=`V+pe_arm_get_soc_base_phys+0x24`，ESR=`0x96000006`，FAR=`F`，SP=`V+0x35d90`，CNTKCTL=0，`ok=0` | 21（14） |

注：`mock.adt` 由 `sources` 阶段每轮随机生成，树内容与 `tree` 哈希随之变化；`args` 哈希不随树内容改变。本机 11.2.0 轨迹带符号名，报告阶段出现 `cpu_io_recompile: rewound execution of TB to ...` 行（每例固定 142,854 行），`Stopped execution of TB chain before ...` 取消行偶发（五例中 0 或 1 行），事件数经 `xnu_smp.trace_events` 配对后与模型一致；CI 10.2.1 的轨迹格式与事件数由 CI 记录核对。

r3 在最终代码上又单独运行两轮（2027-01-02，macOS arm64，QEMU 11.2.0，CPU Cortex-A72，512 MiB，离线，无磁盘/网络设备）：两轮五例全部通过，`termination=signal`、退出码 0、`guards=0x00000000000000ff`，事件数保持 87/87/87/82/21；每例轨迹行数 469,247–488,508 行，`rewinds` 均 142,854，`cancels` 在两轮中分别为第一轮 `arminit` 1 行、第二轮 `arminitmap` 1 行，其余为 0。主动收工的本机 stderr 脱敏原始形式（去掉本进程 pid 与任何路径）为：

```
qemu-system-aarch64: terminating on signal 15 from pid <pid> (<unknown process>)\n
```

CI 10.2.1 在 Linux 上按同一源码规则从发送者 `/proc/<pid>/cmdline` 取首项；CI 的启动命令为 `python3 -m unittest -v`，对应脱敏形式应为 `qemu-system-aarch64: terminating on signal 15 from pid <pid> (python3)\n`，但 CI 日志不打印 stderr 原文，该行未从 CI 直接观测，仅由严格校验通过间接印证。

r4 在最终代码上再单独运行两轮（同机 QEMU 11.2.0）：两轮十例全部通过，`termination=signal`、退出码 0、`guards=0x00000000000000ff`，事件数 87/87/87/82/21；每例 `rewinds` 均 142,854，两轮 `cancels` 分别为第一轮 `arminitreloc` 1 行、第二轮 `arminitargs` 1 行，其余为 0；轨迹行数 469,247–488,506 行。新的六阶段单向约束与按 ELF 符号分离的指令区边界在全部十例真实轨迹上逐项通过；只读数据区（`R+0x7d858`、`R+0x7d98c`）和跨阶段插入均未出现在真实轨迹中，由主机负测覆盖。

## qemu_check 集成（T-2-3）

`qemu_check.py` 新增 `--arminit` 开关：在构造旧场景后的第一次 `build_manifest.require` 中，于原目标列表末尾追加五张 arminit 镜像（例如全量七开关为原 136 项后追加 5 项，共 141 项），预检通过后才启动任何 QEMU 进程；随后按原顺序运行旧场景，最后调用 `xnu_arminit.run()` 依次核对五例。未加开关时行为与旧版完全一致。CI 工作流的最终 QEMU 命令增加 `--arminit`，原步骤不删；`test_xnu_arminit.py` 校验 `run()` 先预检后按固定顺序核对五例，`test_build_manifest.py` 覆盖无开关的 256 种组合、单开、与 `--context`、全量以及缺失新目标时预检拒绝且零进程。

## R1 清单校正（已并入上文）

| 评审 finding | 校正 |
|---|---|
| 1 前沿 | 仅就实际到达 P+0xe0 的镜像而言，该调用全部被接管：98 个 cold ELF 中 96 个有 platform 探针，逐个解码见 `0x38d3c→0x39580` 与 `0x39660→0x39a00` 两条 BL（`arm_init+0x5bc` 与 `PE_init_platform+0xe0` 的 BRANCH26）；`xnu_platform.py` 只取 PE 的 `[0,0x24)`、`[0x40,0xe4)`，返回位置已在片段外。platform 两例保存 LR，另 94 个先 `BL identify_probe`；clock32 探针位于 +0x3efd0，内部 BL +0x3eb7c 才是识别实现。`early/identify.c` 有频率门控，独立六例中只 clock32/64 真调用，返回后 `early/identify.S` 转观察、串口或后续夹具，不回 PE 或 arm_init。cold/coldfault 在 TBI 返回后已接管，SMP 等无此路径。以上为链接与控制流核对，不是 QEMU 轨迹。 |
| 2 PE | P+0x40 调 `ml_page_protection_type`、+0x60 写保护类型，+0x50…+0xbc 及 +0xc0 `strlcpy`（容量 64）初始化 `PE_state`，+0xc8/0xcc 用 ADDEND 0x98 取 `&PE_state.deviceTreeHead` 并在 +0xd0/+0xd4 读取 `deviceTreeHead`/`deviceTreeSize`，+0xd8 唯一 `dt_reader`，+0xe0 真识别；识别 +0x1c 调 `pe_arm_get_soc_base_phys`（So 内 +0x78/+0x90/+0xa4 完成 SoC 三项写入），识别 +0x350/+0x368 分别为 `/cpus` 查找/迭代器 Assert。`startingP` 由 `SecureDTFindEntry`/`find_entry` 写，+0x1dc 的 `LookupEntry` 只更新局部结果、不写 `startingP`。+0x1fc/0x244/0x298/0x2ec/0x334 所查属性本次均缺，未走的 +0x22c/0x278/0x2cc/0x31c/0x364 分别复制至 `debug_enabled`、`iBoot_version`、`iBoot_Stage_2_version`、`gPlatformECID`、`gPlatformMemoryID`。+0x368 `pe_init_debug` 有四个参数调用点，`debug_enabled` 为零时跳过 `diagnostic_api`，实际只解析 `assertions`、`statistics`、`cpu-factor`；写 `gPEKernelConfigurationBitmask`，缺 `cpu-factor` 还查根 `target-is-fpga`，两者均缺使 `debug_cpu_performance_degradation_factor` 保持初值 1。+0x28 为 BL，+0x3c 为尾跳 B（测试镜像链接到停点 6）。未走的中断实现经 `ml_io_map` 尾跳 `io_map`，为间接依赖。 |
| 3 arm_init | 直调均为 BRANCH26，顺序无漏。+0x5c0/+0x5cc/+0x5d4 调用 `machine_routines_apple.o` 的三个被调函数均为单 `ret`（调用点本身仍是 BL）；+0x6d8 调用 `cpu_bootstrap`（被调函数为单 `ret`），未执行。+0x5c4 `wfe_timeout_configure` 经 `PE_parse_boot_argn`、时基、`flsll` 写 `arm64_eventi`；+0x5c8 `wfe_timeout_init` 内 +0x10/+0x1c 读写 `CNTKCTL_EL1`，≥64 转 +0x50 panic。+0x5ec 失败走 +0x5f4→0xa18→0xa50→0xaac→0xab0。+0x60c 成功才有 +0x628 写 `xnu_platform_stall_value`（GOT），本例缺。+0x630 `platform_stall_panic_or_spin` 按位测试，命中可 +0x30 paniclog 后 WFE 或 +0x50 panic，默认返回。+0x64c 直接写 `page_shift_user32`，+0x650 经 GOT 写 `PAGE_SHIFT_CONST`，均 12。+0x654 `ml_parse_cpu_topology` 写 `topology_info`、`topology_cpu_array`、`topology_cluster_array`、`cluster_offsets` 和 +0x884/+0x888 两个 TPIDR；`cpu_config_correct` 初值 true，`cpus` 与 `cpumask` 并给或屏蔽启动 CPU 才在 +0x64/+0x14c 置假。+0x658 取启动编号，+0x664 写 `master_cpu`，+0x668 负数或 +0x670 取最大值后 +0x678 超界均到 `arm_init+0x9d0`，再 +0x9e4 `BL _Assert`。+0x67c/0x680/0x684 为栈顶和 `CpuDataEntries` 的 GOT 页，+0x68c 重读 `master_cpu`。x19 来自 +0x5a0/0x5a8 的 `percpu_slot_cpu_data`；+0x694/+0x69c 写其 +0x18/+0x10 两个中断栈字段，+0x6a8 半字写编号，+0x6b4 写 +0x20 异常栈。+0x6a0/+0x6a4 为 `const_boot_args` ADDEND 8 配 PAGE21/PAGEOFF12；+0x6ac 读 `virtBase`/`physBase`，+0x6c0 `STP` 至表基址加编号×16，先物理后虚拟。+0x6c4 BL 到专属停点，LR=+0x6c8，不得声称执行了线程自举。+0x6f8 与 +0x780 间还有 +0x70c/+0x770 `PE_parse_boot_argn`、+0x730 `PE_get_default`、+0x758 `nanoseconds_to_absolutetime`，未执行。 |
| 4 可编译性 | 同次 63 补丁树、`xnu_entry.py` 的 kernel/pe 参数与 `dt_view` 同裁剪，九项均通过；九个新对象用稳定相对源路径 `xnu-src/...` 编译，旧 40 个对象输出哈希不变。`data.s` 可编译，但只取址、复用既有栈布局，故保留占位。入口的 Mach 头、`thread_starts`、页表池、`sysreg_restore`、`cpu_ttep`、向量及栈布局来源见上节 L；`startup_phase` 为测试存储，停点 1–7 均由测试停点表给出。 |

## R2 返工校正（r3，已并入上文）

| r2 finding | 校正 |
|---|---|
| 1 独立期望 | 期望布局改用字面量 `FIXED_*` 表，不再调用 `align_up` 或生成器放置/编码函数；ELF 核对改为逐字节比固定布局镜像 + 从机器字反向解码目标并与固定表加原符号推出的地址比较；五类生成器单点变异各有测试，期望值不变且 `check_elf` 拒绝；共享函数与理由见“独立预期与共享函数”。 |
| 2 契约 | 每个站点固定原对象完整 32 位指令字，并逐字段比较重定位记录（种类、pcrel、extern、宽度、符号/加数与分支方向）；ADDEND 记录也逐项比较；GOT 低 12 位强制 64 位 LDR；`P+0xc8` 三个 ADDEND 标志变异、`A+0x688`、`P+0x60`、`P+0x40` 变异均在 `test_contract_rejects_pinned_instruction_and_addend_mutations` 中拒绝；Mac 与 CI 的九个新对象 SHA-256 逐字节一致。 |
| 3 轨迹 | r3 使用入口/高位/报告三阶段与 `.report` 实际节范围；r4 改为六阶段单向顺序（入口链→高位→停点/向量→捕获→低位报告→结束）并把报告指令函数区与只读数据区分开，所有客体 PC 要求 4 字节对齐，填充/常量/另一别名拒绝，host 地址按原始字符串严格比较，仍只调用一次 `xnu_smp.trace_events`，正向样本不在 A 前预置停点 TB；`V+0x7cb80`、`V+0x7cc40`、`R+0x7fffc`、`R+0x7d001`（含 rewind）与大小写不同 host 均拒绝。 |
| 4 收工 | 明确区分自行退出（退出码 0、stderr 空）与主动 `SIGTERM`（退出码 0、stderr 整体等于前缀 + 本进程命令行首字段原始字节 + `)\n` 后缀）；按发送者进程名实际来源允许 `<unknown process>`（macOS 无 `/proc`）与运行时自身 `/proc/self/cmdline` 首项（Linux），并写明依据；替身在输出前装好最终处理器，测试核对实际退出码，不依赖固定短延时；本机连续运行 20 次通过。 |
| 5 字段宽度 | `early/arminit_layout.c` 补齐 `clock_frequency_info_t` 九个字段与 `boot_args.Video` 六个成员宽度；测试按字段名逐项核对 94 个 `WIDTH` 断言。 |
| 6 测试承接 | 补齐链接器负例、Macho 解析、重复定义、节名错误、掩码截断、ADR 替换、短补丁、未知 kind/符号索引 0/重复站点/ADDEND 改值、五例独立常量矩阵、栈顶 GOT 值、全序列物理别名折叠、无输出 exit 7、仅尾标记、纯静默挂起；段重叠样本文件偏移改为 0x800 并断言拒绝原因为重叠；每次只破坏一项。 |
| 7 文档 | type 10 计数改为 26；修正 `A+0x28` 调用点与被调函数、`+0x53c…+0x574` 与 `+0x578` 起已保留区、保护字测试覆盖范围、帧行 128 个十六进制字符、收工/轨迹/契约/独立预期与命令顺序（先构建后测试），并按原对象与最终代码复核全文。 |

## R3 返工校正（r4，已并入上文）

| r3 finding | 校正 |
|---|---|
| 1 构建反解 | `PAGE_OFF_SCALE` 共享缩放表删除；`pageoff_scale(word)` 只从机器字编码位推出访问宽度和缩放，供 `check_instruction`/`patch_pageoff`/`verify_patched`/`verify_linked` 共用；`build()` 在 `finish` 前按实际加载地址取 code 段与 A 段，用固定滚动哈希核对 `HASH_LITERALS`（`arminitreloc` 用专属 A 哈希），不符不发布任何 arminit 构建记录；三类反例（缩放改 4、STR W/LDR Q 缩放减半、`A+0x694` 取栈顶后再读）都在 `build()` 被拒；固定哈希独立重算脚本与做法见“固定哈希与构建前核验”。 |
| 2 轨迹阶段 | 六阶段单向顺序（低位入口链→高位执行→停点/向量→捕获→低位报告→结束）同时约束观测点与可忽略 TB；rewind 记录按其在投影序列中的位置单独约束为低位报告阶段（r5 更正：前置版本只计数，紧随其后被抵消的执行尝试会绕过阶段检查）；报告程序指令区由最终 ELF `.symtab` 的 `STT_FUNC` 与 `$d`/`STT_OBJECT` 分离得到并在 `check_elf` 绑定核对，不写成预算值；`R+0x7d858`、`R+0x7d98c`（直接和带 rewind）不再可执行，首个低位事件后插 `V+0x7c8c4`、五例在停点或向量后插 `V+A+0x4` 均被拒；测试第 70 行附近的正向 filler 改为 `V+A+0x8`；无跨阶段例外（捕获阶段内已限定高/低别名的具体地址区间，页表切换在捕获阶段内部完成）。 |
| 3 收工诊断 | 主动 `SIGTERM` 诊断按字节比较整行：固定前缀 + 已知 pid + 本进程 `/proc/<pid>/cmdline` 首字段原始字节 + `)\n`；不限制字符集、不排除括号、不设 128 字节上限，只保留整条 4096 字节总量上限；无 `/proc` 或读取失败只允许 QEMU 固定写法 `<unknown process>`，可读空首字段对应 `()`；中文、带括号、154 字节以上路径均接受，错误名字/pid/信号/多余字节/多一行均拒绝。 |
| 4 测试隔离 | 补齐：某单元换成另一个真实对象（四个替换断言具体缺定义原因）、取到栈顶后再读一次（`A+0x694` 变异在 `build()` 因 A 固定哈希被拒）、统一树哈希由本轮 `mock.adt` 独立生成 clock32 树并跨五例比较且核对 ELF 嵌入树、仅帧尾标记样本写入合法轨迹后因帧不完整（行数）被拒。 |

## R4 返工校正（r5）

| r4 finding | 校正 |
|---|---|
| 1 rewind 阶段 | `parse_trace` 在逐行校验时记下每条 `cpu_io_recompile` 记录之前已投影的 `Trace` 事件条数，作为它在投影序列中的位置随 `TraceData` 传出（并核对投影计数与 `xnu_smp.trace_events` 的结果一致，仍只调用一次）；`verify_trace` 在投影事件序列的对应位置核对当时所处阶段，只有低位报告阶段允许 rewind 记录，紧随其后的执行尝试是否被相邻 `Stopped` 行抵消都不影响该检查；相邻 `Trace` 与 `Stopped` 的抵消规则不变，报告阶段内的同一三行组合继续接受且投影事件数不变。五例在首条低位事件之后、高位阶段、停点或向量之后、捕获阶段与 `report_end` 之后插入该三行组合，全部因 `TB rewind outside the report stage` 被拒绝（`test_trace_rewind_keeps_its_place_and_needs_the_report_stage`）；五例真实轨迹（本机 QEMU 11.2.0）仍全部通过。 |
| 2 替身启动 | 测试替身改为普通 Python 源文件（无 shebang、无可执行位），由测试里的 Popen 包装器 `fixture_popen` 以 `[sys.executable, 替身路径, 其余原参数]` 启动真实子进程，保留原有参数解析与实际退出码核对；`test_boot_fixture_ignores_path_decoy` 每次运行都建出含空格与括号的解释器符号链接（如 `test (copy)/bin/python3`），并在 `PATH` 首位放一个只记次数、退 77 的同名 `qemu-system-aarch64`，要求 `boot()` 正常收工且后备调用次数为零；收工诊断的发送者名字仍按生产代码的字节规则核对，未放宽。 |

## 验证命令

先构建、后测试；各步从干净检出开始，不跨步沿用产物：

~~~sh
set -eu
python3 build_board.py
python3 diagnostic_sources.py --entry
python3 xnu_cold.py --platform --identify --timer --queue --context
python3 -c "import xnu_arminit; xnu_arminit.build()"
sh early/build.sh --xnu
sh build.sh
python3 -m unittest test_xnu_entry test_build_manifest
python3 -m unittest test_xnu_arminit
python3 qemu_check.py --xnu --cold --platform --identify --timer --queue --context --arminit --bios-dir /usr/share/seabios
~~~

`test_xnu_arminit` 含主机模型、完整指令字/ADDEND 契约变异、五类生成器变异的独立期望与 ELF 拒绝、ELF 区域/段/注入/链接器/解析器负例、五例逐字节窗口翻转与独立常量矩阵、帧协议、阶段轨迹格式与负例、替身进程收工契约，并单独运行本机五例真实 QEMU；`test_xnu_entry` 按字段名核对头文件宽度与静态断言。本机只运行构建到 arminit 的阶段、上述测试模块与五例 QEMU；完整矩阵（原 307 项加新 5 项、单测总数与六个跳过项、构建记录 191 行）以本分支 push 的 CI 为权威证据。本机 Mac 的 ziglang 0.13.0 `objcopy` 不可用，early 阶段与完整矩阵以 CI 为准。

## 未验证项

- 未验证任何真实内核、线程自举、中断控制器、串口设备驱动或非 QEMU `virt` 平台；`arm_init` 之后未执行的调用、空函数与占位仅按静态分析列出。
- 本机 QEMU 11.2.0 只对五例做连续两轮单独报告；CI 的 QEMU 10.2.1 与完整构建矩阵由 push 的 CI 日志核对。CI 日志未打印 stderr 的原始终止行，因此 10.2.1 的发送者进程名形式仅依据 QEMU 源码、运行时 `/proc/self/cmdline` 推导与 CI 严格校验通过间接印证，未从 CI 实际 stderr 原文直接观测。
- `cpu_io_recompile` 行只在报告程序指令函数区间接受（只读数据区不可执行），并须紧跟同 PC 的 `Trace` 行；若某个 QEMU 版本仍在该区间输出，本实现按行验证并可重复；其它版本未逐一验证。
