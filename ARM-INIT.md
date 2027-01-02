# arm_init 连续执行链清单（ARM-INIT）

本文件是 Issue #2 / T-2-arm-init-chain 的依赖清单与结果记录。当前阶段：**T-2-1 已完成**（九对象、布局断言、构建记录与回归）；T-2-2、T-2-3 完成后在文末补记结果。

**唯一报告终点：`arm_init+0x6c4`，即 `bl _thread_bootstrap` 之前。** 到达该点只表示 QEMU 多执行了一段 XNU 启动代码；不等于完整内核、设备或 iOS 启动。`+6c4` 的 BL 在测试镜像中链接到专属测试停点，用停点入口、原 BL 编码和 LR（`arm_init+0x6c8`）联证；线程自举实现未执行。

## 证据等级

| 等级 | 含义 |
|---|---|
| 静态 | 由本轮编译的原始对象、反汇编、重定位记录和已打补丁源码直接读出并逐条核对。 |
| 模拟 | 分析用 Unicorn 原型（平坦映射，从 `_arm_init` 开始）得到的结果，仅用于设计阶段定位，不作为验收证据。 |
| QEMU | 由完整镜像在 QEMU virt 真实连续执行得到的执行轨迹、内存窗口与串口帧。T-2-1 尚未实现镜像，**尚无 QEMU 结果**。 |

除特别说明外：偏移均为函数内十六进制；`A`=arm_init，`P`=PE_init_platform，`So`=pe_arm_get_soc_base_phys；调用为 `BL`（BRANCH26）；`GOT` 指 `GOT_LOAD_PAGE21`/`GOT_LOAD_PAGEOFF12` 一对；`PAGE21+PAGEOFF12` 指 ADRP/ADD 或访存一对；`ADDEND` 指紧邻的 `ARM64_RELOC_ADDEND`。

## 构建输入与产物（B）

- 基线与补丁树相同：XNU `d8b80295118ef25ac3a784134bcf95cd8e88109f` 应用 63 个补丁，`xnu_entry.build` 内现有 `compile_arm` 参数，`-O2`，4K 页、native timer、无 PAC、无 boot progress、非 fileset。
- `sources --entry` 在原有 40 个对象类输出之外新增 9 个 Mach-O 对象：`machine_routines_apple`、`debug`、`pe_gen`、`bootargs`、`pe_bootargs`、`pe_identify_machine`、`dt_reader`、`loose_ends`、`cpu_common`。
  - kernel 组：`osfmk/arm/machine_routines_apple.c`、`osfmk/kern/debug.c`、`osfmk/arm64/loose_ends.c`、`osfmk/arm/cpu_common.c`。
  - pe 组：`pexpert/gen/pe_gen.c`、`pexpert/gen/bootargs.c`、`pexpert/arm/pe_bootargs.c`、`pexpert/arm/pe_identify_machine.c`。
  - `dt_reader` 源为 `pexpert/gen/device_tree.c`，按 `xnu_identify.compile_readers` 相同边界仅去掉 `SecureDTEnterEntry` 与 `SecureDTExitEntry`（保留原 `dt_view` 的裁剪方式），输出为 Mach-O 目标文件。
- `early/arminit_layout.c` 只编译检查（kernel 参数），不登记、不链接、不进 `out/xnu-objects`。它用 `_Static_assert` 对照真实头文件核实 `sizeof`/`offsetof`：
  `cpu_data_t` 0x500、`cpu_data_entry_t` 0x10、`PE_state_t` 0xb0、`clock_frequency_info_t` 0xc8、`ml_topology_info_t` 0x58、`ml_topology_cpu_t` 0x78、`ml_topology_cluster_t` 0x48、`boot_args` 0x480，`MAX_CPUS=8`、`MAX_CPU_CLUSTERS=2`、`CPU_TOPOLOGY_VERSION=1`，以及 D 模型使用的逐字段偏移（`cpu_data_t`、`PE_state_t`/`PE_video`、`clock_frequency_info_t`、`ml_topology_*`、`boot_args`、`cpu_data_entry_t`）。
- 构建记录计数（T-2-1 后）：`sources` 输出 41→50（`object` 类 40→49），`early` 文件 95→96，总目标 177→186；cold 98、smp 27、early 10、efi 1 不变。`P_MODULES`/`Q_MODULES` 不扩。
- 旧 40 个对象类输出的 SHA-256 与本轮基线构建完全一致（`mock.adt` 每次随机生成，不参与比较）。

## 3.1 `PE_init_platform`（`pe.o`，0x37c 字节，`vm_initialized=false`）

| 偏移 | 指令与重定位 | 目标 / 分类 | 条件 | 读写与副作用 | 异常 | 证据 |
|---|---|---|---|---|---|---|
| 0xc/0x18 | PAGE21+PAGEOFF12 `_PE_state` | 真实全局 | 首条 | 读 `initialized`（0 时不跳过初始化） | — | 静态 |
| +0x28 | BL `_pe_arm_init_interrupts` | 真实（间接依赖 `_io_map` 尾跳） | 仅 `vm_initialized=true` | **本轮未走** | — | 静态 |
| +0x3c | B（尾跳）`_pe_arm_init_debug` | 真实 | 仅 `vm_initialized=true` | **本轮未走** | — | 静态 |
| +0x40 | BL `_ml_page_protection_type` | 真实（routines.o） | 无条件 | 返回 0 | — | 静态 |
| +0x44/0x48 | PAGE21+PAGEOFF12 `_PE_state` | 真实全局 | 无条件 | 写 `PE_state` 参数字段 | — | 静态 |
| +0x4c/0x60 | PAGE21+PAGEOFF12 `_page_protection_type` | 真实全局（pe.o Z） | 无条件 | +0x60 写入 0 | — | 静态 |
| +0x54/0x58 | PAGE21+PAGEOFF12 `l_.str.17` | 常量串 `BBBBBBBBGGGGGGGGRRRRRRRR` | — | +0xc0 `strlcpy` 源 | — | 静态 |
| +0xc0 | BL `_strlcpy`（`strings.o`） | 真实 | 无条件 | 写 `PE_state.video.v_pixelFormat`（容量 25） | — | 静态 |
| +0xc8/0xcc | ADDEND 8 + PAGE21 + PAGEOFF12 `_PE_state` | 真实全局 | 无条件 | 取 `&PE_state + 8`（video 基址） | — | 静态 |
| +0xd8 | BL `_SecureDTInit`（dt_reader.o） | 真实 | 无条件 | 唯一 dt_reader 状态：写 `DTRootNode`、`DTSize`、`DTEnd`、`DTInitialized`；不解引用树 | — | 静态 |
| +0xe0 | BL `_pe_identify_machine` | 真实（pe_identify_machine.o） | 无条件 | 写时钟、SoC 三项；见下 | 断言在识别 +0x350、+0x368 | 静态 |
| +0xf8…+0x14c | PAGE21/PAGEOFF12 `name`/`device-tree` → `SecureDTFindEntry`、`SecureDTGetProperty`、`_gTargetTypeBuffer`、`_memmove` | 真实 | 两组查找（+0xf8、+0x16c） | 根 `target-type` 经 `SecureDTFindEntry`/`find_entry` 写 `startingP`，复制 min(size,16) 后末字节清零 | 复制为 0 长度时跳过 `memmove` | 静态 |
| +0x16c…+0x1c0 | 同上，串 `model`、`_gModelTypeBuffer` | 真实 | 同上 | 根 `model` 复制，上限 32，末字节清零 | — | 静态 |
| +0x1dc | BL `_SecureDTLookupEntry`（`l_.str.22`=`/chosen`） | 真实 | 无条件 | 只更新局部结果与 `startingP`（经 `find_entry`） | 失败不 panic（此处忽略返回值） | 静态 |
| +0x1fc、+0x244、+0x298、+0x2ec、+0x334 | BL `_SecureDTGetProperty` | 真实 | 条件（5 个属性） | 查 `debug-enabled`、`firmware-version`、`system-firmware-version`、`unique-chip-id`、`dram-vendor-id` | 本轮 ADT 均缺，不复制 | 静态 |
| +0x204→+0x230、+0x2f4→+0x320、+0x33c→+0x368 | B 条件边 | 真实 | 属性缺失时取跳转边 | 跳过 +0x22c、+0x31c、+0x364 的 `memmove`（目标 `_debug_enabled`、`_gPlatformECID`、`_gPlatformMemoryID`） | 三处汇合点各一次，不弹栈 | 静态 |
| +0x24c→+0x284、+0x2a0→+0x2d8 | B 条件边 | 真实 | 属性缺失 | 目标 0x284、0x2d8 非观测候选（对应未走 `memmove` +0x278、+0x2cc，写入 `_iBoot_version`、`_iBoot_Stage_2_version`） | — | 静态 |
| +0x1e4→+0x368 | B 条件边 | 真实 | 仅 `/chosen` 缺失时取，本轮未走 | 直达 +0x368 | — | 静态 |
| +0x368 | BL `_pe_init_debug` | 真实（pe_gen.o） | 无条件（汇合后） | 4 个参数调用点；`debug_enabled=0` 跳过 `diagnostic_api`，实际解析 `assertions`、`statistics`、`cpu-factor`；写 `_gPEKernelConfigurationBitmask`；缺 `cpu-factor` 再查根 `target-is-fpga`，两者均缺使 `debug_cpu_performance_degradation_factor` 保持初值 1 | — | 静态 |
| +0x36c | 返回点 | — | — | 返回到 A+0x5c0 之前 | — | 静态 |
| +0x350、+0x368（识别内） | `Assert` 调用 | 真实 | 查 `/cpus`、建迭代器失败 | 本轮成功，不进入 | 断言 | 静态 |

`pe_identify_machine`（`pe_identify_machine.o`，`__text` 起点，大小 0x5b4）：

| 偏移 | 目标 / 分类 | 说明 | 证据 |
|---|---|---|---|
| +0x1c | BL `_pe_arm_get_soc_base_phys` | 真实（同对象 +0x36c） | 静态 |
| +0x28/0x30 | GOT `_gPEClockFrequencyInfo` | 识别函数先清结构，再按唯一 running 的 cpu0 写三组频率；`bus_to_cpu_rate_num/den = (2H/B)/2`（24/2），`bus_to_dec_rate = 1/(B/T)`，其余保持清零 | 静态 |
| +0x58/0x5c | PAGE21+PAGEOFF12 `lCPI0_0` | 16 字节常量（`100000000`、`400000000` 等） | 静态 |
| +0x70、+0x84、+0x98、+0x108、+0x124、+0x13c、+0x154…+0x2bc | `SecureDTLookupEntry("/cpus")`、`SecureDTInitEntryIterator`、`SecureDTIterateEntries`、`SecureDTGetProperty`、`_strncmp`（`strings.o`） | 读 `state`、`timebase-frequency`、`bus-frequency`、`clock-frequency`；本轮仅 cpu0 `running` | 静态 |
| +0x2f0/0x2f8 | PAGE21+PAGEOFF12 `lCPI0_1` | 16 字节常量（2/1） | 静态 |
| +0x344 起 | 调 `_pe_arm_get_soc_base_phys` 后再读 `arm-io` 的 `device_type`、`ranges` | `gPESoCDeviceTypeBuffer`（容量 32）、`gPESoCDeviceType`、`gPESoCBasePhys`=ranges 第二个 uintptr_t（0x17000000） | 静态 |
| `So` +0x78/+0x90/+0xa4 | 写 `gPESoCDeviceTypeBuffer`、`gPESoCDeviceType`、`gPESoCBasePhys` | 三个 SoC 全局在 `pe_identify_machine.o` 的 `__bss` | 静态 |

`pe_arm_get_soc_base_phys`（`So`，同对象 +0x36c）：+0x20 BL/B 尾跳 `SecureDTFindEntry` → `find_entry`；+0x24 为返回点（尾 B 保留，LR 仍为调用方 So+0x24）。

## 3.2 `arm_init`（`arm_init.o`，0xab4 字节）

`_arm_init` 为私有外部符号（private extern），在测试镜像中入口位于 `V+0x38780`。

| 偏移 | 指令与重定位 | 目标 / 分类 | 条件 | 读写与副作用 | 异常 | 证据 |
|---|---|---|---|---|---|---|
| +0x28 | BL `_arm_set_kernel_tbi` | 真实，已为单 `ret`（`machine.o` `_set_mmu_ttb` 16 字节同源，见 XNU.md） | 无条件 | 无（+0x28 已是 ret；原实现被裁剪） | — | 静态 |
| +0x2c…+0x64 | GOT `__mh_execute_header`、`section$start/end$__TEXT$__thread_starts`、PAGE21 `_static_kernelcache` | 合成 Mach 头与空表（起止相等，不跑链修复）；`_static_kernelcache` 初值 0 | 无条件 | 读表首尾比较得 0；`_static_kernelcache` 保持 0 | — | 静态 |
| +0x53c…+0x58c | BL `_PE_set_kc_header`、GOT `_segLOWESTKC` 等、`_vm_kernel_slide` | fileset 分支；`HAS_APPLE_PAC`、fileset 不在本构建路径 | [0xf4,0x578) 为 fileset 分支 | **本轮不执行**（该区间填 BRK） | — | 静态 |
| +0x578/+0x584 | GOT `_vm_kernel_slide` | 真实全局（arm_vm_init.o） | 无条件 | 读改写（初值 0 → V−LINK）；写入保持 | — | 静态 |
| +0x58c/0x590 | PAGE21+PAGEOFF12 `_const_boot_args` | 真实全局（arm_init.o 的 `__data`） | 无条件 | 取地址 | — | 静态 |
| +0x598 | BL `_memcpy`（bcopy.o，与 `_memmove` 共址于节内 +0x10） | 真实 | 无条件 | 复制原参全部 1152 字节到 `_const_boot_args`；**复制入口 Cpy 计一次** | — | 静态 |
| +0x59c | PAGE21 `_BootArgs` | 真实全局（`__data`） | 无条件 | 写 `_BootArgs = &_const_boot_args` | — | 静态 |
| +0x5a0/0x5a8 | GOT `_percpu_slot_cpu_data` | 真实全局（cpu_common.o `__percpu`，大小 0x500，即 `BootCpuData` 的 per-cpu 槽） | 无条件 | x19 指向该槽；后续读写用它 | — | 静态 |
| +0x5b0 | BL `_cpu_data_init`（cpu.o） | 真实 | 无条件 | 按 `cpu_data_init` 写初值：flags=0、AST=0、int_state=0、cache_dispatch=0、rtcPop=`0xffffffffffffffff`、rtclock_datap=`&RTClockData`、signal=`SIGPdisabled`(0x80000000)、sleep_token=`0x50535553`、pmap cpu_number=`0xffffffff`，idle/reset/phys/cluster/coresight 等清零、`cpu_cluster_type=CLUSTER_TYPE_SMP` | — | 静态 |
| +0x5bc | BL `_PE_init_platform` | 真实（pe.o）；进入 P | 无条件 | 见 3.1 | 断言在 P 内 | 静态 |
| +0x5c0 | BL `_configure_timer_apple_regs` | **空函数**（machine_routines_apple.o，单 ret） | 无条件 | 无 | — | 静态 |
| +0x5c4 | BL `_wfe_timeout_configure` | 真实（routines.o） | 无条件 | 经 `_PE_parse_boot_argn` 读 `wfe_events_sec`（缺省 10⁶，限 [1,10⁶]）与时基；写 `_arm64_eventi`（u32，初值全 1），由 flsll 公式得 e | — | 静态 |
| +0x5c8 | BL `_wfe_timeout_init` | 真实（routines.o，事件流设置已内联） | 无条件 | 内部 +0x10/+0x1c 读改写 `CNTKCTL_EL1`（原值 OR (e<<4) OR 15）；`eventi>=64` 转 +0x50 panic | 本轮不 panic | 静态 |
| +0x5cc | BL `_configure_misc_apple_boot_args` | **空函数**（单 ret） | 无条件 | 无 | — | 静态 |
| +0x5d4 | BL `_configure_misc_apple_regs` | **空函数**（单 ret，参数 true） | 无条件 | 无 | — | 静态 |
| +0x5d8/0x5dc | PAGE21+PAGEOFF12 `l_.str.2`=`/chosen` | 真实常量串 | 无条件 | +0x5ec `SecureDTLookupEntry` 的串地址 | — | 静态 |
| +0x5ec | BL `_SecureDTLookupEntry` | 真实（dt_reader.o） | DEVELOPMENT，无条件 | 根即匹配，`startingP` 经 `find_entry` 设为 D | 失败走 +0x5f4→+0xa18→+0xa50→+0xaac→+0xab0 BL `_panic`（停点 2） | 静态 |
| +0x60c | BL `_SecureDTGetProperty`（`l_.str.4`=`xnu_platform_stall`） | 真实 | 非条件；属性存在才写 | 当前 ADT 无该属性，跳过 +0x628 GOT 写 `_xnu_platform_stall_value` | — | 静态 |
| +0x630 | BL `_platform_stall_panic_or_spin`（debug.o） | 真实 | 无条件 | 读停顿值按位测试；为 0 直接返回（另可 +0x30 paniclog 后 WFE 或 +0x50 panic） | 本轮返回 | 静态 |
| +0x638/0x640 | GOT `_PAGE_SHIFT_CONST` | 真实全局（arm_vm_init.o） | 无条件 | 写 u32 = 12（经 GOT） | — | 静态 |
| +0x644/+0x64c | PAGE21+PAGEOFF12 `_page_shift_user32` | 真实全局（arm_init.o `__data`） | 无条件 | 直接写 u32 = 12（`ARM_PGSHIFT`） | — | 静态 |
| +0x654 | BL `_ml_parse_cpu_topology`（routines.o） | 真实 | 无条件 | 读 `cpus`/`cpumask` 与 ADT `/cpus`；写 `_topology_info`、`_topology_cpu_array`、`_topology_cluster_array`、`_cluster_offsets`，写 `TPIDR_EL0`/`TPIDRRO_EL0`；`_cpu_config_correct` 同给或屏蔽启动核才清零，本轮保持 true；断言/panic 在 +0x848、+0x8c0…+0xb84 | — | 静态 |
| +0x658 | BL `_ml_get_boot_cpu_number` | 真实 | 无条件 | 读拓扑，返回启动 CPU 编号（叶函数） | — | 静态 |
| +0x65c/0x660 | GOT `_master_cpu` | **测试存储**（processor.c 缺 `mach/processor.h`） | 无条件 | 写 `master_cpu`（非零哨兵）为启动号 0，随后回读 | — | 静态 |
| +0x670 | BL `_ml_get_max_cpu_number` | 真实 | 无条件 | 读拓扑最大号（叶函数） | — | 静态 |
| +0x67c/0x688 | GOT `_intstack_top` | **测试地址**（`V+0x36000`，与启动一致；地址即栈顶，不再解引用） | 无条件 | 读 GOT 槽值后直接使用 | — | 静态 |
| +0x680/0x690 | GOT `_excepstack_top` | **测试地址**（`V+0x32000`） | 无条件 | 同上 | — | 静态 |
| +0x684/0x698 | GOT `_CpuDataEntries` | 真实全局（cpu_common.o `__common`，`cpu_data_entry_t[8]`） | 无条件 | 表基址 | — | 静态 |
| +0x68c | 重读 `master_cpu` | 测试存储 | 无条件 | 取编号 i=0 | — | 静态 |
| +0x694 | `str` 到 `BootCpuData+0x18`（`intstack_top`） | 真实全局（percpu 槽） | 无条件 | 写 `V+0x36000` | — | 静态 |
| +0x69c | `str` 到 `BootCpuData+0x10`（`istackptr`） | 真实全局 | 无条件 | 写 `V+0x36000` | — | 静态 |
| +0x6a0/+0x6a4 | ADDEND 8 + PAGE21/PAGEOFF12 `_const_boot_args` | 复制体的 `virtBase`/`physBase` 地址（+8 加数配对） | 无条件 | 取复制参数 `virtBase`、`physBase` | — | 静态 |
| +0x6a8 | 半字写 `BootCpuData+0x0`（`cpu_number`） | 真实全局（percpu 槽） | 无条件 | 写 u16 编号 0 | — | 静态 |
| +0x6b4 | `str` 到 `BootCpuData+0x20`（`excepstack_top`） | 真实全局（percpu 槽） | 无条件 | 写 `V+0x32000` | — | 静态 |
| +0x6c0 | `STP` 写 `CpuDataEntries[i]+0x10` 处 16 字节 | 真实表项：先物理后虚拟 | 无条件 | 写 `(physBase + C − virtBase, C)`，C=`K(percpu_slot_cpu_data)`，i=0；其余 15 项不变 | map 例在此写异常：ELR=`A+0x6c0`，FAR=`V+M`，ESR=`0x96000046` | 静态 / 模拟 |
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
| 0x10000…0x2c000，0x2c000…0x32000，0x32000…0x36000 | 按 `arm_vm_init.o` 和 assym 校验的测试页表池 28×4 KiB、异常栈预算、向下中断栈；边界哨兵与 SP 检查 |
| 0x36000…0x38780，0x38780…0x39234 | 保留及保护；`A` 大小 0xab4；仅上述可达片段，其余 BRK，核实所有出边 |
| 0x39400…0x50000，0x50000…0x60000，0x60000…0x7c000，0x7c000…0x80000 | 代码/只读常量预算、连续可写全局窗 `W`、独立输出缓冲预算、GOT/空表/停点及报告程序预算 |

测试代码只出现在入口前、异常向量、停点和停止后的记录输出；不在主机侧改写客体寄存器、内存或 PC。`_strlen` 在 `strnlen.o` 的 `__text` 节内 +0xc0，其函数内 +0x10（即节内 +0xd0）的 `adr x3` 指向节首，链接器必须保留节首掩码及其与 `_strlen` 的相对布局，不能只截函数体。`intstack_top`、`excepstack_top` 的 GOT 槽值就是栈顶地址，取出后直接使用，不再解引用。

## T-2-2 实现

- 文件：`xnu_arminit.py`（严格链接器、固定布局、独立主机模型、串口帧解析、原始轨迹解析、QEMU 启动与核对）、`early/arminit.S`（入口/向量/报告与停点骨架，数据由构建脚本替换）、`test_xnu_arminit.py`（主机模型与五例真实快照）、`build_manifest.py` 新增 `arminit` 阶段（`sources → cold → smp → arminit → early → efi`）、`.github/workflows/check.yml` 在 `xnu_cold` 之后执行 `python3 -c "import xnu_arminit; xnu_arminit.build()"`。
- 清单：`arminit` 阶段 5 个 `image-adt` 目标（`out/virt/arminit.elf`、`arminitargs.elf`、`arminitmap.elf`、`arminitreloc.elf`、`arminittree.elf`），选项集合为空；输入 = 本轮早期文件 97 + `out/xnu-objects` 49（O2）+ `out/integration/mock.adt` + `P_MODULES` 16 个 `.py` + `xnu_arminit.py`，共 164 项（P/Q 模块表未扩充）。全阶段 191 条记录，其中 `image-adt` 105；`sources` 50 项（`adt` 1 + `object` 49），`early` 97 个输入。旧 40 个对象输出哈希不变。
- 链接规则：白名单只含 43 个函数单元（`strnlen.o` 整节 `__text`，含节首掩码与 `_strlen` 相对位置）、98 个同对象只读字面量、42 个数据符号、15 个 GOT 槽。每个单元原样搬移；内部无重定位 `B/BL` 仅允许留在本单元或为自调用（`find_entry` 递归），否则拒绝。外部重定位只接受 BRANCH26、PAGE21/PAGEOFF12、GOT 变体及 ADDEND；要求 ADRP 页与 ADD/LDR/STR 低 12 位严格配对（同符号、同加数、同 GOT/非 GOT 类别），按宽度校验对齐与编码形式，回读指令形式。`arm_init` 只保留评审过的六段范围，其余填 BRK；仅 `arminitreloc` 在 `/chosen` 的 ADRP/ADD 加数上加 2。GOT/空表/停点/向量均按公式生成；`ttb` 取 `machine.o` 的 16 字节；页表池由 `xnu_bootstrap.expected_tables` 独立生成；`start.o` 经 `xnu_bootstrap.relocate(cold=True)` 搬至 0x4000。ELF 为单 `PT_LOAD`，入口 `0x40001000`，报告代码链在 `0x4007d000` 之后，`ASSERT . <= 0x40080000`；生成后核对树只嵌入一次、参数/代码/`arm_init` 块/起始字节与模型一致。
- 串口帧：1059 行固定编码——`ARM-INIT-BEGIN`、18 个 `key=16hex` 字段（`scenario/version/length/kind/ok` + 13 个寄存器）、13 个区域哈希（`args/copy/header/sysregs/vectors/tree/pool/got/empty/arminit/code/start/ttb`，滚动 `h=h*33+b mod 2^64`）、`DATA-BEGIN`、1024 行 128 位小写十六进制（64 KiB 可写窗 `W` 全字节）、`DATA-END`、`ARM-INIT-END`。正例 `ok=1` 仅在 `kind==1` 输出；负例恒 `ok=0`。解析器逐项校验字段名、顺序、长度、小写与结尾换行，拒缺项、重复、重排、余字节和未知行。
- 独立预期：模型只读本轮的 `clock32` 树、测试参数、合成头、`start.o` 与页表池和原始对象字节，逐条模拟 `PE_state`、`gPEClockFrequencyInfo`、`gPEKernelSetup`、`topology_*`、`percpu_slot_cpu_data`、`CpuDataEntries`、`master_cpu`、`arm64_eventi`、`cnktctl`、栈顶与 `startingP`；不读取镜像或日志来构造预期。五例期望高位事件数（停点前）为 80/80/80/75/14，与评审表一致。
- 轨迹：`-d exec,nochain -D <本轮私有临时文件> -dfilter 0x40000000..0x4007ffff,0xfffffff008000000..0xfffffff00807ffff`。严格解析 CPU 0 的 `Trace` 行（允许 QEMU 11.2 追加的符号名），`cpu_io_recompile: rewound execution of TB to <16hex>` 必须与其后一行入口 PC 相同；`Stopped execution of TB chain before <host> [<pc>]` 只能作为紧邻上一 `Trace` 行的同 host 同 PC 配对，重试保留独立事件，孤立或错配即拒绝；未知行、非 0 CPU、客体系异常行直接拒绝。每个非观测基本块必须落在允许的可执行区间，并单独拒绝低/高别名混用；观测点由入口、保留区全部 `BL+4`（含未走调用返回点）、自调用返回点、`_memcpy`/`_find_entry`、七个停点、向量与 `REPORT_END` 构成；事件必须与模型逐项相等，`REPORT_END` 只出现一次且为最后一项，负例不得出现停点 1 或成功标记。守护循环用 `WFI`，停止产出轨迹。

## 本机 QEMU 11.2.0 实测（五例，单独报告）

以下为 macOS 本机 QEMU 11.2.0 运行结果，与 CI 10.2.1 分开记录；全部经 `boot()` 完整核对（原始轨迹事件逐项相符、串口帧逐字节相符、清单 `require` 通过）：

| 例 | kind | 关键寄存器/状态 | 事件总数（高位） |
|---|---|---|---|
| `arminit` | 1（停点 1） | LR=`V+A+0x6c8`，SP=`V+0x35f40`，CNTKCTL=`0x4f`，`arm64_eventi=4`，8 核拓扑，表项已写，`ok=1` | 87（80） |
| `arminitargs` | 1（停点 1） | CNTKCTL=`0x7f`，`arm64_eventi=7`，4 核拓扑，`cluster_offsets=(0,-1)`，未选 4 核表项保持清零 | 87（80） |
| `arminitmap` | 8（数据中止） | ELR=`V+A+0x6c0`，LR=`V+A+0x674`，ESR=`0x96000046`，FAR=`F`，`_CpuDataEntries` 保持全零，`ok=0` | 87（80） |
| `arminitreloc` | 2（panic 停点） | LR=`V+A+0xab4`，CNTKCTL=`0x4f`，无拓扑/表写入，`ok=0` | 82（75） |
| `arminittree` | 8（数据中止） | ELR=`V+find_entry+0x44`，LR=`V+pe_arm_get_soc_base_phys+0x24`，ESR=`0x96000006`，FAR=`F`，SP=`V+0x35d90`，CNTKCTL=0，`ok=0` | 21（14） |

注：`mock.adt` 由 `build_board.py` 每轮随机生成，树内容与 `tree` 哈希随之变化；`args` 哈希不随树内容改变。轨迹格式为本机实测（含符号名与 `cpu_io_recompile` 行），CI 10.2.1 的格式由 CI 运行核对。

## qemu_check 集成（T-2-3）

`qemu_check.py` 新增 `--arminit` 开关：在构造旧场景后的第一次 `build_manifest.require` 中，于原目标列表末尾追加五张 arminit 镜像（例如全量七开关为原 136 项后追加 5 项，共 141 项），预检通过后才启动任何 QEMU 进程；随后按原顺序运行旧场景，最后调用 `xnu_arminit.run()` 依次核对五例。未加开关时行为与旧版完全一致。CI 工作流的最终 QEMU 命令增加 `--arminit`，原步骤不删；`test_xnu_arminit.py` 校验 `run()` 先预检后按固定顺序核对五例，`test_build_manifest.py` 覆盖无开关的 256 种组合、单开、与 `--context`、全量以及缺失新目标时预检拒绝且零进程。

## R1 清单校正（已并入上文）

| 评审 finding | 校正 |
|---|---|
| 1 前沿 | 仅就实际到达 P+0xe0 的镜像而言，该调用全部被接管：98 个 cold ELF 中 96 个有 platform 探针，逐个解码见 `0x38d3c→0x39580` 与 `0x39660→0x39a00` 两条 BL（`arm_init+0x5bc` 与 `PE_init_platform+0xe0` 的 BRANCH26）；`xnu_platform.py` 只取 PE 的 `[0,0x24)`、`[0x40,0xe4)`，返回位置已在片段外。platform 两例保存 LR，另 94 个先 `BL identify_probe`；clock32 探针位于 +0x3efd0，内部 BL +0x3eb7c 才是识别实现。`early/identify.c` 有频率门控，独立六例中只 clock32/64 真调用，返回后 `early/identify.S` 转观察、串口或后续夹具，不回 PE 或 arm_init。cold/coldfault 在 TBI 返回后已接管，SMP 等无此路径。以上为链接与控制流核对，不是 QEMU 轨迹。 |
| 2 PE | P+0x40 调 `ml_page_protection_type`、+0x60 写保护类型，+0x50…+0xbc 及 +0xc0 `strlcpy` 初始化 `PE_state`，+0xd8 唯一 `dt_reader`，+0xe0 真识别；识别 +0x1c 调 `pe_arm_get_soc_base_phys`（其后 +0x78/+0x90/+0xa4 写 SoC 三项），识别 +0x350/+0x368 分别为 `/cpus` 查找/迭代器 Assert。`startingP` 由 `SecureDTFindEntry`/`find_entry` 写，+0x1dc 的 `LookupEntry` 只更新局部结果。+0x1fc/0x244/0x298/0x2ec/0x334 所查属性本次均缺，未走的 +0x22c/0x278/0x2cc/0x31c/0x364 分别复制至 `debug_enabled`、`iBoot_version`、`iBoot_Stage_2_version`、`gPlatformECID`、`gPlatformMemoryID`。+0x368 `pe_init_debug` 有四个参数调用点，`debug_enabled` 为零时跳过 `diagnostic_api`，实际只解析 `assertions`、`statistics`、`cpu-factor`；写 `gPEKernelConfigurationBitmask`，缺 `cpu-factor` 还查根 `target-is-fpga`，两者均缺使 `debug_cpu_performance_degradation_factor` 保持初值 1。+0x28 为 BL，+0x3c 为尾跳 B。未走的中断实现经 `ml_io_map` 尾跳 `io_map`，为间接依赖。 |
| 3 arm_init | 直调均为 BRANCH26，顺序无漏。+0x5c0/+0x5cc/+0x5d4 均单 `ret`；+0x6d8 `cpu_bootstrap` 单 `ret` 未执行。+0x5c4 `wfe_timeout_configure` 经 `PE_parse_boot_argn`、时基、`flsll` 写 `arm64_eventi`；+0x5c8 `wfe_timeout_init` 内 +0x10/+0x1c 读写 `CNTKCTL_EL1`，≥64 转 +0x50 panic。+0x5ec 失败走 +0x5f4→0xa18→0xa50→0xaac→0xab0。+0x60c 成功才有 +0x628 写 `xnu_platform_stall_value`（GOT），本例缺。+0x630 `platform_stall_panic_or_spin` 按位测试，命中可 +0x30 paniclog 后 WFE 或 +0x50 panic，默认返回。+0x64c 直接写 `page_shift_user32`，+0x650 经 GOT 写 `PAGE_SHIFT_CONST`，均 12。+0x654 `ml_parse_cpu_topology` 写 `topology_info`、`topology_cpu_array`、`topology_cluster_array`、`cluster_offsets` 和 +0x884/+0x888 两个 TPIDR；`cpu_config_correct` 初值 true，`cpus` 与 `cpumask` 并给或屏蔽启动 CPU 才在 +0x64/+0x14c 置假。+0x658 取启动编号，+0x664 写 `master_cpu`，+0x668 负数或 +0x670 取最大值后 +0x678 超界均到 `arm_init+0x9d0`，再 +0x9e4 `BL _Assert`。+0x67c/0x680/0x684 为栈顶和 `CpuDataEntries` 的 GOT 页，+0x68c 重读 `master_cpu`。x19 来自 +0x5a0/0x5a8 的 `percpu_slot_cpu_data`；+0x694/+0x69c 写其 +0x18/+0x10 两个中断栈字段，+0x6a8 半字写编号，+0x6b4 写 +0x20 异常栈。+0x6a0/+0x6a4 为 `const_boot_args` ADDEND 8 配 PAGE21/PAGEOFF12；+0x6ac 读 `virtBase`/`physBase`，+0x6c0 `STP` 至表基址加编号×16，先物理后虚拟。+0x6c4 BL 到专属停点，LR=+0x6c8，不得声称执行了线程自举。+0x6f8 与 +0x780 间还有 +0x70c/+0x770 `PE_parse_boot_argn`、+0x730 `PE_get_default`、+0x758 `nanoseconds_to_absolutetime`，未执行。 |
| 4 可编译性 | 同次 63 补丁树、`xnu_entry.py` 的 kernel/pe 参数与 `dt_view` 同裁剪，九项均通过。`data.s` 可编译，但只取址、复用既有栈布局，故保留占位。入口的 Mach 头、`thread_starts`、页表池、`sysreg_restore`、`cpu_ttep`、向量及栈布局来源见上节 L。 |

## 未验证项

- 五例镜像、主机模型、轨迹/帧核对与 `qemu_check.py --arminit` 集成已实现并纳入测试；平台与轨迹格式以 CI（QEMU 10.2.1）和本机 QEMU 11.2.0 两份记录分别核对，CI 全量结果见本轮提交检查。
- 本机 QEMU 11.2.0 只用于新五例的单独报告；Mac 的 ziglang 0.13.0 `objcopy` 不可用，early 阶段与完整矩阵以 CI 为准。
- 未验证任何真实内核、线程自举、中断控制器、串口设备驱动或非 QEMU `virt` 平台；`arm_init` 之后未执行的调用、空函数与占位仅按静态分析列出。
