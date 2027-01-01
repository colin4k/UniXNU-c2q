# CPU 下线、定时器移交与重新上线

在 QEMU virt 上，启动核 CPU 0 依次让每个辅助核关机、重新上电两次。每次下线前，辅助核将两个普通定时器交给 CPU 0，取消一个本核专用定时器。重新上线后，同一个专用定时器必须在原核心恰好触发一次。

## 一次完整周期

1. 辅助核屏蔽本地虚拟定时器及 SGI 0，检查中断状态。它向自己的优先队列登记三个定时器，并在下线前取消标有 `TIMER_CALL_LOCAL` 的条目。固定版本 XNU 的调试断言要求下线队列中没有此类条目。
2. [构建脚本](xnu_queue.py)提取 ARM64 的 `ml_cpu_down`。该函数清除 `cpu_running` 后调用 `timer_queue_shutdown`。由于源核心已停止接收普通定时器，`timer_queue_assign` 将两个同期限条目放入启动核的队列。[测试代码](early/hotplug.c)核对队列长度、两个条目的队列指针、队首期限和源队列的链表、堆及锁状态。
3. 跨核通知通过 GICv3 的 SGI 0 送达 CPU 0。接收端调用 XNU 的 `timer_queue_expire_local`。如果期限已过，两个回调都在本次扫描中执行。否则，[中断入口](early/hotplug.h)将剩余期限写入 `CNTV_CVAL_EL0`，等待 PPI 27 再次扫描队列。两条路径都检查回调的参数、执行核心、先后顺序和次数。
4. 辅助核发出 PSCI `CPU_OFF`。CPU 0 完成队列处理后，通过 `AFFINITY_INFO` 确认辅助核处于 OFF，再使用包含轮次与核心编号的上下文值调用 `CPU_ON`。串口记录的 OFF 时间是 CPU 0 观察到状态的时间，辅助核可能更早就已关闭。
5. 辅助核再次进入 `secondary`，重建地址映射，执行 `machine_load_context`，检查空闲线程、栈、上下文值及中断残留。它在重置缓存期限前核对原队列为空，保留原有队列结构，重新登记 1 ms 本核定时器。PPI 27 触发并完成本地回调后才发布就绪标志。CPU 0 验证 ON 状态后开始下一周期。

实验中每次仅一个辅助核执行下线流程。全部周期完成后，辅助核会再次关机以便 CPU 0 输出汇总记录。这次收尾关机不计入重启次数。

## 本地验证结果

QEMU 10.0.13，virt、Cortex-A72、GICv3、多线程 TCG、512 MiB。HVC 和 SMC 分别组合 19.2 MHz、62.5 MHz，每种配置启动十次。下表统计加入 CPU 编号检查后的单轮结果。

| 核心 | 启动 | 下线后重启 | 移交的定时器 | 通知时直接处理的周期 | 另等 PPI 的周期 | 上线后本地回调 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 40 | 80 | 160 | 40 | 40 | 80 |
| 4 | 40 | 240 | 480 | 120 | 120 | 240 |
| 8 | 40 | 560 | 1,120 | 287 | 273 | 560 |
| 合计 | 120 | 880 | 1,760 | 447 | 433 | 880 |

每个辅助核的第一轮期限设为当前计数，第二轮期限设在 10 ms 后。第二轮有 7 次在启动核扫描时已经到期。两种处理路径的比例受宿主调度影响。每次都要求回调在期限到达后执行，且在重新上电前完成。

[主机检查器](xnu_hotplug.py)按轮次再按核心检查时间戳、状态、上下文值、IRQ 总数和调用轨迹。串口版本标识为 `0x43325148504c0001`。每个周期记录 16 个字，包含两次登记的期限、中断时间、观察到的电源状态和回调结果。相同期限下先执行第二个登记的条目，报告值为 21。此顺序只适用于固定版本及当前插入方式。

两份正常双核对照通过，16 份故障镜像均被检出，覆盖漏迁移、取消错误条目、错误回调、队列残留、错误核心和重复触发等情况。[单元测试](test_hotplug.py)还检查跨核顺序以及删除、重复或更换执行核心的异常轨迹。临时镜像和日志未提交。

## 复测

按 [Linux 构建说明](XNU.md#在-linux-上复测)准备工具和固定版本源码。已有工作目录也需要重新生成 XNU 对象。第三条命令覆盖九类镜像的 108 组轨迹。

~~~sh
python3 build_board.py
python3 diagnostic_sources.py --entry
python3 xnu_smp.py --build --trace
python3 -m unittest test_hotplug
~~~

只复跑上表的 120 次启动时，在完成构建后执行以下命令。同配置的串口日志会在每次启动时被覆盖，脚本逐次汇总。

~~~sh
python3 - <<'PY'
from collections import Counter
import xnu_hotplug as hp
import xnu_smp as smp

total = Counter()
for n in smp.SIZES:
    group = Counter()
    for _ in range(10):
        for method in smp.METHODS:
            for hz in smp.xnu_timer.RATES:
                smp.boot(n, method, hz, trace=True, hotplug=True)
                path = smp.OUT / f'hotplug{n}-{method}-{hz}.log'
                report = smp.read_record(path.read_text(), hp.fields(n, method, hz))
                group.update(hp.verify(report, n, hz))
    print(n, group)
    total.update(group)
assert total['restarts'] == total['local'] == 880
assert total['moved'] == 1760
assert total['immediate'] + total['deferred'] == 880
print(total)
PY
~~~

## 适用范围

XNU 源码负责下线时的运行状态切换、队列清理、期限分配和回调派发。实验适配层提供每核数据、锁、SGI 通知、期限寄存器编程与重新上线流程。平台的待处理信号清理只检查持锁状态，未接入完整 XNU 信号系统。实验沿用[每核队列实验](TIMER-QUEUE.md)的时钟策略，关闭合并和长期队列。它没有覆盖多个辅助核同时下线、物理电源控制器或 SM-N9860 真机启动。
