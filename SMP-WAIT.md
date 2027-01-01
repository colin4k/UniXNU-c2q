# 多核 WaitQ 事件和超时竞争

在[持续调度](STREAM.md)上增加一条所有核心共用的 XNU FIFO 等待队列。每个线程先等待其他核心发送事件，第二次等待时让跨核事件和本核超时回调竞争。两个请求都必须执行，只有一个能让线程恢复运行。

后续实验将线程锁和 WaitQ 锁分开，并覆盖切换前的唤醒，见[独立锁与提前唤醒](INTERLOCK.md)。

## 一次等待如何完成

1. 线程仍在自己的栈上时调用 `waitq_assert_wait64`。事件键的低 32 位固定为 `0xc2`，高 32 位编码等待轮次和线程编号。同一队列上的不同线程以及同一线程的两次等待必须能够区分。
2. 此时线程同时具有 TH_RUN 和 TH_WAIT。切回空闲栈并保存现场后，调度器清除 TH_RUN，允许其他核心处理这个等待。登记与切换之间的提前唤醒留待单独实验。
3. 第一次等待由另一核心调用 `waitq_wakeup64_one`。该核心立即重发，要求返回 KERN_NOT_WAITING。第二次登记完成后，再发送第一轮的旧事件，要求新等待保持有效。
4. 第二次登记时设置 2 至 6 ms 期限。到期后，原核心执行 `thread_timer_expire`，另一核心发送事件。每四条线程中，一条指定事件先行，一条指定超时先行，其余两条由核心实际取得调度锁的顺序决定。
5. 两条路径都返回后，核对结果、等待队列、定时器标志和可运行次数，再向运行队列提交一次。线程可以在另一个核心继续先前的计算。

| 先完成的请求 | XNU 处理 | 后到的请求 |
| --- | --- | --- |
| 事件 | 按 64 位事件选出线程，调用 thread_go 和 thread_unblock，得到 THREAD_AWAKENED | 模拟超时回调已发出，取消返回失败。回调检查已清除的 armed 标志并归还 active 计数，不再唤醒 |
| 超时 | clear_wait_internal 调用 waitq_pull_thread_locked 移除线程，得到 THREAD_TIMED_OUT | 按相同事件查找，返回 KERN_NOT_WAITING |

[编译脚本](xnu_queue.py)从固定版本的 XNU 源码提取上述函数。[等待适配代码](early/smp_wait.c)检查线程状态和定时器计数。[调度代码](early/smp_wait.h)分配两方角色并通知空闲核心。运行线程的 1 ms 时间片、GICv3 核间中断和没有可执行任务时的最早期限唤醒沿用持续调度实验。

## 本地实测

QEMU virt，多线程 TCG，512 MiB。HVC 和 SMC 分别组合 19.2 MHz、62.5 MHz，每组带执行轨迹启动十次。

| 核心数 | 启动 | 完成线程 | 两轮唤醒 | 第二轮事件先到 | 第二轮超时先到 | 无指定顺序时事件 / 超时先到 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 40 | 160 | 320 | 89 | 71 | 49 / 31 |
| 4 | 40 | 320 | 640 | 202 | 118 | 122 / 38 |
| 8 | 40 | 640 | 1,280 | 469 | 171 | 309 / 11 |
| 合计 | 120 | 1,120 | 2,240 | 760 | 360 | 480 / 80 |

全部 1,120 次重复事件和 1,120 次上一轮旧事件均未增加唤醒次数。2,240 次唤醒中，1,732 次恢复计算的核心与休眠前不同。37 次启动进入过所有工作线程都暂停的定时等待路径。各次执行的顺序和换核次数可以变化。

另用四核 SMC 镜像做了故障注入。两份对照通过，九份临时修改均被检出。分别修改事件键的轮次、旧事件目标、超时回调次数（遗漏和重复）、事件接收者、截止时间、可运行计数（漏计和重复）以及取消时的时钟检查。故障镜像未提交。

## 如何复测

按 [Linux 构建说明](XNU.md#在-linux-上复测)准备依赖。已有工作目录也需要重新编译 XNU 对象。以下命令会生成并追踪九类多核镜像，共 108 组。

~~~sh
python3 build_board.py
python3 diagnostic_sources.py --entry
python3 xnu_smp.py --build --trace
python3 -m unittest test_smp_wait test_stream
~~~

只复测新镜像的 120 次启动，可在完成构建后运行以下脚本。相同配置会覆盖上一轮日志，脚本在每次启动后立即检查并汇总。

~~~sh
python3 - <<'PY'
from collections import Counter
import xnu_smp as smp
import xnu_stream as st

total = Counter()
for _ in range(10):
    for n in smp.SIZES:
        for method in smp.METHODS:
            for hz in smp.xnu_timer.RATES:
                smp.boot(n,method,hz,trace=True,smpwait=True)
                log = smp.OUT/f'smpwait{n}-{method}-{hz}.log'
                rows = st.decode(log.read_text(),n,method,hz,smpwait=True)
                stats = st.replay(rows,n,hz,smpwait=True)
                stats.pop('peak')
                total.update(stats)
assert [total[k] for k in ('DONE','EXPIRE','DUPLICATE','WAKE')]==[1120,1120,1120,2240]
assert total['event_wins']+total['timeout_wins']==1120
assert total['free_event_wins']+total['free_timeout_wins']==560
print(total)
PY
~~~

[主机重放程序](xnu_stream.py)按登记时间重算截止时间，检查发起核心、胜负、重复事件、最终入队和调度顺序。启用追踪后还会核对 XNU 函数入口的执行顺序。[双核串口样本与反例](test_smp_wait.py)可以脱离 QEMU 运行。

## 适用范围

两个核心分别执行竞争操作，共用调度取号锁。WaitQ 和线程的内部锁用持锁状态检查代替，尚未验证 XNU 独立锁的并发竞争。定时器由测试程序登记并按虚拟时钟到期派发，使用 XNU 的超时回调和等待队列移除逻辑。运行队列的实际入队会延迟到两方返回。这里未覆盖回调晚于下一轮重新登记、完整 XNU 时钟服务或 SM-N9860 真机启动。镜像仅供 QEMU 使用。
