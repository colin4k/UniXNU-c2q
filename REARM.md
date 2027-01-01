# 跨核迁移后的定时器重新登记

一个工作线程在两个核心之间往返。第一轮的定时器中断已经到达，但回调尚未执行，事件先唤醒线程。线程换核后复用同一定时器登记下一次等待。实验检查旧回调只能归还自己的引用，只有当前轮的超时可以结束新等待。

当前镜像已接入[XNU 每核定时器队列](TIMER-QUEUE.md)。[锁竞争实验](TIMER-QUEUE.md#锁竞争与异步出队)还在每次往返中插入一次定时器锁竞争。下文保留接入前的实验结果，复测命令使用当前版本。

**初版第二轮实测**　120 次启动、4,480 次迁移，2,240 次迟到回调均未误唤醒新等待。8,400 次额外的回调重放均被拒绝。每次恢复都核对当前线程、核心编号、原栈标记和运行队列。

## 两个核心如何协作

1. 偶数核心 A 上的线程调用 XNU 等待队列登记 1 ms 期限，切回空闲栈后清除 `TH_RUN`。B 完成定时器迁移和远端取消，A 根据队首期限启用 ARM 虚拟定时器。PPI 27 触发 XNU 队列派发，回调记录本轮编号和到期时间，稍后才处理唤醒。
2. A 向相邻的奇数核心 B 发送 SGI 0。B 通过 `waitq_wakeup64_one` 唤醒线程。XNU 的 `timer_call_cancel` 返回假，因为第一轮的定时器已出队。线程保留一个活跃引用。线程从 B 的运行队列取出，在原有栈上恢复。
3. 工作线程在 B 上使用同一个 `timer_call` 登记 2 ms 的新期限。此时有两个活跃引用。B 通过 SGI 0 通知 A 执行旧回调，另由 B 的 PPI 27 驱动新超时。两次通知的先后按下表控制。
4. [回调适配层](early/rearm.c)在线程锁内校验轮次和派发状态。旧回调只归还自己的引用。当前回调调用固定版本 XNU 的 `thread_timer_expire` 和 `clear_wait_internal`，恰好入队一次。两方完成后，A 取出工作线程并恢复，检查引用数归零。

[多核入口](early/rearm.h)沿用[独立锁实验](INTERLOCK.md)的线程锁和共享 FIFO 锁。中断只在空闲栈等待时开放。每对核心独立完成八个往返，每种时序执行两次。

| 时序 | 旧回调的派发点 | 预期 |
| --- | --- | --- |
| BEFORE_SWITCH | 新等待已登记、线程还在 B 上 | 新等待保持有效 |
| BLOCKED | B 已提交阻塞、尚未开放新定时器中断 | 新等待保持有效 |
| AFTER_EXPIRY | 新超时已处理，线程尚未在 A 上恢复 | 仅归还最后一个引用 |
| OVERLAP | B 在 PPI 处理程序内发出 SGI，两个核心竞争 | 允许在新超时处理前、放锁期间或处理后归还旧引用 |

## 初版验证记录

QEMU 10.0.13，virt、GICv3、多线程 TCG、512 MiB。HVC 和 SMC 分别组合 19.2 MHz、62.5 MHz，每个配置带轨迹启动十次。第一轮和加入锁重试轨迹检查后的第二轮各通过 120 次启动。下表仅统计第二轮。

| 核心 | 启动 | 迁移 | 迟到回调 | 额外重放 | 并发时新等待有效 | 放锁窗口 | 新超时完成 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 40 | 640 | 320 | 1,200 | 18 | 0 | 62 |
| 4 | 40 | 1,280 | 640 | 2,400 | 17 | 1 | 142 |
| 8 | 40 | 2,560 | 1,280 | 4,800 | 45 | 18 | 257 |
| 合计 | 120 | 4,480 | 2,240 | 8,400 | 80 | 19 | 461 |

最后三列只统计 560 次 OVERLAP。19 次旧回调取得线程锁时，新定时器的 `armed` 标志已清除，活跃引用数仍是 2。[主机检查器](xnu_rearm.py)要求同一轮轨迹出现 `waitq_lock_wait`，且跨核调用顺序与该窗口相容。并发比例会随虚拟机调度变化。

每次往返重放两次已处理的回调。每对核心从第二次往返起，还会在两个槽位分别复用时重放旧编号。另用两份未修改的四核对照镜像和 12 份故障镜像验证轮次、期限、取消结果、引用计数、重复派发、槽位状态、队列票号和恢复记录。两份对照通过，全部故障均被检出。对一次双核轨迹的 425 个调用分别删除、重复和更换核心，再改动一次跨核顺序，共 1,276 份异常轨迹均被拒绝。临时镜像和日志未提交。

## 复测

按 [Linux 构建说明](XNU.md#在-linux-上复测)准备依赖。已有工作目录也要重新编译 XNU 对象。下面第三条命令验证九类镜像共 108 组执行轨迹。

~~~sh
python3 build_board.py
python3 diagnostic_sources.py --entry
python3 xnu_smp.py --build --trace
python3 -m unittest test_rearm
~~~

只重复新镜像的 120 次启动，可在完成构建后执行以下脚本。每次会覆盖同配置旧日志，脚本在下一次运行前汇总。

~~~sh
python3 - <<'PY'
from collections import Counter
import xnu_smp as smp
import xnu_rearm as model

total = Counter()
for _ in range(10):
    for n in smp.SIZES:
        for method in smp.METHODS:
            for hz in smp.xnu_timer.RATES:
                smp.boot(n,method,hz,trace=True,rearm=True)
                log = smp.OUT/f'rearm{n}-{method}-{hz}.log'
                rec = smp.read_record(log.read_text(),model.fields(n,method,hz))
                total.update(model.verify(rec,n,hz))
assert [total[k] for k in ('moves','stale','replays')]==[4480,2240,8400]
assert total['migrated']==total['dispatches']==4480
assert total['local_rejects']==total['remote_cancels']==total['migrated_fires']==2240
assert total['migrate_skips']==total['expire_skips']==1120
assert total['detached']==2240
assert total['canceled']==total['rearmed']==total['replacements']==1120
assert total['still_armed']+total['clearing']+total['retired']==560
print(total)
PY
~~~

## 验证范围

轮次编号、两个派发槽与旧引用回收由测试适配层实现。初版模拟取消结果，当前版本由固定版本 XNU 的队列状态决定取消结果。每个线程限定在一对核心之间，返回 A 前等两方结束。结果仅适用于此 QEMU 模型，未验证 SM-N9860 真机启动或完整 XNU 内核。
