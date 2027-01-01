# 独立线程锁、WaitQ 锁与提前唤醒

线程登记等待后，系统可能还没来得及把它切出。此时另一核心发来事件，是否需要重新入队，取决于线程锁保护下的 TH_RUN 状态。单看栈是否已经切换，可能会判断错误。

本实验在 ARM64 QEMU 上使用同一条 XNU FIFO 等待队列和每个工作线程各自的取号锁。两轮压力测试各启动 120 次。启用跨核时序检查的第二轮完成 4,480 次等待，其中 1,163 次无需入队，3,317 次只入队一次。

后续实验把虚拟定时器和跨核迁移接入独立锁模型，见[跨核迁移后的定时器重新登记](REARM.md)。

## 锁和核间分工

偶数核心运行工作线程，紧邻的奇数核心发送事件。每对核心独立执行八种时序，每种两遍。四核和八核配置中，不同核心对同时访问同一条等待队列。事件键的低 32 位相同，高位区分线程和轮次。

- [锁适配代码](early/interlock_env.h)使用 ARM64 原子操作分配票号，以 acquire 和 release 顺序移交锁。每个核心分别记录线程锁、WaitQ 锁及禁止抢占状态。轮次之间没有全核同步点。
- [等待适配代码](early/interlock.c)在持有线程锁时提交阻塞。仅当线程仍在等待时才清除 TH_RUN。若 XNU 已在原地完成唤醒，线程保持可运行。若线程已经阻塞，thread_setrun 调用 XNU 运行队列，等两方完成后由原核心取出。
- [多核入口](early/interlock.h)执行上下文切换，并安排两个核心之间的时序。[构建脚本](xnu_queue.py)为本实验单独编译 XNU 函数，保留[上一版共享调度锁实验](SMP-WAIT.md)作为对照。

### 八种时序

| 模式 | 发生顺序 | 检查重点 |
| --- | --- | --- |
| EARLY | 事件在工作线程切出前完成 | 工作线程继续运行，本轮没有上下文切换 |
| SAVED | 已切回空闲栈，尚未提交阻塞 | TH_RUN 仍有效，直接切回原栈 |
| LATE | 已提交阻塞后收到事件 | 运行队列入队和出队各一次 |
| TIMEOUT | 超时回调完成后收到事件 | 后到事件找不到等待者 |
| INVERT | 超时方持有线程锁，事件方持有 WaitQ 锁并请求线程锁 | 超时方释放线程锁，重取后发现目标已离队 |
| RETRY | 锁顺序同上，事件方查找上一轮的事件键 | 查找失败，超时方重取锁后移除当前等待者 |
| RACE | 两方到同一期限后独立执行 | 事件与超时只能有一方使线程可运行 |
| COMMIT | 事件方与工作线程切出、提交阻塞并发 | 允许直接恢复或一次入队，核对实际调用顺序 |

在 INVERT 和 RETRY 中，探针控制初始持锁顺序。后面的放锁、等待票号、重取线程锁和重新核对所属队列由 XNU 的 `waitq_pull_thread_locked` 执行。INVERT 还要求事件方在超时方放开线程锁前已经取得该线程锁的排队票号。

## 本地结果

QEMU 10.0.13，多线程 TCG，512 MiB。每种核心数分别组合 HVC、SMC 和 19.2 MHz、62.5 MHz，每种配置带执行轨迹重复十次。以下数据来自启用跨核时序检查的第二轮。

| 核心数 | 启动 | 等待 | 无需入队 | 一次入队 | 放锁后重取 | 重取时已离队 | 重取后移除 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 40 | 640 | 167 | 473 | 197 | 117 | 80 |
| 4 | 40 | 1,280 | 339 | 941 | 419 | 218 | 201 |
| 8 | 40 | 2,560 | 657 | 1,903 | 957 | 414 | 543 |
| 合计 | 120 | 4,480 | 1,163 | 3,317 | 1,573 | 749 | 824 |

560 次 COMMIT 中，43 次提前恢复，517 次需要入队。560 次 RACE 中，事件先完成 325 次，超时先完成 235 次。另观察到 29 次超时处理时线程已离开等待队列、正在唤醒的情况。以上次数可能随虚拟机调度变化。

[主机检查器](xnu_interlock.py)根据每次等待的结果重建两方的调用序列，检查等待登记、线程放锁和重取、运行队列及上下文切换，再核对关键调用在两个核心之间的先后关系。每轮恢复后额外发送一次相同事件，要求返回 KERN_NOT_WAITING。结束时核对等待队列为空，所有锁发出的票号均已处理。本轮核对了 15,544 张 WaitQ 票号。

两份未修改的四核对照镜像通过。十份临时故障镜像均被拒绝，覆盖错误事件、漏发、重复或遗漏入队、未清除 TH_RUN、错误的放锁和重取标记、重复超时、错误票号和错误胜方。另对一份双核轨迹逐个删除、重复或修改 520 个调用的核心编号，再把一次发信提前到切栈前，1,561 份异常轨迹均被拒绝。临时镜像和运行日志未提交。

## 复测

按 [Linux 构建说明](XNU.md#在-linux-上复测)准备依赖。已有构建目录也要重新生成 XNU 对象。常规回归 `qemu_check.py --context` 检查串口记录，下面的第三条命令另核对九类镜像共 108 组执行轨迹。

~~~sh
python3 build_board.py
python3 diagnostic_sources.py --entry
python3 xnu_smp.py --build --trace
python3 -m unittest test_interlock
~~~

只重复新镜像的 120 次启动可在完成构建后执行以下脚本。每次启动覆盖同配置的旧串口记录，脚本在下一次启动前汇总。

~~~sh
python3 - <<'PY'
from collections import Counter
import xnu_smp as smp
import xnu_interlock as locks

total = Counter()
for _ in range(10):
    for n in smp.SIZES:
        for method in smp.METHODS:
            for hz in smp.xnu_timer.RATES:
                smp.boot(n,method,hz,trace=True,interlock=True)
                log = smp.OUT/f'interlock{n}-{method}-{hz}.log'
                record = smp.read_record(log.read_text(),locks.fields(n,method,hz))
                total.update(locks.verify(record,n))
assert total['inline']+total['queued']==total['waits']==4480
assert total['rechecked_remove']+total['rechecked_miss']==total['deferred']
assert total['event_first']+total['timeout_first']==560
assert total['commit_early']+total['commit_late']==560
print(total)
PY
~~~

## 验证范围

使用的是固定版本 XNU 的等待、唤醒、超时回调、运行队列和栈切换代码。取号锁由实验实现，工作线程固定在原核心，IRQ 保持屏蔽。定时场景轮询虚拟计数器到期后调用 thread_timer_expire。仍需验证中断驱动下的同类竞争、线程迁移和跨轮次的延迟回调。该 ELF 仅用于 QEMU，未验证 SM-N9860 真机启动。
