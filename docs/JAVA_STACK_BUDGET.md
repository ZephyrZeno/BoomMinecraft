# Java 深层调用的栈空间检查

Minecraft Java 版 1.21.1 的 Windows x64 服务端开发程序完成 7 次无账号 `nogui` 测试。4 次进入原版 `Main.main`，都越过了[上次的栈溢出位置](JNA_POINTER_BATCH_LINK.md)。目前仍未完成服务端启动或创建世界。

## 实际启动结果

| 次数 | 到达位置 | 停止原因 |
| ---: | --- | --- |
| 4 | 进入服务端主方法，读取一条 WMI 结果并释放 | JNA 的 `Structure.fieldOrder()` 调用 `Union.getFieldOrder()` 时，后者还没有接入当前镜像 |
| 3 | 完成三个 System 初始化阶段，随后在初始化服务端入口类时退出 | `MethodHandles$Lookup$ClassDefiner.defineClass` 在字节码位置 57 报错，未进入主方法 |

进入主方法的 4 次运行中，两个 VARIANT 类的失败记录均指向方法 224173 的位置 29。按诊断行 138797 回查原始类文件，实际需要接入的方法是 224315，签名为 `com/sun/jna/Union.getFieldOrder()Ljava/util/List;`。它有原始 Java 字节码。外层错误仍由 `WmiQuery.enumerateProperties` 的位置 212 传出。

7 次进程均自然结束，退出码分别为 86（4 次）和 70（3 次）。进入主方法的运行每次记录 67 次原生分配和 67 次释放，提前退出的运行每次各 43 次。7 次退出时监视器计数、运行时登记的存活内存块和动态库计数均为零，原生内存关闭与解绑返回 0。上次溢出时残留的三个监视器没有再出现。其他异常路径的资源回收仍需单独验证。

## 汇编执行规则

| 进入新方法前的活动帧数 | 行为 |
| --- | --- |
| 0–127 | 沿用快速路径 |
| 128–255 | 汇编函数通过 [GetCurrentThreadStackLimits](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getcurrentthreadstacklimits) 读取当前线程栈边界。栈指针必须在边界内，距离下界至少 1 MiB |
| 256 及以上，或剩余空间不足 | 进入原方法的 `StackOverflowError` 分支，不增加深度计数 |

上限和余量是本轮开发程序的保守取值。服务端主线程保留 8 MiB 栈。检查在被调用方法建立 Win64 栈帧后执行，无法保证任意本地调用或超大栈帧都不会耗尽栈。

[构建步骤](../scripts/assemble-java-stack-budget.py)按原目标文件顺序清点候选检查，再对[生成的汇编](../scripts/java-stack-budget-source.py)核对方法、寄存器、栈帧和异常出口。下一次构建仍从原始方法源码开始。两个无关的常量 128 保持不变。另修正了[比较器生成器](../scripts/serializable-comparator-assembly.py)中 `writeReplace` 栈溢出时误报 `compare` 编号的问题。

## 如何验证

- 复用 749 个原目标文件，替换 523 个，加入 1 个汇编检查模块。524 个新增或替换的单元各汇编两次，除 COFF 时间戳外逐字节比对。
- [最终机器码校验](../scripts/java-stack-budget-linked.py)覆盖 114,366 个调用深度检查，逐处核对快速分支、深度上限、检查函数地址、计数器和异常出口。变更单元共核对 7,464,233 处重定位。
- [15 项专项测试](../tests/java_stack_budget.py)包含 512 KiB 和 8 MiB 栈的两个独立 Win64 程序。开发回归共通过 1,984 项。原始 Java 方法选择数仍为 94,476，包含服务端及依赖库。

这一策略已用于本轮服务端开发构建。启动器自动构建、完整原版启动、世界创建、客户端 Vulkan 画面和游戏内多核性能仍待验证。
