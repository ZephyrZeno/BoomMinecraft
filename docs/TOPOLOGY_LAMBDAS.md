# 处理器拓扑查询与比较器工厂（v1054）

自研 x64 汇编程序使用原版 1.21.1 服务端入口和 `nogui` 参数，未使用账号。6 次独立运行中有 5 次进入 `Main` 并越过[上次停点](PROCESSOR_CACHE.md)，在 JDK 的 `Comparator.comparing(Function)` 中退出。另有 1 次在进入 `Main` 前退出。服务器尚未就绪，未进入世界。

## 从原版调用到汇编

在 `oshi.driver.windows.LogicalProcessorInformation.getLogicalProcessorInformationEx()` 中接入三个不捕获变量的 `Function` 工厂。校验覆盖原始调用位置、常量池、汇编跳转和目标程序中的方法地址。

| 字节码偏移 | 常量池索引 | 参数类型 | 生成类 ID | 原实现方法 ID |
| --- | --- | --- | --- | --- |
| 255 | 99 | `GROUP_AFFINITY` | 116657 | 521292 |
| 269 | 113 | `GROUP_AFFINITY[]` | 116658 | 521291 |
| 284 | 114 | `NUMA_NODE_RELATIONSHIP` | 116659 | 521290 |

三个生成类各有构造方法、工厂和 `apply` 方法。另接入上表三个原实现和共用的 JNA `IntegerType.longValue()`。[元数据检查](../scripts/original-static-lambda-consumers.py)核对类型、方法、字段编号和数组转换。[链接检查](../scripts/original-static-lambda-linked.py)在 10 张分派表中核对 30 条新增记录，覆盖 `Function.apply`、默认方法和继承自 `Object` 的方法。调用地址可达只能证明链接关系，无法证明每个分支都在实跑中执行过。

## 运行结果

| 次数 | 位置 | 退出码 |
| --- | --- | --- |
| 5 | `java.util.Comparator.comparing(Function)`，偏移 6，主线程和进程均记录诊断行 5544 | 86 |
| 1 | `MethodHandles.Lookup.ClassDefiner.defineClass`，偏移 57，三个 System 初始化阶段已完成，尚未进入主方法 | 70 |

进入主方法的五个进程均完成 Windows 处理器查询。每次记录 53 次原生内存分配和 53 次释放，退出时未留存活分配或租约。另一次早退的根因仍待定位。

[比较器来源检查](../scripts/original-comparator-factory-source.py)确认，`comparing` 偏移 6 和 `$deserializeLambda$` 偏移 439 共用常量池第 61 项。诊断表将该项关联到后者，线程记录和原始字节码将本次停点定位到前者。两个调用在最终程序中跳向同一个未实现的工厂。比较方法本身已纳入翻译。

下一步需要实现这个 `altMetafactory` 工厂。它捕获一个 `Function` 引用，生成的比较器要支持 `Serializable`，引导参数指定零个额外桥接签名。仍需验证实例创建、捕获引用的生命周期、排序调用和序列化行为。

## 验证范围

共链接 1,215 个目标文件，核对 74 个变更文件和 5 个沿用的依赖。当前选择了 94,266 个原始方法，包含 JDK 和依赖库。该数量无法衡量游戏启动完成率。

本轮通过 163 组共 1,564 项测试，包含[静态工厂与链接](../tests/original_static_lambda.py)和[共享比较器诊断](../tests/original_comparator_factory.py)。沿用已验证的 Rust 编译器，未重跑其 124 项单测。尚未完成服务端就绪、原版世界、客户端汇编 Vulkan 画面、启动器端到端启动或游戏内多核加速验证。
