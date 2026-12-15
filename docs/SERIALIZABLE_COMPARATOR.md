# 可序列化比较器与处理器 ID 查询（v1055）

最新 Windows x64 开发候选版使用 1.21.1 原版服务端入口和 `nogui` 参数。6 次独立无账号运行都进入主方法，越过了[上版的比较器停点](TOPOLOGY_LAMBDAS.md)。6 次都以退出码 86 结束，服务端尚未就绪，没有创建世界。

## 目前停在哪里

`Win32Processor.queryProcessorId()` 在字节码偏移 22 调用 `WmiQueryHandler.queryWMI(WmiQuery)`。每次运行的主线程和进程都记录了诊断行 136907。对照原始类文件后，调用方方法 ID 为 521636，待翻译的方法 ID 为 524518。首个缺口是 OSHI 的 Java 方法，尚未验证完整的 Windows WMI 查询。

[依赖分析](../scripts/original-entry-diagnostic-batch.py)为这一轮生成了 64 个待编译的 Java 方法请求，涉及 8 张需要补齐的接口分派表。还需核对一处 `Object.getClass()` 原生调用的现有实现。该批次尚未编译或接入，后续可能出现新的依赖。

这 6 次实跑都完成了 Windows 处理器拓扑查询。每次在受监测的原生内存服务中记录了 53 次分配和 53 次释放，退出时存活分配和租约均为零。这些数据不代表游戏内存占用或多核加速效果。上版曾有一次偶发早退，本次没有复现，根因仍未确认。

## 比较器如何执行

[生成器](../scripts/serializable-comparator-source.py)从 JDK 21 的两个原始调用位置核对同一个 `altMetafactory` 站点。它捕获一个 `Function`，声明 `Comparator` 和 `Serializable` 两个接口，额外的桥接签名数量为零。[汇编后端](../scripts/serializable-comparator-assembly.py)生成四个 Win64 方法。

| 方法 | 行为 |
| --- | --- |
| `<init>` | 把捕获的函数保存到 GC 可追踪的引用字段 |
| `$capture` | 分配并初始化比较器实例 |
| `compare` | 把捕获的函数和两个操作数传给原始 JDK 比较方法 |
| `writeReplace` | 构造序列化所需的 `SerializedLambda`，原始构造方法会克隆捕获参数数组 |

[运行时](../scripts/serializable-comparator-runtime.py)、[反射成员](../scripts/serializable-comparator-members.py)和[分派表](../scripts/serializable-comparator-tables.py)保留已有编号。新增 1 个类型、4 个生成方法和 1 个引用字段。选择的原始方法增至 94,267 个，含 JDK 和依赖库，不能换算为游戏完成率。

## 验证边界

- [Win64 独立测试](../tests/serializable_comparator_native.py)通过 92 项检查，使用项目的汇编堆和显式 GC。部分协作方法由受控测试代码提供。完整序列化字节流仅在[开发用 JDK 对照测试](../tests/fixtures/ComparatorFactoryOracle.java)中验证。服务端运行没有 JVM 回退。
- 首批候选程序暴露了方法签名、隐藏类、类加载、常量池和栈遍历元数据未同步的问题。[链接检查](../scripts/serializable-comparator-linked.py)及[回归测试](../tests/serializable_comparator_linked.py)覆盖这些表、原始工厂的两个调用位置、15 条接收者分派记录和 4 个生成方法的调用关系。链接成功无法证明每条分支都已运行。
- 最终候选程序链接了 1,219 个目标文件，核对 76 个变更文件。共 166 组、1,600 项回归测试通过，未重跑未修改的 Rust 编译器单测。上述 6 次启动都使用同一份最终候选程序，早期调试版本不计入这组结果。
- 启动器的一键启动流程、客户端汇编 Vulkan 画面、原版世界和游戏内性能仍待端到端验证。模组兼容留待原版阶段完成后推进。
