# 处理器缓存与动态调用（v1053）

本版将 OSHI 的 `ProcessorCache.hashCode()`、`equals()` 和五个字段读取方法接入 Windows x64 无账号服务端。7 次独立的 `nogui` 启动中有 6 次进入原版 `Main` 并越过[上次的停点](JNA_HASH_CODES.md)，1 次在进入 `Main` 前退出。服务器尚未就绪。

## 两种运行结果

| 次数 | 实际位置 | 结果 |
| --- | --- | --- |
| 6 | `oshi.driver.windows.LogicalProcessorInformation.getLogicalProcessorInformationEx()`，字节码偏移 255 | 主线程和进程均报告第 138897 行，缺少动态调用的 Lambda 工厂，退出码 86 |
| 1 | `MethodHandles.Lookup.ClassDefiner.defineClass`，字节码偏移 57 | 已完成三个 System 初始化阶段，尚未进入游戏主方法，退出码 70 |

进入主方法的各次运行都完成了 Windows 处理器信息查询。每次记录到 53 次原生内存分配和 53 次释放，退出时没有存活分配或租约。读取处理器信息不能衡量游戏内的多核加速。

提前退出时，`FieldOrder` 和 `Kernel32` 对应的类尚未完成初始化。报告能定位退出时所在的调用，尚不能确定偶发退出的根因。

## 已链接的代码

本版选入 94,262 个 Java 方法，包含 JDK 和依赖库，链接 1,212 个目标文件。[调用检查工具](../scripts/original-incoming-object-path.py)从原始 `Object` 声明和当前类层次重建 `hashCode`、`equals` 的类调用与接口调用表。4 张表共 214,872 行，每张包含 5,864 个生成类型。已在可执行文件中核对 340 个调用入口、640 处调用位置和 7 个新方法内的 33 处字段访问或调用。链接结果无法说明每个方法都在本次启动中执行过。

## 下一批代码

[动态调用分析工具](../scripts/original-entry-lambda-batch.py)核对两份独立运行记录、原始调用指令、常量池和标准 `LambdaMetafactory` 参数。可执行文件中的三个调用地址、诊断行和原始类摘要均与记录吻合。

| 字节码偏移 | 常量池索引 | 生成函数的参数类型 | 依据 |
| --- | --- | --- | --- |
| 255 | 99 | `GROUP_AFFINITY` | 本次实跑停点 |
| 269 | 113 | `GROUP_AFFINITY[]` | 同一方法中预先选取 |
| 284 | 114 | `NUMA_NODE_RELATIONSHIP` | 同一方法中预先选取 |

已生成三个候选类文件。三个原始 Lambda 实现与共用的 JNA `IntegerType.longValue()` 均已单独编译为汇编，覆盖 67 字节原始代码、37 个字节码位置，20 个导入符号均可解析。还需将实现方法、工厂以及生成类型的运行时数据一起接入，再验证能否越过偏移 255。

本轮 161 组共 1,547 项测试通过，包含[调用路径回归](../tests/original_incoming_object_path.py)和[动态调用回归](../tests/original_entry_lambda_batch.py)。尚未验证原版世界创建、客户端 Vulkan 画面或游戏内多核性能。
