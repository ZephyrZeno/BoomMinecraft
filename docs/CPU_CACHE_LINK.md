# 处理器缓存排序函数的链接与启动结果（v1125）

新程序三次从原版服务端 `Main.main` 进入初始化，均越过了[上次实跑](JNA_WBEM_VT_TYPE.md)停下的函数创建位置。随后，`AbstractCentralProcessor` 构造方法读取逻辑处理器的物理封装编号时，触发了尚未接入的方法诊断。三次都以退出码 86 结束，服务端未就绪，也未创建世界。

| 实跑位置 | 原始方法 | 字节码偏移 | 调用 |
| --- | --- | --- | --- |
| 上次 | `orderedProcCaches` | 6 | 创建排序键函数 |
| 本次 | `AbstractCentralProcessor.<init>` | 299 | `LogicalProcessor.getPhysicalPackageNumber()` |

## 已链接的代码

接入[原始排序键方法](CPU_CACHE_SORT_KEY.md)和[运行时数据](CPU_CACHE_RUNTIME.md)后，程序共包含 95,181 个原始方法。这一计数包括 JDK 和依赖库。新程序替换了 73 个目标文件，新增 4 个，共链接 1,315 个。五张类查询表各有 116,728 行，三个生成方法和一个原始方法使栈保护增至 115,186 处。

[调用校验器](../scripts/original-static-lambda-implementation-linked.py)将工厂、生成的 `apply` 和原始实现关联起来。它对照实际可执行文件中的函数范围、字节码位置和指令，检查了十个新增接收者条目、三个生成方法的调用目标，以及排序键函数内的六处调用。三个虚调用经过分派表，另外三个直接调用 `Enum.ordinal`、`Integer.highestOneBit` 和 `Integer.valueOf`。运行报告没有记录比较器的实际调用次数。

## 无账号测试

在项目隔离目录运行原生程序，参数为 `nogui`，使用汇编运行时。三次进程的报告均指向诊断行 138725。退出时原生内存管理器记录 236 次分配和 236 次释放，未报告未释放的分配或持有的监视器。

类初始化记录中，就绪数从上次的 2,666 至 2,667 增到本次三次一致的 2,676。仍有两个与上次相同的失败记录，涉及 `ManagementFactory` 和 Log4j 的 `JmxRuntimeInputArgumentsLookup`，均指向 `ClassLoader.loadLibrary`。它们和本次结束进程的诊断分开记录。

[新增六项测试](../tests/original_static_lambda_implementation_linked.py)覆盖调用目标、原始方法体、指令位置、调用缺失和重复等情况。另用五组错误符号地址复核实际程序，校验器均拒绝了错误映射。667 项专项测试和 2,474 项回归测试通过，两组有重叠。

## 下一步

三份报告都定位到原始方法 521687。自研翻译器已将其 5 字节的原始代码编译成汇编，保留三个指令位置，两次汇编结果一致，六个外部引用都有对应定义。仍需把此方法接入调用表，替换原诊断入口，重新链接并运行。
