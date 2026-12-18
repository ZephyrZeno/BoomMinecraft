# 原生服务端的 JMX 初始化

## 进入第二个 JMX 回调（v1206）

三次独立的无账号原生 `nogui` 启动都进入了 `JmxMBeanServer$2.run()`。偏移 17 的 `invokeinterface` 调用命中 `DefaultMBeanServerInterceptor.registerMBean()` 的诊断入口（行 130041）。三次分别有 1,826、1,825、1,826 个类就绪，退出码均为 86。服务端主类仍在初始化，`Main.main()` 未执行，没有创建世界。

另六次只读跟踪都复现了同一停点。最后三次在停点读取了全部 46,938 个类描述符。隐藏类槽位以外的 1,778 个就绪类完全一致。变化的 31 个编号都属于 `java.lang.invoke.LambdaForm$MH`，这个类型的就绪数量分别为 40、40、39。尚未确定变化原因。常规报告只保存总数和失败类，无法回溯前三次启动各自的就绪类清单。

本轮链接了第二个回调，覆盖 25 字节原始代码和 11 个指令位置。累计选中 95,356 个原始方法，包含 JDK 和依赖库。已核对特权异常回调的 136 行分派记录，以及注册接口的 4 个接收者和 3 个方法。当前程序仍保留这 3 个方法的诊断入口。

### 下一批汇编

[接口实现选择器](../scripts/original-retained-interface-replay.py)把实测命中的方法排在首位，保留完整接收者表，合并继承同一实现的接收者。每次展开依赖都会重新核对类文件和方法字节码的哈希。已选方法不会重复编译，原生声明单独记录。

从 41 个初始方法和 176 处调用出发，两轮选择分别得到 46 和 80 个方法。80 个方法均已生成 x64 汇编，通过独立汇编的目标文件比对，覆盖 5,552 字节原始代码和 2,565 个指令位置。它们尚未链接或执行。仍有 25 个分派目标待展开，单方法目标文件引用的 171 个待绑定符号分为以下几类。

| 依赖 | 数量 |
| --- | --- |
| 虚调用和接口调用 | 65 和 51 |
| `invokedynamic` 调用 | 25 |
| 类状态和静态字段 | 4 和 23 |
| JDK 原生方法 | 3 |

原始字节码确认，`DiagnosticCommandImpl.getMBeanInfo()` 在偏移 30 和 36 调用 `getDiagnosticCommands()` 和 `getDiagnosticCommandInfo()`。内部类 `Wrapper.execute()` 在偏移 35 和 109 调用 `executeDiagnosticCommand()`。这些原生声明仍需适配，本轮启动未验证其执行。

回归测试 3,332 项通过，含 9 项新增测试。另跑的 472 项专项测试与回归集有重叠。

## 通过首个 JMX 回调（v1205）

三次独立的原生 `nogui` 启动均通过 `JmxMBeanServer$1.run()`，随后停在 `JmxMBeanServer$2.run()Ljava/lang/Object;` 的诊断入口。三次退出码均为 86，每次有 1,825 个类就绪。服务端主类仍未完成初始化，`Main.main()` 没有执行，未创建世界。

另外三次只读跟踪均重现了第 130753 行诊断。两个回调都位于 `AccessController.executePrivileged()` 的字节码偏移 29，但属于不同重载。首个回调使用 `PrivilegedAction`，第二个使用 `PrivilegedExceptionAction`。在本轮可执行文件中分别核对了两张分派表的 661 行和 136 行。第二个回调的原始字节码在偏移 17 调用 `MBeanServer.registerMBean()`，本轮尚未执行这条调用。

| 项目 | 结果 |
| --- | --- |
| 原始方法 | 新增 11 个，覆盖 3,508 字节原始代码和 2,159 个指令位置。累计选中 95,355 个方法，包含 JDK 和依赖库 |
| 接口与虚调用 | 核对 4 个新增调用点和 4 张表的 8 行，保留已有接收者 |
| 字符串拼接 | [链接检查器](../scripts/original-concat-linked.py)核对了 `MBeanPermission.getMask()` 的拼接数据、20 个 UTF-16 码元和参数顺序，并检查汇编调用传给 `boom_java_concat` 的数据地址。未主动触发权限错误分支 |
| 回归 | 3,323 项通过，含 7 项新增检查。另跑的 428 项专项测试与回归集有重叠 |

第二个回调已经单独生成汇编。合并后的方法入口、方法体和调用适配代码通过了目标文件比对，尚未链接进本轮启动程序。既有的 `registerMBean()` 接口表保留了 4 个接收者，分别指向 3 个实现（5226、5512、6122）。逐项检查目标文件后确认，这 3 个实现目前都只有诊断入口。

## 进入 JMX 服务器初始化（v1204）

三次独立的无账号 `nogui` 启动都通过了此前缺失的 `MBeanServerBuilder.newMBeanServer()` 入口。初始化过程中，JDK 在 `AccessController.executePrivileged()` 的字节码偏移 29 调用 `PrivilegedAction.run()`。诊断行 130752 指向 `JmxMBeanServer$1.run()Ljava/lang/Object;`，该方法尚未链接。三次退出码均为 86，均有 1,822 个类就绪。Minecraft 服务端主类仍在初始化，`Main.main()` 未执行，没有创建世界。

另外三次只读跟踪与正常启动一致。首次写入诊断时，`ClassLoaderRepositorySupport`、`MBeanInstantiator` 和 `JmxMBeanServer$1` 已完成类初始化。所有运行均使用项目隔离目录和原生汇编运行时，无需账号或 JVM。

### 本轮链接与验证

| 项目 | 结果 |
| --- | --- |
| 原始方法 | 新增 20 个，覆盖 832 字节原始代码和 426 个指令位置。已选方法共 95,344 个，包含 JDK 和依赖库 |
| 调用与异常 | 核对 9 个调用点、8 张分派表的 2,415 行和 11 个构造入口。`initialize()` 中保护区间为 `[18, 30)` 的两条记录仍先匹配 `SecurityException`、再匹配 `Exception` |
| 类状态 | 新增两个静态引用字段和两个类初始化异常引用，均已登记为 GC 根 |
| 回归 | 3,316 项通过。另跑的 421 项专项测试与回归集有重叠 |

### 编译前补齐依赖

[原始方法编译入口](../scripts/original-entry-replay.py)现在可以接收[依赖选择器](../scripts/original-entry-closure.py)，先反复检查新出现的虚调用目标和构造方法，再一次性提交编译请求。入口方法排在首位，原始类和方法字节码的摘要必须一致。缺少接口实现或超出方法上限时，编译器不会收到不完整的请求。

用上一版的 15 个请求复跑，第一轮找到了两个静态初始化方法和仍需翻译的 `addClassLoader()`。第二轮补齐该方法及它依赖的 `add()` 和构造方法。所得 20 个方法与本轮已链接清单一致。

[接口分派检查器](../scripts/original-dispatch-expanded-source.py)也能还原捕获引用的隐藏 Lambda。它按原始定义核对宿主类、接口和方法字节码，并逐个检查隐藏类的独立方法编号。当前 `PrivilegedAction.run()` 表有 508 行原始记录和 153 行生成记录，其中 32 行来自 4 份捕获类定义。已逐行核对可执行文件中的 661 个接收类、错误码和目标地址。

### 下一批尚未链接

从新停点选出的 11 个方法包括 `run()` 的桥接方法与实现、类加载器仓库访问和 `MBeanPermission` 的权限解析。它们覆盖 3,508 字节原始代码和 2,159 个指令位置。逐方法与合并生成的汇编已比对，4 个虚调用入口和 1 个字符串拼接入口均有对应代码和数据。与当前程序对照后，73 个外部符号均可解析。仍需替换两个诊断入口，更新构造方法、调用目录及栈信息，重新链接并运行验证。

## 创建委托对象后调用服务器工厂方法（v1203）

三次独立的无账号 `nogui` 启动都通过了 `newMBeanServerDelegate()` 和随后的非空检查。在 `MBeanServerFactory.newMBeanServer(String)` 中，停点从字节码偏移 14 移到 40。诊断行 131452 对应 `MBeanServerBuilder.newMBeanServer(String, MBeanServer, MBeanServerDelegate)`。这里的服务器是 JDK 管理组件，Minecraft 的 `Main.main()` 尚未执行。

| 检查项 | 结果 |
| --- | --- |
| 新增原始方法 | 两个工厂方法、一个构造方法和一个静态初始化方法，均已链接 |
| 静态引用 | 两个数组字段与一个类初始化异常引用已登记为 GC 根 |
| 已选原始方法 | 95,324 个，包含 JDK 和依赖库 |
| 已就绪的类 | 1,821、1,821、1,820 |
| 退出状态 | 三次退出码均为 86，只有服务端主类初始化失败 |

额外三次只读跟踪都确认委托实现类、它的父类和 `JmxMBeanServer` 已完成类初始化。跟踪报告与正常启动一致，未访问账号文件。

### 通过接口调用 getClass

`JmxMBeanServer.initialize()` 在偏移 111 通过 `MBeanServer` 接口调用 `getClass()`。[依赖选择器](../scripts/original-entry-call-batch.py)现在会确认接口身份、调用参数和引导类加载器中 `Object.getClass()` 的声明，再决定是否需要分派表。[接口检查](../scripts/original-retained-interface-batch.py)会重新核对原始字节码，防止错误标记跳过正常分派。

生成的汇编先检查接收对象是否为空，再调用 [Object.getClass 的原生入口](../src/compiler/batch_classes.rs)。已在当前可执行文件中核对该入口使用的类对象池和汇编运行时查询操作。其余 7 处接口调用仍按原始接收类表处理。

自动翻译器由这次停点选出了 15 个方法，覆盖 655 字节的原始代码和 326 个指令位置。逐方法汇编比对通过。134 个外部符号中还有 9 个需要接入，包括 6 个分派入口、2 个类记录和 1 个静态字段。这批代码尚未链接或运行。

3,306 项回归测试通过，包含 4 项新增的 [getClass 测试](../tests/original_retained_interface_batch.py)。另跑的 303 项专项测试与回归集有重叠。

## 启动结果（v1202）

三次独立的 Windows x64 `nogui` 启动都通过了 [上次的构造方法停点](INTERFACE_TEMPLATE_LAUNCH.md)。原版服务端在初始化主类时开始创建 JMX 委托对象，随后以退出码 86 结束。三次都没有调用 `Main.main()`，也没有创建世界。

| 检查项 | 结果 |
| --- | --- |
| 已链接的构造方法 | `javax.management` 中 8 个无参构造方法，含 `MBeanServerBuilder()` |
| 实际启动 | 就绪类数依次为 1,788、1,789、1,788，三次均只有服务端主类初始化失败 |
| 失败位置 | `MBeanServerFactory.newMBeanServer(String)` 的字节码偏移 14 |
| 缺失的目标 | 诊断行 131451 指向 `MBeanServerBuilder.newMBeanServerDelegate()` |

三次额外的只读跟踪与正常启动报告一致。写入诊断时，Log4j 和 `MBeanServerBuilder` 都已完成类初始化。其余七个构造方法只验证了链接结果。所有运行均使用隔离目录，无需账号，未启动 JVM。

链接后核对了 8 个构造方法的分派记录、汇编入口和栈展开信息。重新检查的 4,701 个接口分派入口和 8 个接口签名均通过。当前镜像包含 95,320 个已选原始方法，这个数量包含 JDK 和依赖库，不能用来估算可玩进度。

## 自动翻译如何处理这次停点

[启动诊断解析器](../scripts/original-entry-next-batch.py)现在可以处理服务端主类初始化期间的源码诊断。它会核对 System 初始化、主类加载器、失败位置和进程报告。初始化前后的记录不能混用。此处调用方已有汇编代码，诊断行标出的目标才需要翻译。

解析器据此选出 `MBeanServerBuilder` 和 `JmxMBeanServer` 的两个同名工厂方法，以及 `MBeanServerDelegateImpl` 构造方法。[调用解析器](../scripts/original-entry-call-batch.py)确认接收类为 `final`，且直接父类声明了公开的 `getNotificationInfo()` 实例方法。生成的汇编在构造方法偏移 19 处直接调用了已选中的父类方法。可重写的接收类仍走原有分派流程。

这三个方法的 41 字节原始代码覆盖 21 个指令位置。首次汇编后有两个外部符号尚未解析，分别对应委托实现类的类记录和 `attributeInfos` 字段。依赖选择器又找到了该类 187 字节的静态初始化方法，它负责构造 `attributeNames` 和 `attributeInfos` 两个数组。

加入静态初始化方法后，四个方法共覆盖 140 个字节码指令位置。逐方法翻译与合并生成的 8 个汇编过程核对一致。合并目标文件引用了 48 个外部符号，当前程序可以提供其中 45 个。下一次链接需要增加委托实现类的类记录和两个静态引用字段，并接入初始化及垃圾回收流程。四个方法尚未链接或执行。

3,302 项回归测试通过，其中 8 项新增用例覆盖[初始化诊断](../tests/original_entry_next_batch.py)和[继承调用](../tests/original_entry_call_batch.py)。另跑的 173 项专项测试与回归集有重叠。
