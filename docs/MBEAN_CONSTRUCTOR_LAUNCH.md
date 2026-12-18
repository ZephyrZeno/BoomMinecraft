# 原生服务端的 JMX 初始化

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
