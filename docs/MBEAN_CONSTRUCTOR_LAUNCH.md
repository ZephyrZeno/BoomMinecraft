# 原生服务端的 JMX 初始化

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
