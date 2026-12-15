# 类初始化失败位置（v1083）

上轮的外层停点是 `WmiQuery.enumerateProperties` 在字节码偏移 212 创建 `VARIANT.ByReference`。本轮保留了这条外层记录，也读到了类初始化期间保存的原始错误位置。6 次无账号服务端运行均进入原版 `Main`、读回 [WMI 结果对象](JNA_WBEM_NEXT.md)，随后在同一个位置退出。退出码均为 70，尚未就绪。

## 保留内层位置

[汇编类运行时](../native/runtime/classes32.asm)在发布初始化失败状态前，把执行上下文的错误类型、字节码偏移、方法编号和调用深度保存到类描述符。调用方随后可能把当前错误位置改写为触发初始化的指令。

[开发构建的汇编检查](../native/probe/class_failure_collect.asm.inc)在原版执行返回后读取已发布的失败记录。它不改写类状态，不跟随异常对象，也不记录地址。报告有 32 字节头，每个失败类另占 20 字节。[构建工具](../scripts/class-failure-report.py)逐项核对重定位后的描述符地址、类编号、初始化入口和段权限。

## 实测

- 核对了 46,938 个有初始化入口的类。5 次运行有 2,614 个就绪，1 次有 2,613 个就绪。6 次均有相同的 4 个类失败，其余类尚未开始初始化。单次报告占 112 字节。
- `Variant.VARIANT` 和 `Variant.VARIANT.ByReference` 均记录了方法 228258、偏移 0、深度 24。该方法是 `Variant.VARIANT._VARIANT(Pointer)` 构造器，程序中仍指向待翻译构造器入口。外层的偏移 212 与这两条内层记录分别保留。
- 另外两条失败记录来自 `ManagementFactory` 和日志组件的 `JmxRuntimeInputArgumentsLookup`，方法编号均为 41623。它们没有阻止本次执行到达 WMI 取行，仍需单独排查。
- 程序保留 94,414 个原始 Java 方法，替换 1 个入口目标文件。124 项 Rust 测试和 1,895 项 Python 测试通过，包括 [16 项新增测试](../tests/class_failure_report.py)。[汇编测试](../native/probe/class_failure_collect_probe.asm)通过 3 次，覆盖多个失败类、无效状态、旧版描述符和空输入。

## 自动翻译

两次独立解析从相同的类初始化记录找到 `_VARIANT(Pointer)`。原始方法体有 10 字节、6 条指令。自动依赖分析发现 36 个候选方法，均已翻译为汇编，覆盖 1,915 字节的方法体、783 条字节码指令。每个方法的两份目标文件相同。整批有 61 个分派入口尚未提供，本轮启动验证未执行这批候选方法。

构造器直接调用的 `Structure(Pointer)` 已接入。剩下一处 `read()` 调用应复用现有的 706 行分派表。当前接收对象在表中只有一条记录，目标是已接入的 `Structure.read()`。
