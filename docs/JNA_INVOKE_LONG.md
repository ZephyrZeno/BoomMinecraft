# JNA 的 64 位原生返回值（v1024）

Minecraft Java 版 1.21.1 的无账号服务端 `nogui` 已越过[上轮的原生调用停点](JNA_CONVERTERS.md)。七次普通运行使用同一份 Windows x64 程序。六次进入原版 `Main`，另一次在定义类时提前退出。没有一次达到服务器就绪或进入世界。

## 两条实际退出路径

| 次数 | 到达位置 | 结果 |
| --- | --- | --- |
| 6 | JNA `Structure.write()` | 每次完成 3 次 `VerSetConditionMask` 调用。首条诊断和主线程诊断均从 138818 变为 138768，退出码 86 |
| 1 | JDK `MethodHandles$Lookup$ClassDefiner.defineClass` | 方法编号 47313，字节码位置 57，状态 20。未进入 `Main`，没有请求 `invokeLong`，退出码 70 |

六次进入 `Main` 的运行均完成 20 个具名生成类的初始化。每次的最后一次系统调用都使用类型掩码 32 和条件 3。输入和返回值的最高位均为 1，返回值与开发侧独立调用同一 Windows API 的结果逐位相等。退出时系统库的活跃引用数与受管原生分配的存活数均为零。

另一次运行完成了系统初始化，`FieldOrder` 和 `Kernel32` 两个代理未完成初始化。保留了该进程的独立记录。此前也有[同一位置的早退记录](STARTUP_SPREAD_AND_LOGGING.md)，还不能确定触发原因。

## 调用如何接入

[来源校验工具](../scripts/jna-invoke-long-source.py)从本地 JNA 5.14.0 与 JNA Platform 类文件核对原生声明、`Function.invoke` 字节码位置 245 的调用点、`Kernel32.VerSetConditionMask(JIB)J` 接口和原始字段布局。链接时只替换了共享库适配、启动报告和诊断表三个目标文件。总数仍为 1,158 个，原有 93,882 个 Java 方法的选择范围未变。

[汇编实现](../native/providers/jna_invoke_long.asm.inc)检查函数名、所属库、注册状态、调用标志和参数数组，按 `Long`、`Integer`、`Byte` 的字段宽度拆箱。它在调用期间保留系统库引用，核对 Windows 导出地址后调用具名导入。Java 提供的地址只参与比较。其他未经核对的签名仍会报告错误。

[VerSetConditionMask](https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-versetconditionmask) 用于构造版本比较条件。传参遵循 [Windows x64 调用约定](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170)。已在最终程序中核对原始调用者、汇编入口、系统导入、64 位结果保存和退出报告。

## 测试与下一批方法

- [原生测试](../tests/jna_invoke_long_native.py)使用实际汇编目标文件和真实 Windows API，用独立测试数据提供 Java 回调、模块状态和数组类型。36 项检查覆盖连续构造掩码、错误参数、已关闭的库及 8 个线程并发调用。并发测试未测量游戏性能。
- 通过 131 个模块的 1,189 项 Python 测试，含 9 项新增的[调用约定和来源测试](../tests/jna_invoke_long_source.py)。另通过 124 项相关 Rust 编译器测试。
- 从 `Structure.write()` 出发，自研后端已为 9 个相关方法生成汇编，覆盖 515 字节原始 Code 和 239 个指令位置。两次独立汇编的目标文件一致。91 个外部符号中有 82 个已有定义，还缺 5 个虚方法和 4 个接口调用入口。这批方法尚未链接或执行。

完整服务端、存档往返、客户端 Vulkan 画面、启动器全流程和游戏内多核、GPU 与内存优化仍待验证。
