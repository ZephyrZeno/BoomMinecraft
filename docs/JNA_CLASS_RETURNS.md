# JNA 接口方法与类字面量（v1031）

6 次无账号服务端 `nogui` 运行都进入原版 `Main`，越过[前一版的类型转换停点](JNA_STRUCTURE_POINTER.md)，在 `Native.invokeInt()` 退出。首条诊断与主线程诊断均为 138817，退出码 86。服务器仍未就绪，未创建世界。

## 同一接口的三个实现

[批量筛选工具](../scripts/original-class-return-batch.py)从实际停点查找引用同一方法的既有分派表。对有原始类文件和类状态的同签名实例方法，工具识别直接加载类常量并返回的字节码，生成一组编译请求。工具保留已选入的实现和所有接收类。未覆盖的方法留给原有选择流程。

本轮涉及表 43255、43446 和 5 个调用点。每张表都有 4 行，`NativeMappedConverter.nativeType()` 已经接入。其余 3 个方法一起完成汇编和链接。

| 实现类 | 方法编号 | 原始字节码 | 返回值 |
| --- | ---: | --- | --- |
| `EnumConverter` | 224393 | `12 03 b0` | `Integer.class` |
| `W32APITypeMapper$1` | 229467 | `12 06 b0` | `WString.class` |
| `W32APITypeMapper$2` | 229471 | `12 06 b0` | `Integer.class` |

后两个方法的字节码相同，但各自常量池中的第 6 项不同。[类文件核对](../scripts/original-class-literal-admission-source.py)和[最终程序检查](../scripts/original-class-literal-linked.py)分别验证了调用方、常量池、类型编号与类加载入口。程序共链接 1,172 个目标文件，选入 93,953 个 Java 方法，包含 JDK 和依赖库。实跑只能确认启动越过了原停点，不能由此认定所有分支都已执行。

## 下一处原生调用

`Native.invokeInt(Function, long, int, Object[])` 是 JNA 的原生声明，方法号 223806，没有 Java 方法体。原版 `Function.invoke()` 有 5 处调用它，字节码位置分别为 74、114、147、180、213。

除 6 次普通运行外，另有 4 个由测试工具创建的隔离进程。只读观察均记录到 `kernel32` 的 `VerifyVersionInfoW` 请求，参数类型依次为 `Structure$AutoAllocated`、`Integer` 和 `Long`，未记录参数值。后两次同时核对了调用返回位置，均定位到字节码位置 213。原始 `VersionHelpers.IsWindowsVersionOrGreater()` 在位置 117 调用对应的 `Kernel32` 接口。

本轮没有通过该入口执行 Windows 函数。下一步需要汇编实现检查函数身份、结构体内存范围与读租约，处理原生调用的返回值和错误，再以相同程序入口验证。

## 回归验证

136 个模块的 1,281 项 Python 测试均通过，含 [8 项新增批量筛选测试](../tests/original_class_return_batch.py)。普通启动中每次均完成 256 字节的字符数组写入，受管原生内存分配和释放各 47 次。本轮复用已核验的编译器和[跨盘构建目录](JNA_STRUCTURE_POINTER.md#跨盘构建)。偶发的类定义提前退出未复现，仍待定位。客户端、世界、启动器全流程、Vulkan 完整绘制及游戏内性能仍待验证。
