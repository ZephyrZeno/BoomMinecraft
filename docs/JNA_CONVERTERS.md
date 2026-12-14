# JNA 类型转换器与接口分派（v1023）

Minecraft Java 版 1.21.1 无账号服务端 `nogui` 的六次普通运行均越过[上次的类型转换器查找停点](JNA_FUNCTION.md)。首条诊断与主线程诊断均从 134713 变为 138818，指向 JNA 5.14.0 的原生方法 `Native.invokeLong`。六次退出码均为 86，服务器尚未就绪，未进入世界。

## 三个方法如何接入

自研后端已将 `DefaultTypeMapper` 的 `lookupConverter`、`getFromNativeConverter` 和 `getToNativeConverter` 接入 Windows x64 程序。三个方法共 76 字节原始 Code，包含 35 个字节码指令位置。上次命中的是 `getToNativeConverter`。`getFromNativeConverter` 共用同一查找方法，提前接入，尚无独立执行证据。

[批量接入工具](../scripts/original-ready-batch.py)现在可以复用[原有的完整分派表](../scripts/original-dispatch-retained-table-source.py)。它核对原始类和方法摘要、调用指令位置、常量池索引、各目标文件导入及生成的分派代码。运行时按实际对象类型选择实现，保留接收者约束、错误分支和数组默认分支。

| `lookupConverter` 字节码位置 | 接口调用 | 常量池索引 | 分派表编号 | 核对行数 |
| --- | --- | --- | --- | --- |
| 1 | `Collection.iterator` | 28 | 12393 | 3,595 |
| 8 | `Iterator.hasNext` | 29 | 12663 | 3,707 |
| 17 | `Iterator.next` | 30 | 12665 | 3,707 |

已在最终程序中核对全部 11,009 行。表中仍有 6,297 个不同的目标方法未选入当前代码集。实际需要哪些目标取决于运行时对象类型，不能据此推算启动还差多少方法。

## 普通运行与独立诊断

- 程序共链接 1,158 个目标文件。新增方法代码和接收者约束两个目标文件，更新方法句柄目录、诊断表和堆栈帧表。选入 93,882 个 Java 方法和 45,345 个类状态，包含 JDK 和依赖库。
- 六次运行均完成 20 个具名生成类的初始化。系统初始化阶段为 `[1, 1, 1]`，原版入口阶段为 `[1, 1, 0]`。外层报告仍指向 OSHI 的 `WindowsHardwareAbstractionLayer.createProcessor`。
- 每次系统函数查找命中 2 次，未命中 1 次。受管原生内存分配与释放各 47 次。退出时受管分配和系统库的存活数均为零。该结果仅覆盖当前启动路径。
- 另两次只读诊断均在 `Function.invoke` 的字节码位置 245 确认了 `Native.invokeLong` 调用。目标库为 `kernel32`，函数名为 `VerSetConditionMask`，三个实参的类型依次为 `Long`、`Integer`、`Byte`。这两次诊断单独统计，未改写程序代码或 Java 对象字段。

## 下一处原生调用

`Native.invokeLong` 只有原生声明，没有可直接翻译的 Java 方法体。已核对 JNA 的 `Kernel32.VerSetConditionMask(JIB)J` 声明，以及 `VersionHelpers.IsWindowsVersionOrGreater` 中的三处接口调用指令。Windows 使用 [VerSetConditionMask](https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-versetconditionmask) 构造版本比较条件。仍需在汇编运行时校验目标与参数、拆箱并执行系统调用，再将 64 位结果返回给原始调用者。本轮只观察到请求，尚未执行该函数。

本轮通过 130 个模块的 1,180 项 Python 测试，含 10 项新增的[接口和虚方法分派测试](../tests/original_ready_batch.py)。沿用已核验的编译器，未重跑 Rust 测试。完整服务端、世界创建、客户端画面、启动器全流程与游戏内多核、GPU 和内存性能仍待验证。
