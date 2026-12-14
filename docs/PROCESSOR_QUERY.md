# 无参构造器与 Windows 处理器查询（v1041）

[上版](DWORD_REFERENCE.md)停在 `WinDef$DWORDByReference()`。接入该构造器后，6 次无账号 `nogui` 运行均进入原版服务端 `Main`，随后到达 `GetLogicalProcessorInformationEx`。现有汇编运行时还不能执行这个 Windows 调用，6 次均以 70 退出。尚未启动服务器世界或验证客户端，也没有游戏内多核性能数据。

## 构造器的批量接入

[批量编译工具](../scripts/original-ready-batch.py)现在支持只包含构造器的批次。它核对原始类、方法体和构造器登记项，移除对应占位入口，并保留[普通方法表](../scripts/original-method-readiness-source.py)和其余诊断记录。新程序中已核对反射构造器记录，以及偏移 6 和 9 的两个直接调用目标。

本次程序选入 94,240 个 Java 方法，包含 JDK 和依赖库，共链接 1,194 个目标文件。每次运行原生内存均分配和释放各 52 次，清理后存活分配和租约均为零。146 组共 1,430 项回归测试通过。

## 实际调用与重试

6 次运行中，`Native.invokeInt` 各收到 4 个请求。前 3 次 Windows 版本检查均成功，第 4 次标为不支持。进程最终记录位于 `Function.invoke` 偏移 200。两个独立测试进程通过请求计数和调用返回地址确认，实际调用 `Native.invokeInt` 的指令位于偏移 213。未使用仅按函数入口采样时得到的重复记录。

[处理器查询校验](../scripts/jna-processor-query-source.py)已核对原始 JNA 声明、方法字节码、内存布局和实参。两次都传入 `RelationAll`、1 字节缓冲区和单独的 4 字节长度字段。两张接口表的代理目标已在可执行文件中核对。

| 原始 Kernel32Util 方法偏移 | 行为 |
| --- | --- |
| 38 | 调用 `GetLogicalProcessorInformationEx`，成功时转到 73 |
| 49 | 失败后调用 `GetLastError` |
| 58、70 | 错误码为 122 时回到 16，按更新后的长度重新分配缓冲区 |

## Windows 对照结果

按照 [Microsoft 的接口说明](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getlogicalprocessorinformationex)，空间不足时需从长度字段读取所需字节数。开发宿主直接调用本机 Windows API 两次，两次都先返回错误码 122 和长度 4,512 字节，按该长度重试后均成功，读出 85 条变长记录。记录条数不能当作处理器核心数。这些尺寸只适用于本次对照。

下一步需要在汇编运行时接入系统查询，保护两个缓冲区的生命周期，并保留原始线程的错误码供后续 Java 调用读取。
