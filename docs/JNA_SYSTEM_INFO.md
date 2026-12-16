# 通过汇编读取 Windows 系统信息（v1134）

[上一轮](JNA_WIDE_STRING_READ.md)读完了处理器注册表数据。本轮在原版 1.21.1 服务端入口验证了 `GetNativeSystemInfo`，三次调用均成功。JNA 把返回结构读入 Java 对象时仍会退出，尚未到达服务端就绪、创建世界或客户端启动阶段。

## 这次接入了什么

OSHI 的 `WindowsCentralProcessor.queryProcessorId` 经 JNA 的 `Kernel32.GetNativeSystemInfo` 进入 `Native.invokeVoid`。[构建检查](../scripts/jna-system-info.py)核对本机 Windows SDK、JNA 声明、参数类型和上次记录的调用位置。

[汇编适配器](../native/providers/jna_system_info.asm.inc)核对模块、导出名、函数地址及单个 `Structure$AutoAllocated` 参数。按 [GetNativeSystemInfo 的调用约定](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getnativesysteminfo)，Windows 向调用方提供的 [SYSTEM_INFO 结构](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/ns-sysinfoapi-system_info)写入信息。本次构建核对的 Win64 布局为 48 字节。适配器先检查长度、对齐、分配记录和可写范围，借用成功后才调用系统函数，退出时归还内存并释放模块引用。运行报告只写计数。

## 如何验证

- [独立汇编测试](../native/probe/jna_system_info_probe.asm)对照直接调用与经适配器调用的 48 字节结果，检查相邻字节，并覆盖空参数、地址或长度不符、已释放内存及读写冲突。
- 本轮替换 2 个目标文件，链接后共 1,334 个。复核了变更对象、重定位、系统函数导入和原版 `Main.main` 入口。
- Rust 测试 129 项、专项测试 601 项、回归测试 2,556 项均通过。专项和回归有重叠。[新增的构建与报告测试](../tests/jna_system_info.py)包含在内。

## 无账号运行结果

在隔离目录直接执行原生服务端程序，参数为 `nogui`。三次均进入原版 `Main.main`，均以代码 86 退出。每次得到相同结果。

| 检查 | 每次运行 |
| --- | --- |
| 处理器注册表 | 枚举 32 项，读取 4 个值，5 个键全部关闭 |
| JNA 宽字符串 | 成功读取 3 次 |
| `Native.invokeVoid` | 7 次均完成，其中 1 次为 `GetNativeSystemInfo` |
| 原生内存 | 307 次分配，清理后全部释放，没有未归还的借用 |
| 下一处停止 | `Pointer.getValue` 的字节码偏移 55，目标为 `WinBase$SYSTEM_INFO$UNION.read()` |

两项先前已记录的类初始化失败仍可见。本轮没有使用 JVM 或 GraalVM 回退，也没有读取账号或令牌。

## 下一步

自研后端已离线翻译 `UNION.read()` 的 21 字节原始方法体。偏移 3 和 13 的两次 `setType` 调用共用一个新增入口，复用分派表 43450。偏移 7 和 17 调用父类的 `read()`。五组目标文件分别编译两次，内容逐字节一致。它们尚未链接到上述三次运行的程序，下一步是接入后从原版入口复测。
