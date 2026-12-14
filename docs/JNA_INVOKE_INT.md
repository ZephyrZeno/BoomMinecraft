# JNA Windows 版本检查（v1032）

无账号服务端连续 6 次从原入口运行 `nogui`，均进入原版 `Main`，通过[上一版定位的 Windows 版本检查](JNA_CLASS_RETURNS.md)，随后在 `W32APITypeMapper$2.fromNative()` 退出。主线程和进程首次诊断均为 138789，退出码 86。服务器尚未就绪，未创建世界。此前偶发的提前退出本轮未复现，原因仍待查。

## 调用和返回值

[构建工具](../scripts/jna-invoke-int-source.py)从原始类文件核对 `Native.invokeInt` 的声明、`Function.invoke` 中的 5 个调用点、`VersionHelpers.IsWindowsVersionOrGreater` 和 `Kernel32` 接口。前一版的运行记录将实际调用定位到字节码位置 213。本轮替换了共享库、剩余诊断和退出报告三个目标文件。最终程序中复核了 5 处调用、命名导入和内存租约的取得与释放。

[汇编入口](../native/providers/jna_invoke_int.asm.inc)目前仅支持 `kernel32!VerifyVersionInfoW` 这一签名。它核对库登记、函数地址、调用约定和三个 Java 实参，持有库引用和覆盖整个 [OSVERSIONINFOEXW](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-osversioninfoexw) 的只读租约，调用固定的 Windows 导入。返回零时立即取错误码。按 [VerifyVersionInfoW 的返回值定义](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-verifyversioninfow)，版本不满足时正常返回假，其他系统错误保留诊断。

所有普通运行均传入 284 字节的结构体，要求版本 6.2、服务包主版本 0，类型掩码为 35。条件掩码与原版前面三次 `VerSetConditionMask` 调用的最终结果相同。每次调用都返回 1，与独立的 Windows 对照结果一致。每个进程分配、释放各 47 次，退出后没有存活分配、读写租约或库引用。

## 验证范围

- 1,172 个目标文件，93,953 个已选 Java 方法（含 JDK 和依赖），158 个已选原生提供方法。本轮新增 1 个原生实现。
- 124 项编译器测试和 137 个模块的 1,289 项 Python 测试通过，含 [8 项新增测试](../tests/jna_invoke_int_source.py)。
- [独立原生测试](../tests/jna_invoke_int_native.py)使用实际汇编目标文件、内存管理器和 Windows 函数。50 项检查覆盖版本匹配与不匹配、过短和已释放的内存、写租约冲突及 8 个线程并发读取。该测试使用隔离的 Java 对象和模块状态，未测量游戏帧率或区块处理速度。
- 下一处方法编号为 229470。自动翻译器已为其 20 字节、8 条指令生成汇编，独立汇编的两个目标文件一致，13 个导入均可解析。候选方法尚未链接到本轮程序。

客户端、启动器全流程、汇编 Vulkan 画面及游戏内多核、显卡和内存收益仍待验证。
