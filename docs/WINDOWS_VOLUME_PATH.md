# Windows 卷路径查询

在 Windows x64 上，1.21.1 原版服务端的三次 `nogui` 启动均越过 `GetVolumePathName0`。下一处未实现的方法是 `GetVolumeInformation0`。三次都以代码 86 退出，服务端尚未就绪。

## 原版调用与返回值

[上一轮](MH_LONG_ARGUMENT.md)停在 JDK 21 的 `WindowsNativeDispatcher.GetVolumePathName(String)`。它在 PC 6 取得原生缓冲区地址，在 PC 9 调用只有声明的 `GetVolumePathName0(long)`。[绑定工具](../scripts/windows-volume-path-source.py)核对原始类、调用位置、跟踪记录和诊断行，只移除这个方法的诊断入口。原有 Java 包装方法继续负责关闭缓冲区。

[汇编实现](../native/providers/windows_nio_volume_path.asm.inc)复用 NIO 文件属性服务的内存借用和异常处理。输入必须在可读范围内以 UTF-16 零字符结束。每次调用用独立的 261 个宽字符缓冲区接收 `GetVolumePathNameW` 的结果。失败时立即记录系统错误码，释放输入后再构造异常。成功时按 UTF-16 长度复制到汇编堆上的 Java 字符串。

首次集成时，独立测试通过，三次原版入口却都报告上下文错误 7。测试夹具将属性表放在了原本代表字符串表的符号下。修正后，复制函数接收 ABI 2 的平台属性表。检查最终可执行文件确认，表中偏移 24 指向 ABI 1 的字符串表，偏移 104 指向字符串工厂，调用目标为 `boom_java_property_copy`。

## 验证范围

- [原生测试](../tests/windows_volume_path_native.py)的 18 个用例覆盖 Windows 实际路径、非 ASCII 输入、缓冲区内部地址、未终止输入、错误码、已有异常、堆未绑定和并发调用。成功用例读取真实汇编堆中的字符和 Java 哈希。错误用例在异常构造入口核对错误码，未单独执行 Java 异常构造器。
- [绑定检查](../tests/windows_volume_path_source.py)与已有目录创建检查共 10 项。3,022 项回归测试包含这 10 项。另有 132 项 Rust 编译器测试。
- 替换 1,413 个目标文件中的两个后重新链接，检查 115,532 处栈深度保护。链接器报告 `LNK4216`，程序入口与导出符号 `boom_process_entry` 的地址相同。
- 修正后的三次启动都成功完成 Windows 性能计数器读取。每次记录的 1,401 次原生内存分配均有对应释放。未使用账号或 JVM 回退。

## 下一处调用

`GetVolumeInformation(String)` 在 PC 14 获取地址，PC 17 加载结果对象，PC 18 调用 `GetVolumeInformation0`。三次报告均指向诊断行 52983。该方法需要调用 `GetVolumeInformationW`，将文件系统名、卷标、卷序列号和标志写入原版 `VolumeInformation` 对象。

这轮验证仅覆盖服务端启动路径。创建世界、客户端 Vulkan 主菜单、启动器完整流程和游戏内多核性能仍待验证。
