# 普通文件输出（v1002）

六次独立的无账号 `nogui` 服务端启动都在隔离目录写出了完整的 JNA 临时库。文件长度均为 254,464 字节，逐字节比对与锁定的 JNA 5.14.0 包内 `com/sun/jna/win32-x86-64/jnidispatch.dll` 完全一致。SHA-256 为 `69c45175ecfd25af023f96ac0bb2c45e6a95e3ba8a5a50ee7969ccab14825c44`。原包、临时库和程序映像仅留在本地。

## 从原版调用到文件写入

[上轮](WINDOWS_FILE_EXCLUSIVE.md)创建了空文件。诊断行 100757 对应 Java 21 的 `FileOutputStream.open0(String, boolean)`。原始包装方法 39452 在 PC 7 通过常量池项 84 传递接收者、路径和追加标志。[构建脚本](../scripts/file-output-regular-source.py)核对原版类、字节码、已安装的写入方法、字段偏移和实际诊断记录，只替换方法 39451 的未实现入口。

- [输出流分派](../native/providers/file_output_dispatch.asm.inc)保留标准输出和标准错误的身份校验。普通文件继续使用原有的单字节和数组写入入口，复用边界检查、分段重试和异常处理。
- [汇编文件服务](../native/providers/file_output_regular.asm.inc)复用输入流与随机访问文件的 4,096 个描述符登记槽。先登记原版描述符，再转换路径。写入路径含内嵌空字符时拒绝打开，防止意外截断前缀文件。普通打开使用 `CREATE_ALWAYS`，追加打开使用 `OPEN_ALWAYS`。写入时按原版描述符身份和登记句柄借用，追加写入将两个偏移字段都设为全 1。关闭沿用 `FileDescriptor.close0`，会等待进行中的借用结束。
- 实现依据包括 [OpenJDK 输出流入口](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/share/native/libjava/FileOutputStream.c)、[Windows 文件打开与追加行为](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/windows/native/libjava/io_util_md.c)、[Java 数组写入规则](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/share/native/libjava/io_util.c)、[CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew) 和 [WriteFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-writefile)。

## 实测范围

| 检查 | 结果 |
| --- | --- |
| 原版启动映像 | 共 1,103 个链接对象，替换 3 个。核对打开、两种写入和关闭的实际入口、操作号、服务地址及栈帧。原有 183 个根区间保持不变 |
| [独立文件测试](../tests/file_output_regular_native.py) | 71 次原生调用。使用真实汇编堆、文件服务、异常传播与 Windows 文件，覆盖截断、追加、只读失败、伪造句柄、并发写入、关闭等待和退出清理。Java 回调与对象布局由测试环境提供 |
| 回归 | 含[绑定检查](../tests/file_output_regular_source.py)的 104 组共 931 个测试、120 个 Rust 编译器测试及 46,026 项只读 PE 反例检查通过 |

## 后续阻塞

六个常规进程均返回 70，`System` 阶段为 `[1,1,1]`，`Main` 为 `[1,1,0]`。没有新方法诊断，外层返回位置为 `WindowsHardwareAbstractionLayer.createProcessor`（方法 522892，PC 0，状态 20）。

原版 `Native.loadNativeDispatchLibraryFromClasspath`（方法 223757）在 PC 110 调用 `System.load`。另行生成的诊断版只在原加载服务返回状态 20 且收到外部库请求后输出路径长度、编码与校验值。两次诊断的路径长度和 FNV-1a 校验值均与各自隔离目录里的临时库路径吻合。已核对链接映像中的原始入口和 5 个按序号导入的 Windows 网络函数。

本次定位到 `jdk.internal.loader.NativeLibraries.load`（方法 111941）的外部库分支。现有汇编加载服务仅支持已登记的内建模块。JNA 尚未加载或初始化。后续需要实现具有原始来源记录的汇编适配，继续保留其他外部库的未支持诊断。诊断映像与常规程序分开验证。

上轮出现过的动态类定义提前退出在这六次中没有复现，仍待独立验证。服务端尚未完成启动，也未验证创建世界、客户端、启动器全流程、汇编 Vulkan 渲染或游戏侧的多核与内存优化。
