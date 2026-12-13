# JNA 临时库的汇编加载与 ABI 查询（v1003）

六次独立的无账号 `nogui` 服务端启动都通过了[上轮的库加载位置](FILE_OUTPUT_REGULAR.md)。随后，原版代码尝试清理临时库，在 `java.io.WinNTFileSystem.delete0(File)` 的未实现入口停止。服务端尚未完成初始化。

## 支持范围

[构建脚本](../scripts/jna-dispatch-source.py)核对来源为 JNA 5.14.0 的原始类、Java 21 的库登记字段、调用指令和原生方法签名。它从 [JNA 加载逻辑](https://github.com/java-native-access/jna/blob/5.14.0/native/dispatch.c)、[回调初始化](https://github.com/java-native-access/jna/blob/5.14.0/native/callback.c)和 [Native.java](https://github.com/java-native-access/jna/blob/5.14.0/src/com/sun/jna/Native.java) 核对依赖，保留 [OpenJDK 库加载入口](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/share/native/libjava/NativeLibraries.c)对应的原版调用帧。

1. [文件校验](../native/providers/jna_payload.asm.inc)只接受当前 Windows 临时目录下符合 JNA 命名规则的文件。以只读句柄检查类型、长度和 SHA-256，拒绝文件重解析点、内嵌空字符和不匹配的内容。六次启动各自写出的文件均与锁定包中的 254,464 字节资源逐字节一致。
2. [汇编模块](../native/providers/jna_dispatch.asm.inc)核对来源类镜像、路径引用、库对象状态和线程。加载时验证 21 个类镜像、9 个基本类型引用、32 个方法和 8 个字段，调用原版 `System.getProperty` 取得文件编码。完成后才向 Java 发布模块句柄和 JNI 版本。加载与卸载用原子操作互斥，卸载要匹配句柄与路径。游戏进程没有执行临时 DLL。
3. [ABI 查询](../native/providers/jna_abi.asm.inc)接入 `getNativeVersion` 和 `sizeof`。单独的开发对照进程测得锁定包中的原生版本为 `7.0.0`，指针、long、wchar_t、size_t、布尔量和 long double 的大小依次为 8、4、2、8、1、8 字节。这两个入口已在独立测试中执行，本轮真实启动在调用它们之前停止。

## 验证结果

| 项目 | 结果 |
| --- | --- |
| 原生映像 | 1,103 个链接对象中替换 2 个，保留原版 93,564 个入选方法、45,341 个类状态和 183 个根区间。核对加载、卸载和两个查询入口 |
| [原生测试](../tests/jna_dispatch_native.py) | 37 项。使用实际汇编对象、汇编堆和 Windows 文件，Java 回调和登记表由测试提供。覆盖内容变化、错误来源、初始化失败、非法查询、并发登记和卸载 |
| [源码约束](../tests/jna_dispatch_source.py)与回归 | 105 组共 937 项通过，另有 120 项 Rust 测试和 46,026 项只读映像反例检查通过 |
| 六次实际启动 | 均正常结束进程并返回 86，首个诊断行为 104412，对应原生方法 40696。System 阶段为 `[1,1,1]`，Main 阶段为 `[1,1,0]`。外层上下文仍指向 `WindowsHardwareAbstractionLayer.createProcessor` |

下一步要验证 Windows 文件句柄仍被占用时的删除结果和 JNA 后续清理路径。通用外部库加载、`Native.initIDs`、外部函数调用和回调执行仍未实现。开发对照进程不参与游戏执行。客户端、世界创建和完整启动流程尚未验证。
