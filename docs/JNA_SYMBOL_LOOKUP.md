# JNA 符号查找与 Kernel32 代理（v1017）

[上一版](JNA_SYSTEM_LIBRARY.md)能打开系统库，主线程和清理线程分别报告缺少 `NativeLibrary.getSymbolAddress` 和 `CleanerThread.run`。本轮两个停点都已越过。六次独立无账号 `nogui` 启动均进入原版服务端主方法，成功查找一次系统函数，然后在定义新的动态代理时退出。尚未完成原版启动或世界创建。

## 已接入的代码

[分派表依赖收集](../scripts/original-new-dispatch-closure.py)以已有编译请求和原版接收者表为依据。第一批 11 个方法产生了两个额外的原版目标，方法号为 224364 和 224366。翻译器从原始字节码重新生成了这 13 个方法，覆盖 421 字节和 213 个指令位置。共生成 37 个汇编过程，包含 13 对方法入口和方法体，以及 11 个分派入口。

- 链接后共有 93,813 个已选 Java 方法、45,344 个类状态和 1,136 个目标文件。没有增加公开导出。
- 在最终程序中核对了 4 张新增和 7 张沿用的分派表，逐行比对了 54,407 个接收者项，包括原有的错误项和动态生成类。保留未选方法原有的诊断。两个清理方法的 9 条异常处理记录与原版顺序一致。
- [原生声明与调用点](../scripts/jna-symbol-source.py)来自锁定的 JNA 5.14.0。原版 `NativeLibrary$1.getSymbolAddress` 经静态调用进入 `Native.findSymbol(long,String)`。新入口关联原版方法 223818。[链接检查](../scripts/jna-symbol-linked.py)核对了调用、模块、异常帧、等待与回收顺序。

[汇编实现](../native/providers/jna_symbol.asm.inc)对运行时已打开的系统模块使用区分大小写的 ASCII 导出名，最长 1,023 字节。调用 [GetProcAddress](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-getprocaddress) 时不持有模块表锁。每个槽记录正在查询的线程数。关闭操作先保留槽，再用 [Windows 条件变量](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-sleepconditionvariablesrw) 等待已有查询结束。查询失败走 Java 的 `UnsatisfiedLinkError` 路径。进程范围的符号查找、超长名称、非 ASCII 及带内嵌零的名称保留明确诊断。

## 实际运行和下一处缺口

六次启动都完成系统初始化，进入服务端 `Main` 后以 70 退出。每次打开一次 `kernel32.dll`，查询一次长度为 12 的符号，成功一次，退出回收一次。报告中不记录地址或导出名，不能据此推断所查函数已被调用。原生内存账本每次均为 47 次分配、47 次释放，退出时零残留。

两次额外跟踪均显示，第一个错误码 20 来自 `boom_class_bytes_match`。当时 `Proxy$ProxyBuilder.defineProxyClass` 位于字节码偏移 122，正在调用 `JavaLangAccess.defineClass`。另两个独立进程在匹配前提供了内容一致的 60,620 字节类文件。它们和六次普通启动分开统计。

| 新代理信息 | 验证结果 |
| --- | --- |
| 类和接口 | `jdk.proxy2.$Proxy18` 实现 `com.sun.jna.platform.win32.Kernel32` |
| 来源 | 加载器 2，模块 66，两次类文件 SHA-256 一致 |
| 原始代码 | 210 个方法，207 个字段，19,345 字节 Code，623 条异常处理记录 |
| 编译准备 | 已解码类文件，整理 103 个关联类型及 486 项常量池绑定 |
| 待完成 | 数组类型校验、生成汇编、链接、类定义与初始化 |

[包装类静态字段绑定](../scripts/generated-wrapper-type-source.py)核对 `Integer`、`Long`、`Boolean` 和 `Byte` 的 `TYPE` 声明、原版字段目录及实际静态存储。生成类需要读取这些静态字段。目前编译器的数组校验仅支持核心加载器定义的一维引用数组。此代理还引用应用加载器的 `WinNT$HANDLE[]`、`Wincon$INPUT_RECORD[]`，以及 `byte[]` 和 `char[]`。已核对原版目录中的类型身份，四种数组的编译支持仍需补齐。当前启动程序尚未包含这个新代理。

## 本轮验证

- 120 项编译器测试和 126 组共 1,120 项工具链测试通过。
- [31 项原生隔离测试](../tests/jna_symbol_native.py)通过。八线程交叉打开、查询和关闭共完成 1,024 次成功查询，观察到关闭等待并确认引用归零。该测试仅覆盖符号查询并发，游戏帧率与多核性能尚未测量。
- 在只读视图中逐次改变一个字节，检出 1,710 处变化。覆盖适配器、等待与回收、分派表头及抽样行、约束、方法目录、调用入口和类常量。磁盘上的可执行文件保持不变。
