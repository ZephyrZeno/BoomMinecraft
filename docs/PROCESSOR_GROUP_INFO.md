# Windows 处理器组信息构造器（v1050）

Windows x64 无账号服务端已越过[上一版的构造器停点](NUMA_READ.md)。6 次独立的 `nogui` 运行均进入原版 `Main`，在调用 `WinNT$GROUP_RELATIONSHIP.read()` 时以退出码 86 结束。尚未达到服务器就绪状态或创建世界。上一版诊断时有一次在 `Main` 前退出，本轮未复现，原因仍待确认。

## 已接入程序

将 `WinNT$PROCESSOR_GROUP_INFO(Pointer)` 的原始字节码翻译为 x64 汇编，替换待实现入口并更新反射构造器表。在链接后的程序中核对了以下三处调用。

| 字节码偏移 | 操作 |
| --- | --- |
| 2 | 调用父类构造器 `Structure(Pointer)` |
| 8 | 分配长度为 38 的 `byte[]` |
| 10 | 把数组引用写入 `reserved` 字段，实例数据内偏移为 48 |

[数组字段检查](../scripts/original-array-field-linked.py)核对了接收对象、数组类型、长度和字段地址。当前程序包含 1,207 个目标文件，选入 94,251 个 Java 方法，其中包含 JDK 和依赖库。每次运行记录到 53 次原生内存分配和 53 次释放，退出时存活分配和租约均为零。

## 下一处缺口

主线程和进程的首条诊断均指向第 134779 行。已接入的调用方是 `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX.fromPointer`，字节码偏移 110。待接入的方法是 `GROUP_RELATIONSHIP.read()`。根据原始声明自动生成编译请求后，自研后端已为它的 35 字节代码生成汇编，覆盖 18 个字节码位置，尚未链接到服务端。

新增的[虚调用检查](../scripts/original-retained-virtual-imports.py)将原始调用位置、编译器绑定、目标文件导入和已有分派表逐项核对。重复调用同一符号时只生成一个适配请求，每个调用位置都保留检查。本次 `readField` 的 706 个接收类型分别指向两个实现，保留了全部 666 行和 40 行。父类调用已找到 `Structure.read()`。当前还需生成 `readField` 的调用入口，替换 `read()` 的诊断入口并重新链接实跑。

156 组共 1,512 项测试通过，包含[新增的 9 项回归测试](../tests/original_retained_virtual_imports.py)。本轮未验证完整拓扑解析、游戏内多核性能、客户端画面或启动器的一键启动流程。
