# 处理器组结构与指针共享（v1043）

[上一版](PROCESSOR_RETRY.md)完成了 Windows 处理器拓扑查询。这次接入原始 JNA 的 `WinNT$GROUP_AFFINITY(Pointer)` 构造器，继续执行原版服务端的结果解析。6 次独立的无账号 `nogui` 运行均未到达服务器就绪状态。

| 启动阶段 | 次数 | 实际停止位置 |
| --- | --- | --- |
| 已进入原版 `Main` | 5 | `Structure.useMemory` 偏移 103，缺少 `Pointer.share(long)`，退出码 86 |
| 进入 `Main` 前 | 1 | `MethodHandles$Lookup$ClassDefiner.defineClass` 偏移 57，退出码 70 |

进入 `Main` 的 5 次运行均完成处理器查询和长度重试，原生内存分配与释放各 53 次，退出后没有存活的分配或租约。提前退出的一次尚未调用处理器查询。该位置调用的是 `JavaLangAccess.defineClass`，当时 `FieldOrder` 和 `Kernel32` 代理均未完成初始化。提前退出原因仍待确认。

## 已接入的构造器

依据两个独立运行的首个构造器停止记录，从锁定的 JNA Platform 5.14.0 输入重新编译构造器。原始方法长 13 字节，共 8 条字节码指令。构建替换了对应的待实现入口，更新反射构造器表及栈帧记录，保留普通方法表。程序选入 94,241 个 Java 方法，含 JDK 和依赖库，共链接 1,195 个目标文件。

[数组字段检查工具](../scripts/original-array-field-linked.py)核对原始类、常量池、对象布局和已链接的机器码。偏移 2 调用 `Structure(Pointer)`，偏移 7 分配长度为 3 的 `short[]`，偏移 9 通过字段映射写入 `reserved`。引用在 Java 对象内的偏移为 56 字节。该偏移只适用于此 Java 对象布局。

[回归用例](../tests/original_array_field_linked.py)检查长度和类型变化、错误的对象与值、字段表偏移和子类记录。本轮 148 组共 1,440 项测试通过。

## 下一处调用

已从原始字节码翻译并汇编 `Pointer.share(long)`，尚未链接。它在偏移 3 调用 `share(long, long)`。现有虚方法表的 12 个接收类型分派到 4 个已选方法。程序中已核对所有接收类型和目标，下一步需要将新增调用点接到这张表，再用原版启动验证。

本轮没有验证完整的处理器拓扑解析、游戏内多核性能、世界创建或客户端启动。
