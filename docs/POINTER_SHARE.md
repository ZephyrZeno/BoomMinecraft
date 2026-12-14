# 指针共享与继承方法的批量翻译（v1044）

[上一版](GROUP_AFFINITY.md)的服务端在读取处理器信息时缺少 `Pointer.share(long)`。本轮已将它链接进 Windows x64 程序。6 次独立的无账号 `nogui` 实跑中，5 次进入原版 `Main` 并越过旧停止点，1 次在进入 `Main` 前退出。没有一次达到服务器就绪状态。

## 运行结果

| 次数 | 最后确认的位置 | 结果 |
| --- | --- | --- |
| 5 | `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX.fromPointer` 偏移 110 | 调用 `PROCESSOR_RELATIONSHIP.read()` 时缺少方法实现，退出码 86 |
| 1 | `MethodHandles$Lookup$ClassDefiner.defineClass` 偏移 57 | 在调用 `JavaLangAccess.defineClass` 时退出，退出码 70，原因待查 |

进入 `Main` 的 5 次运行均完成了 Windows 处理器查询的长度重试。每次原生内存分配、释放各 53 次，退出时存活的分配和租约均为零。提前退出的一次未发起处理器查询。两处停止位置都已对照原始字节码和实际程序中的调用指令核验。

本版选入 94,242 个 Java 方法，包含 JDK 和依赖库，共链接 1,197 个目标文件。已核对 3 个进入单参数 `share` 的调用点，以及它在偏移 3 调用双参数重载的指令。两张表各保留 12 个接收类型。第一张表中有 5 个类型可进入新增方法，其余 7 个保留已有重写。运行时使用的具体接收类型仍由对象决定。

## 下一批方法

[批量规划器](../scripts/original-retained-interface-batch.py)现在默认追踪继承的 `invokevirtual` 调用。[虚方法解析](../scripts/original-virtual-receiver-batch.py)按原始类加载器沿父类查找首个同名同签名声明，核对访问范围、声明位置、符号引用和接收类型约束。[依赖遍历](../scripts/original-direct-virtual-batch.py)按方法去重，保留各调用位置、重写和错误记录。`invokespecial` 仍按单独的规则处理。

在同一停止点，原先只选出 `PROCESSOR_RELATIONSHIP.read()`。新流程又选出 `Structure.readField(String)`、`Union.readField(String)` 和 `Union.setType(String)`。`readField(String)` 的分派表包含 706 个接收类型，其中 666 个指向 `Structure` 的实现，40 个指向 `Union` 的实现。

这 4 个方法均已通过自研后端翻译和两次独立汇编的目标文件比对。还需接入 5 个调用点，涉及两张新虚方法表和已有分派表。4 个方法尚未链接或实跑。完整处理器拓扑解析、世界创建、客户端启动、Vulkan 画面和游戏内多核性能仍待验证。

[继承调用回归测试](../tests/original_inherited_virtual_batch.py)覆盖多层继承、重复调用、访问限制、覆盖声明、继承环、接收约束和批量上限。本轮 149 组共 1,449 项测试通过。
