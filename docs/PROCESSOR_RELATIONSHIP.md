# 处理器关系读取与字符串常量（v1045）

无账号原版服务端现已越过 [v1044 的停止点](POINTER_SHARE.md)。6 次独立的 Windows x64 `nogui` 实跑中，5 次进入原版 `Main`，1 次提前退出。服务器尚未就绪。

| 次数 | 位置 | 结果 |
| --- | --- | --- |
| 5 | `Pointer.readArray` 偏移 335 | 调用 `Structure.conditionalAutoRead()` 时遇到待实现入口，退出码 86 |
| 1 | `MethodHandles$Lookup$ClassDefiner.defineClass` 偏移 57 | 调用 `JavaLangAccess.defineClass` 时退出，退出码 70，原因待查 |

进入 `Main` 的 5 次运行都完成了 Windows 处理器查询的长度重试。相比上版，每次多读了 20 字节的字节数组，`getByte`、`getShort` 和 `getInt` 各多执行 2 次。每次原生内存分配和释放各 53 次，退出时无存活分配或租约。提前退出的一次未发起处理器查询。

## 从原始字节码到链接程序

已接入 `PROCESSOR_RELATIONSHIP.read()`、`Structure.readField(String)`、`Union.readField(String)` 和 `Union.setType(String)`。本版共选入 94,246 个 Java 方法，包含 JDK 和依赖库，链接 1,199 个目标文件。新增 5 个调用点，涉及两张新表和三张已有表。对照原始字节码和链接结果，核验了 7 张相关分派表的 5,382 条记录以及 24 处不同的调用指令。实际被调用的重写方法取决于接收对象。

[字符串核验工具](../scripts/original-string-literals-linked.py)区分字符串和类常量，核对 `ldc`、`ldc_w` 的原始常量池索引、汇编调用和分页字符串池中的 UTF-16 内容、长度及 Java 哈希。4 处字符串引用全部通过，包括偏移 1 的 `groupCount`。[回归用例](../tests/original_string_literals_linked.py)覆盖重复加载、空字符串、非 ASCII 字符、错误跳转和内容变化。本轮 150 组共 1,458 项测试通过。

## 下一步

`Structure.conditionalAutoRead()` 已从 12 字节原始方法体翻译并汇编。7 个外部引用均有现成实现，偏移 8 的 `autoRead()` 可以使用已有分派表。该方法尚未替换程序中的待实现入口。完整拓扑解析、世界创建、客户端启动、Vulkan 画面与游戏内多核性能仍待验证。
