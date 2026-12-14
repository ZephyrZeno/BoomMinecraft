# 结构体数组的条件读取（v1046）

已将 `Structure.conditionalAutoRead()` 接入 Windows x64 程序。6 次无账号 `nogui` 服务端实跑中，5 次越过[上一版](PROCESSOR_RELATIONSHIP.md)的停止点，1 次在进入原版 `Main` 前退出。服务器尚未就绪。

| 次数 | 最后确认的位置 | 结果 |
| --- | --- | --- |
| 5 | `Pointer.readArray` 偏移 366 | 调用 `Structure.toArray(int)` 的入口仍待实现，退出码 86 |
| 1 | `MethodHandles$Lookup$ClassDefiner.defineClass` 偏移 57 | 调用 `JavaLangAccess.defineClass` 时退出，退出码 70，原因待查 |

进入 `Main` 的运行都完成了 Windows 处理器查询的长度重试。与上版相比，每次增加一次 `getLong`、一次 `getShort` 和一次 6 字节的短整数数组读取。原生内存分配和释放各 53 次，退出时没有存活的分配或租约。

## 条件分支和调用核验

原始字节码在偏移 1 读取布尔字段 `readCalled`。若其值非零，偏移 4 的分支跳到偏移 11 返回，否则在偏移 8 调用 `autoRead()`。已核对实际程序中的字段解析入口、706 条接收类型与字段偏移记录、条件跳转目标和调用指令。基类的字段偏移为 74 字节，子类使用各自的偏移。这里没有推断每次运行选取的分支。

[调用核验工具](../scripts/original-call-path-linked.py)合并指向新增方法的调用和方法内部的虚调用或接口调用，按调用方法和字节码位置去重。本版核对 5 处调用方、1 处内部调用和两张表的 1,412 条记录。回查上一版时，16 处传入调用与 10 处内部调用中有 2 处重叠，合计 24 处，地址均与原记录一致。

本版选入 94,247 个 Java 方法，含 JDK 和依赖库，链接 1,200 个目标文件。[回归用例](../tests/original_call_path_linked.py)覆盖重复调用、未选调用方、错误表项、调用长度和栈帧归属。151 组共 1,467 项测试通过。

## 下一步

`Structure.toArray(int)` 已完成汇编，仍需把偏移 15 的虚调用接入现有的 `toArray(Structure[])` 分派表。已核对该表的 706 条记录。新方法还未链接或实跑。完整处理器拓扑解析、世界创建、客户端画面及游戏内多核性能仍待验证。
