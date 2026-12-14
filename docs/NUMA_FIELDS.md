# NUMA 节点字段筛选与自动编译请求（v1048）

已接入 `WinNT$NUMA_NODE_RELATIONSHIP.getFieldList()`。6 次无账号 Windows x64 服务端实跑中，5 次进入原版 `Main`，越过[上一版](STRUCTURE_ARRAY.md)的字段列表停点。服务器尚未就绪。

| 次数 | 最后确认的位置 | 结果 |
| --- | --- | --- |
| 5 | `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX.fromPointer` 偏移 110 | 调用 NUMA 节点的 `read()` 时命中诊断行 134784，退出码 86 |
| 1 | `MethodHandles$Lookup$ClassDefiner.defineClass` 偏移 57 | 进入 `Main` 前退出，退出码 70，原因待查 |

进入 `Main` 的 5 次运行均成功读取了 Windows 返回的 4,512 字节处理器信息，原生内存分配与释放各 53 次，退出时存活分配与租约均为零。处理器拓扑解析和游戏内多核调度仍待完成。

## 字段列表与分派

新增方法从 `Structure.getFieldList()` 获取字段，复制到列表后按名称筛选。已核对 `groupMask` 的原始常量、汇编加载入口和链接后的 UTF-16 内容。四处接口调用分别对应 `List.iterator`、`Iterator.hasNext`、`Iterator.next`、`Iterator.remove`。连同调用方共检查 5 张表的 12,110 条记录，保留了接口表中的 54 条异常记录。

[方法调用核对工具](../scripts/original-method-steps-linked.py)从汇编中提取记录字节码位置的栈槽，按顺序检查链接程序的全部 26 个位置和 12 处调用。这能区分栈帧初始化写零和记录偏移 0 的写零，也能核对同一位置的类初始化和对象分配顺序。验证覆盖链接结果，无法据此推断每次运行走过的分支。

## 下一批编译

[编译工具](../scripts/original-entry-replay.py)从已验证的实际停点和依赖批次生成请求，保留类加载器对应的原始类、方法编号与字节码摘要。它在后台调用自研 Rust 编译器，再核对汇编文件与原始类。此步骤已用于本轮开发构建，尚未接入完整的玩家启动流程。

本轮已自动生成 `NUMA_NODE_RELATIONSHIP.read()` 的汇编并组装成目标文件。还需将偏移 3 的继承调用 `readField(String)` 接入保留的分派表。706 条记录中，666 条指向一个实现，40 条指向另一实现。新方法尚未链接或实跑。

当前程序选入 94,249 个 Java 方法，含 JDK 和依赖库，链接了 1,204 个目标文件。154 组共 1,492 项测试通过，包含[编译请求](../tests/original_entry_replay.py)和[链接位置](../tests/original_method_steps_linked.py)的回归用例。
