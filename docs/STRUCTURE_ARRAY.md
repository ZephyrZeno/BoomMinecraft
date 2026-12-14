# 结构体数组转换与 NUMA 节点字段（v1047）

已将 JNA 的 `Structure.toArray(int)` 链接进 Windows x64 程序。6 个独立的无账号 `nogui` 服务端进程都进入了原版 `Main`，越过[上一版](CONDITIONAL_READ.md)的数组转换停点。随后，`Structure.validateFields()` 在字节码偏移 1 调用 `WinNT$NUMA_NODE_RELATIONSHIP.getFieldList()`，6 次都以诊断行 134785、退出码 86 结束。服务器尚未就绪。

上版有一次在进入 `Main` 前退出。本轮未复现，原因仍待查。

## 每次运行的实际读取量

| 项目 | 上版进入 Main 的运行 | 本版 |
| --- | ---: | ---: |
| 数组读取字节数 | 794 | 2,926 |
| 字节数组读取次数 | 1 | 83 |
| 短整数数组读取次数 | 1 | 83 |
| `getInt` 调用次数 | 21 | 451 |
| `getLong` 调用次数 | 1 | 83 |

Windows 处理器信息查询仍先取得所需长度，再成功读取 4,512 字节。每次运行分配和释放原生内存各 53 次，退出时存活的分配和租约均为零。以上记录只反映启动期间读取处理器信息的范围。区块、游戏刻和渲染任务的多核调度尚未完成。

## 数组转换的实际链接结果

程序选入 94,248 个 Java 方法，包含 JDK 和依赖库，链接 1,202 个目标文件。按原始字节码位置核对了五处调用，包括 `getClass()`、`Array.newInstance`、两次类型转换和转交给 `toArray(Structure[])` 的虚调用。

两张分派表分别保留 706 条记录。调用整数重载时，704 条指向基类，另两条指向各自的子类重写。数组重载的 706 条均指向同一实现。核对整张表不代表每种接收类型都被执行过。

## 下一处依赖

NUMA 节点的 `getFieldList()` 已生成汇编并组装为目标文件。新加入的[父类调用检查](../scripts/original-inherited-super-calls.py)会从字节码指定的直接父类向上查找实际声明，核对原始方法与汇编中的调用位置。此处偏移 5 的调用经 `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` 找到 `Structure.getFieldList()`。

仍需接入 `List.iterator`、`Iterator.hasNext`、`Iterator.next` 和 `Iterator.remove` 四处接口调用。已核对现有程序中调用方和这四个接口关联的 5 张表、12,110 条记录。新方法尚未链接或实跑。

152 组共 1,478 项回归测试通过，其中[父类调用用例](../tests/original_inherited_super_calls.py)覆盖了重复位置、类加载器、继承环、不可访问方法、缺失的方法体和错误汇编目标。
