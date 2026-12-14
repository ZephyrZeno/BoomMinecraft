# NUMA 节点读取与构造器定位（v1049）

已将 `NUMA_NODE_RELATIONSHIP.read()` 接入 Windows x64 服务端。6 次独立无账号 `nogui` 启动均进入原版 `Main`，越过[上版](NUMA_FIELDS.md)停点，随后在 `PROCESSOR_GROUP_INFO(Pointer)` 的待实现构造器入口退出，退出码 70。服务器尚未就绪。

## 读取节点信息

从原始字节码到链接程序核对了 27 个位置、12 处调用和两张分派表的 1,412 条记录。新增方法读取 `groupCount`，以 1 为下限计算数组长度，长度不同时分配新数组，再调用父类读取方法并取得首个元素。继承调用 `readField(String)` 的 706 条接收类型记录仍指向两个不同实现。检查保留了条件分支，未推断每次是否需要分配新数组。

与上版进入 `Main` 的运行相比，每次数组读取从 2,926 字节增至 2,950 字节，`getShort`、`getInt`、`getLong` 调用分别增加 3、5、1 次。每次原生内存分配和释放各 53 次，退出后没有存活的分配或租约。当前程序选入 94,250 个 Java 方法，包含 JDK 和依赖库，链接 1,206 个目标文件。

## 另外三次诊断运行

这三次以独立进程观察本项目的同一程序，未改写代码或 Java 对象。

- 两次进入 `Main`，第一次写出错误种类 20 的位置都在已核对的待实现构造器入口。原始声明指向 `WinNT$PROCESSOR_GROUP_INFO.<init>(Pointer)`。
- 一次在进入 `Main` 前退出。首次报错位于汇编函数 `hcd6_define0`，Java 侧位置为 `MethodHandles$Lookup$ClassDefiner.defineClass` 偏移 57。触发错误的类定义请求仍待确认，此次运行未用于构造器判定。

## 从停点生成编译请求

[诊断与依赖工具](../scripts/original-entry-diagnostic-batch.py)将普通方法的主线程和进程诊断行关联到原始类声明。回查上版时，两个来源都指向 `NUMA_NODE_RELATIONSHIP.read()`，没有重复请求已选的调用方 `fromPointer`。对于没有普通诊断行的构造器，工具根据两个独立进程的首次错误记录、已链接入口和原始构造器表确定目标，再交给[编译工具](../scripts/original-entry-replay.py)。

下一批已生成并组装 `PROCESSOR_GROUP_INFO(Pointer)`，9 个导入符号均可解析。其字节码调用 `Structure(Pointer)` 后分配 38 字节的数组。仍需替换待实现入口、更新反射构造器表并重新链接实跑。

155 组共 1,503 项测试通过，包含[诊断行与构造器回归用例](../tests/original_entry_diagnostic_batch.py)。本轮尚未验证完整处理器拓扑、游戏内多核调度、世界创建或客户端画面。
