# JNA 集合方法与接口分派（v1026）

无账号服务端已越过[上次的 `Structure$2.initialValue()` 停点](JNA_STRUCTURE_WRITE.md)。同一个 Windows x64 程序运行 6 次 `nogui`，每次都进入原版 `Main`，在 `NativeMappedConverter.toNative(Object, ToNativeContext)` 处退出。服务器尚未就绪，未创建世界。

## 从 3 个方法扩展到 9 个

上次找到了两个 `initialValue` 方法和 `StructureSet` 构造器。[工厂方法分析](../scripts/original-factory-receiver-batch.py)发现其中一个方法直接构造 `StructureSet` 并以 `Set` 接口返回。工具在上一批已编译方法中查找到 `Structure.write()` 的三处接口调用，分别是字节码位置 31 的 `add` 和位置 93、107 的 `remove`。

根据原始分派表中的接收类，编译队列增加了两个 `add` 重载、`remove`、`contains`、`indexOf` 和 `ensureCapacity`。选择编译候选无需推断运行时一定会走哪条分支。所有调用仍通过原始分派机制选择实现。

9 个方法共覆盖 270 字节原始方法体和 158 个指令位置。自研后端生成 9 个入口、9 个方法体和 5 个分派过程。7 个变更目标文件均通过独立的两次汇编比对。最终程序链接 1,163 个目标文件，选择范围包含 JDK 和依赖库在内的 93,900 个 Java 方法。

## 怎样验证调用目标

- 5 个新调用点需要 3 张已有表和 2 张新表。最终程序中的 1,426 条记录和原始数据一致。
- [共享调用点校验](../scripts/original-incoming-dispatch.py)逐一比对原始类的常量池和指令位置。关联的 364 个调用点中，500 条调用者记录属于已编译方法，另有 4 条属于尚未编译的 3 个方法。这 4 条保留为来源证据。仍要求每个调用点至少有一个已编译调用者。
- 在最终程序中核对了指向这批实现的 12 张表、27,226 条记录、8 个普通方法入口和 1 个构造器入口。两组表有重叠。4 个普通方法诊断和 1 个构造器占位已移除。

## 运行与后续依赖

6 次运行的首条诊断和主线程诊断均为 138752，退出码为 86。两个进程的独立来源记录都指向 JNA 5.14.0 的方法 223945。每次运行完成 3 次 Windows 版本条件掩码调用，受管原生内存分配和释放各 47 次。此前观察到的定义类提前退出本轮未复现，原因仍待查明。

[直接依赖分析](../scripts/original-direct-virtual-batch.py)新增可选的接口调用分析。新停点的 `NativeMapped.toNative()` 分派表有 207 条接收类记录，对应 3 个实现。连同入口共 4 个方法已生成汇编并通过双份目标文件比对，覆盖 48 字节原始方法体和 25 个指令位置。19 个外部引用中还需接入 2 个分派入口。这 4 个方法尚未链接或执行。

本轮通过 132 个模块的 1,227 项 Python 测试，其中新增 25 项，覆盖[工厂方法](../tests/original_factory_receiver_batch.py)、[共享调用点](../tests/original_incoming_dispatch.py)和[接口依赖](../tests/original_direct_virtual_batch.py)。沿用上版编译器，未重跑 Rust 测试。客户端、启动器全流程、世界与存档、Vulkan 整体渲染和游戏内性能仍待验证。
