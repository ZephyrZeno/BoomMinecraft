# JNA 类型转换与嵌套调用（v1027）

无账号服务端已越过[上轮的 `NativeMappedConverter.toNative()` 停点](JNA_STRUCTURE_SET.md)。用同一个 Windows x64 程序运行 6 次 `nogui`，每次都进入原版 `Main`，随后在系统硬件探测期间停在 JNA 5.14.0 的 `Memory.setInt(long, int)`。服务器尚未就绪，未创建世界。

## 从接口调用找到第 5 个方法

[依赖分析](../scripts/original-direct-virtual-batch.py)可通过 `include_interfaces=True` 和 `follow_new_tables=True` 继续检查新发现的方法体。每轮只扫描新增方法，合并直接依赖并检查方法数量上限。递归调用不会重复入队。内层调用若复用已有表，工具保留表内原有实现和诊断入口。

- `NativeMappedConverter.toNative()` 在字节码位置 27 调用 `NativeMapped.toNative()`。表 43318 的 207 条接收类记录分别指向 `IntegerType`、`PointerType` 和 `WinCrypt$CertStoreProviderName` 的实现，各有 56、150、1 条。
- `PointerType.toNative()` 在位置 1 继续调用 `getPointer()`。表 43391 中的 150 条记录都指向 `PointerType.getPointer()`。这个方法补齐了上一轮 4 个候选方法之外的依赖。
- [链接前校验](../scripts/original-ready-batch.py)支持一次加入的分派表全部为新表。两张表的 357 条记录均已在最终程序中核对，未删减接收类。涉及已有表的批次仍须重放原始表并核验其所在的目标文件。

## 已链接和运行的范围

本批共 5 个 Java 方法，覆盖 53 字节原始方法体和 28 个指令位置，生成 5 个入口、5 个方法体和 2 个分派过程。5 个变更目标文件都通过了双份独立汇编比对。最终程序链接了 1,165 个目标文件，编译选择范围共 93,905 个 Java 方法，包含 JDK 和依赖库。这个数字不能用来推算游戏完成率。

在最终程序中另行核对了 5 张关联表的 363 条记录和 10 个调用点。这些表与上面两张表有重叠。`Pointer.class` 的加载入口已核对到本项目汇编运行时 `boom-runtime.dll` 的 `boom_java_class_load` 导出。

6 次运行的首条诊断和主线程诊断均为 138747，退出码均为 86。两个独立进程的诊断来源都指向方法 223688。每次完成 3 次 Windows 版本条件掩码调用，受管原生内存分配和释放各 47 次。此前发现的定义类提前退出本轮未复现，原因仍待查明。

## 下一批尚未链接

`Memory.setInt()`、`Memory.boundsCheck()`、`Memory$SharedMemory.boundsCheck()` 和 `Pointer.setInt()` 已生成汇编并通过双份目标文件比对，覆盖 139 字节原始方法体和 74 个指令位置。32 个外部引用有 30 个可用，还需补齐两处。

1. 共享内存的边界检查在位置 19 调用 `Memory.boundsCheck()`，需将新调用点接入已有的表 43282。
2. `Pointer.setInt()` 在位置 7 调用原生方法 `Native.setInt(Pointer, long, long, int)`，方法号 223851。它仍需汇编实现和验证。

本轮通过 132 个模块的 1,235 项 Python 测试，新增 8 项，覆盖[嵌套依赖](../tests/original_direct_virtual_batch.py)和[新分派表校验](../tests/original_ready_batch.py)。本轮沿用原编译器，未重跑 Rust 测试。客户端、世界与存档、启动器完整流程、Vulkan 整体渲染和游戏内性能仍待验证。
