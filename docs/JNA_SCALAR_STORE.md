# JNA 数值写入与边界检查（v1028）

无账号服务端已经越过[上次的 `Memory.setInt()` 停点](JNA_MAPPED_CONVERTER.md)。同一个 Windows x64 程序运行了 7 次 `nogui`，有两种结果。服务器尚未就绪，未创建世界。

| 运行结果 | 次数 | 实际写入 | 退出位置 |
| --- | ---: | --- | --- |
| 进入原版 `Main` | 6 | 每次完成 5 次 `setInt`，拒绝 0 次 | `Memory.write(long, char[], int, int)`，诊断 138804，退出码 86 |
| 进入 `Main` 前退出 | 1 | 未调用数值写入 | `MethodHandles$Lookup$ClassDefiner.defineClass` 字节码位置 57，退出码 70 |

## 本次接入

从 JNA 5.14.0 的 `Memory.setInt` 开始，[原生方法绑定](../scripts/jna-scalar-store.py)按原始类文件核对 `Pointer.peer`、偏移量、参数类型、方法描述符和调用位置。此次批量编译了 `Memory` 与 `Pointer` 各 7 个数值写入方法，以及 `Memory` 和 `Memory$SharedMemory` 的两个 `boundsCheck` 实现。16 个 Java 方法共覆盖 294 字节原始方法体、171 个指令位置，生成 33 个汇编过程。

[汇编写入服务](../native/providers/jna_scalar_store.asm.inc)经现有的[原生内存管理器](../native/kernels/native_memory_owner64.asm.inc)写入进程持有的内存。在锁内确认有效范围和读写占用，按 1、2、4 或 8 字节写入。浮点数沿用原始位模式。退出报告只记录各类型的成功次数和拒绝总数。

[构建校验](../scripts/original-ready-batch.py)区分了方法清单中的 4 个诊断入口和另外 12 个已有分派表引用的入口。后者须逐项匹配原始接收类、方法、声明类和诊断行。共享内存的边界检查复用了分派表 43282 的全部 7 条记录。最终程序中还核对了包括该表在内的 8 张表、11 个调用点和 91 条记录。

最终程序链接了 1,168 个目标文件，选择范围包含 JDK 和依赖库在内的 93,921 个 Java 方法。[链接校验](../scripts/jna-scalar-store-linked.py)从 7 个 Java 包装方法追踪到对应汇编入口，并核对了公共写入服务对内存管理器的调用。6 次到达 `Main` 的进程中，只有整数写入计数增加，每次受管原生内存分配和释放各 47 次。

## 两条路径的后续工作

- 字符数组写入对应方法 223668。两个独立进程的首条诊断和主线程诊断一致。`Memory.write` 和 `Pointer.write` 已生成汇编并通过双份目标文件比对，覆盖 38 字节原始方法体和 23 个指令位置。12 个外部引用中尚缺 1 个，即 `Pointer.write` 在位置 11 调用的原生方法 `Native.write(Pointer, long, long, char[], int, int)`，方法号 223829。这批方法尚未链接执行。
- 提前退出与 [v1024](JNA_INVOKE_LONG.md) 的失败记录一致。原始指令调用 `JavaLangAccess.defineClass`，运行时报告错误种类 20，19 组命名类的提交和初始化状态与上次提前退出一致。与本轮进入 `Main` 的记录相比，`FieldOrder` 和 `Kernel32` 两组未完成。仍需定位失败原因。

## 独立验证

- 133 个模块的 1,247 项 Python 测试通过，含 [12 项新增回归测试](../tests/jna_scalar_store.py)。5 组 Rust 编译器测试共 124 项通过。
- [Windows 原生测试](../tests/jna_scalar_store_native.py)复用了实际写入目标文件和内存管理器。37 项检查通过，其中包括非对齐地址、负偏移、边界、浮点位模式、读租约、释放后访问和 4 个线程并发写入 1,024 次。共完成 1,038 次写入，按预期拒绝 22 次请求。测试使用隔离的模块状态和内存，无法据此推断游戏帧率或多核加速比。

客户端画面、启动器全流程、世界与存档、Vulkan 完整渲染与游戏内性能仍待验证。
