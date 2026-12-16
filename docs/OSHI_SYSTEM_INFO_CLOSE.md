# 通过 OSHI 的 close 调用进入 JNA 清理回调（v1136）

[上一轮](JNA_SYSTEM_INFO_UNION.md)在读取系统信息后停在 `CloseableSystemInfo.close()`。本轮把三个方法接入 Windows x64 原生程序，三次无账号运行均进入 `Cleaner$CleanerRef.clean()`。程序还需要执行清理回调的 `run()`，才能验证正常释放。

## 从原始字节码到链接结果

[混合调用检查工具](../scripts/original-mixed-call-path.py)重新解析原始类和方法，按调用方和字节码偏移对照编译结果。它将虚方法、接口方法和本批次静态辅助方法的调用按位置合并，拒绝遗漏和重复。对于这里的 Win64 静态入口，还会检查所属类、初始化调用、失败返回和成功后进入方法体的分支。[测试](../tests/original_mixed_call_path.py)使用合成类和入口样本。

| 原始调用方 | 偏移 | 对应目标 |
| --- | ---: | --- |
| `WindowsCentralProcessor.queryProcessorId` | 218 | `Struct$CloseableSystemInfo.close` |
| `Struct$CloseableSystemInfo.close` | 1 | 继承的 `Structure.getPointer` |
| `Struct$CloseableSystemInfo.close` | 4 | 静态方法 `Util.freeMemory` |
| `Util.freeMemory` | 11 | `Memory.close` |
| `Memory.close` | 16 | 经 `Cleaner$Cleanable.clean` 分派到 `Cleaner$CleanerRef.clean` |

两张已有分派表保留全部 706 和 7 条记录，新接口表有 1 条记录。最终程序链接 1,338 个目标文件，选入 95,190 个原始方法，包含依赖库。三个新方法的入口均指向实际代码。专项 618 项和回归 2,573 项均通过，两组测试有重叠。

## 实际运行边界

隔离目录内三次从原生服务端 `Main.main` 入口运行 `nogui`，均在 `Cleaner$CleanerRef.clean` 的字节码偏移 15 调用 `Memory$MemoryDisposer.run()` 时以代码 86 退出。此前的两项类初始化失败仍存在。没有读取账号文件，也没有 JVM 或 GraalVM 回退。

每次退出清理前有 263 块存活内存，共 11,655 个逻辑字节。清理后累计 307 次分配、307 次释放，存活块与未归还的借用均为零。这些数字只能证明退出时完成了回收。`close()` 内主动释放的效果需要在回调完成后再测。

服务端仍未就绪，世界创建、客户端和启动器一键启动尚未完成，游戏内多核及 Vulkan 性能还没有整体验证。

## 下一处缺口

自研后端已离线翻译 `Memory$MemoryDisposer.run()`、`Memory.free(long)` 和 `Memory.access$000()`，共 71 字节原始代码。双次编译的目标文件内容一致。21 个外部引用可解析，包括[已有的汇编内存服务](JNA_MEMORY.md)提供的 `Native.free`。偏移 17 和 42 的两次 `Map.remove` 需要同一个新增接口入口。还需保留同步进入和退出，以及原始的异常清理路径。以上方法尚未接入本次实际运行的程序。
