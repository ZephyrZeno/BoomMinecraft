# 读取 SYSTEM_INFO 联合体（v1135）

[上一轮](JNA_SYSTEM_INFO.md)的 Windows 系统调用已返回，但 JNA 读取结果时还缺少 `WinBase$SYSTEM_INFO$UNION.read()`。这次把原始方法的汇编实现接入了原生服务端，三次无账号运行都推进到 `CloseableSystemInfo.close()`。服务端仍未就绪。

## 继承调用的核对

`Pointer.getValue` 在字节码偏移 55 调用 `Structure.read()`。原有分派表有 706 条接收类型记录。保留全部记录后，`UNION` 类型指向新方法的可执行入口，原先的缺失方法诊断已移除。

[继承调用检查工具](../scripts/original-inherited-call-path.py)把同一批方法中的继承虚调用和父类调用按调用方及字节码偏移合并，核对原始类层次、原始代码摘要和编译结果。它只接受调用类型完全匹配的批次。缺失、重复或改写的调用会被拒绝。[对应测试](../tests/original_inherited_call_path.py)使用合成类，不依赖游戏安装。

| 新方法内的字节码偏移 | 原始调用 | 链接结果 |
| --- | --- | --- |
| 3、13 | `setType(String)` | 两处分别校验，共用一个虚方法入口，保留原表的 40 条记录 |
| 7、17 | `super.read()` | 沿 `Union` 的继承链找到 `Structure.read()`，两处直接调用同一实现 |

对照原始方法和链接后的机器码，四个调用位置均匹配。此次替换 3 个目标文件，加入 2 个，最终链接 1,336 个。自研后端当前选入 95,187 个原始方法，包含运行库和依赖。这个数字不能换算成游戏完成率。

## 实际运行

从原生可执行文件进入 1.21.1 原版服务端 `Main.main`，参数为 `nogui`。没有 JVM 或 GraalVM 回退，没有读取账号文件。

- 三次运行均完成系统信息查询，回到 `WindowsCentralProcessor.queryProcessorId`，在偏移 218 调用 `oshi.jna.Struct$CloseableSystemInfo.close()` 时以代码 86 退出。
- 每次清理结束后，307 次原生内存分配均已释放，5 个注册表键均已关闭。退出清理与程序正常执行 `close()` 是两项独立检查，后者仍待接入。
- 之前记录的两处类初始化失败仍存在。服务端就绪、世界创建、客户端、启动器一键启动及游戏内多核和 Vulkan 性能均待验证。
- 专项测试 608 项、回归测试 2,563 项均通过，两组有重叠。

## 待接入的释放流程

后端已离线翻译 `CloseableSystemInfo.close()`、`Util.freeMemory(Pointer)` 和 `Memory.close()`。三个方法共 45 字节原始代码、21 个字节码位置，成对编译的目标文件内容一致。15 个外部引用可解析，仍需接入 `getPointer()`、`Memory.close()` 的虚调用入口，以及 `Cleaner.Cleanable.clean()` 的接口调用入口。以上三个方法尚未链接到本次运行的程序。
