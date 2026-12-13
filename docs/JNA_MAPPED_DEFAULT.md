# JNA 默认值与构造函数诊断（v1007）

Minecraft Java 版 1.21.1 的 Windows x64 汇编服务端已越过[上版停点](JNA_STRUCTURE.md) `NativeMappedConverter.defaultValue()`。两次进入主方法的诊断运行均把首次错误定位到 `WinDef.DWORD()`。服务端尚未就绪，未进入世界。

## 六次普通启动与三次诊断启动

| 运行 | 结果 |
| --- | --- |
| 六次独立的无账号 `nogui` 启动 | 全部进入主方法，阶段为 `[1,1,0]`，退出码 70，错误种类 20，普通方法诊断行 0 |
| 两次进入主方法的诊断启动 | 两次都先记录到构造函数 228737，随后外层报告改为方法 522892 |
| 一次未进入主方法的诊断启动 | `ClassDefiner.defineClass` 在偏移 57 处退出，与[此前的间歇性现象](JNA_INIT_IDS.md)位置相同，原因待查 |

普通启动最终只报告 `WindowsHardwareAbstractionLayer.createProcessor()` 的偏移 0。这里的原版字节码创建 `WindowsCentralProcessor`。只看这个位置无法判断内部哪个调用先出错。

另外三次运行使用同一程序，每次只观察本次新建进程的错误状态，不改动游戏代码、Java 对象或返回值。两次进入主方法的运行各记录 93 次状态写入。第一次写入错误种类 20 时，方法为 228737，调用深度为 38。随后三次同类状态写入将方法记录为 522892。

## 如何确定下一批输入

[虚调用检查](../scripts/original-ready-virtual-linked.py)将原始调用方、未裁剪的接收者表和方法句柄目录与链接结果逐项比对。方法 223942 已指向可执行的汇编入口，原有调用点和分派表保持不变。

[构造函数扫描器](../scripts/original-constructor-stop-batch.py)要求两个独立进程的首次错误来自同一可执行文件的[构造函数诊断入口](../native/diagnostic/unselected_constructor.asm.inc)。若更早的错误来自其他位置，就拒绝该组证据。扫描器还会核对方法编号、声明槽、描述符、类文件与字节码摘要，再展开原版调用链。

本次识别到 `com.sun.jna.platform.win32.WinDef$DWORD.<init>()V`。它在偏移 2 处调用已接入的 `<init>(J)V`。自研后端已翻译这 4 条字节码指令。两份独立汇编对象逐字节一致，6 个导入均有实现。此构造函数尚未加入上述九次运行使用的程序。

## 验证范围

本轮链接 1,110 个对象，替换 3 个，新增 1 个。对可执行文件只读视图做了 47,738 次数据损坏检查。109 组离线测试共 977 项通过，包括[虚调用](../tests/original_ready_virtual_linked.py)与[构造函数选择](../tests/original_constructor_stop_batch.py)的边界条件。

上一版的一份本地汇总沿用了更早的 77 个方法计数。按原始方法编号清单和链接结果核对，v1006 新增 44 个方法，v1007 新增 1 个。当前汇总已改为从实际清单计算。
