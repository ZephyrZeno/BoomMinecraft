# JNA 创建与释放本地 WMI 定位器（v1063）

在 6 次独立的 1.21.1 服务端无账号 `nogui` 运行中，5 次进入 `Main` 并成功创建和释放 `IWbemLocator`，另 1 次在进入 `Main` 前退出。服务端尚未就绪，未创建世界。

## 实际停止位置

| 次数 | 运行结果 | 原始调用位置 |
| --- | --- | --- |
| 5 | Windows 返回成功，接口指针已写回。退出码 86 | `Wbemcli$IWbemLocator.create` 位置 40 调用 `PointerByReference.getValue()`，诊断行 134794 |
| 1 | 未调用定位器，退出码 70 | `MethodHandles$Lookup$ClassDefiner.defineClass` 位置 57 调用 `JavaLangAccess.defineClass`，错误种类 20 |

第一组缺少方法 229446 的原始 Java 方法体。该方法有 9 字节代码，尚未纳入本轮启动构建。第二组的 21 个观察对象中有 18 个完成了定义和初始化，FieldOrder、Kernel32 和 Ole32 没有发布。此前也观察到[相同的提前退出位置](FORWARDING_CONSTRUCTORS.md)，具体原因仍需排查。

## 汇编实现

[构建工具](../scripts/jna-wbem-locator.py)将[上轮的两次调用记录](JNA_POINTER_STORE.md)与 JNA 5.14.0 原始类对照，核对工厂方法、两个 GUID 的静态初始化、Ole32 声明和内存布局。[调用适配](../native/providers/jna_wbem_invoke.asm.inc)沿用已检查的 JNA 原生入口，验证函数地址、参数类型、空引用和进程内激活参数。

[汇编运行时](../native/providers/jna_wbem_locator.asm.inc)借用两块已登记的内存，复制并校验 GUID，再借用 8 字节输出位置。它仅针对本地定位器调用 [CoCreateInstance](https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-cocreateinstance)，把 HRESULT 返回给 Java。成功时先登记接口引用，再写入输出。退出时由同一线程先调用 [IUnknown::Release](https://learn.microsoft.com/en-us/windows/win32/api/unknwn/nf-unknwn-iunknown-release)，再结束 COM。报告只保留计数、线程号和结果码。后续的 [WMI 命名空间连接](https://learn.microsoft.com/en-us/windows/win32/wmisdk/creating-a-connection-to-a-wmi-namespace)、查询及 Java 主动释放尚未验证。

## 验证范围

- 开发程序替换 2 个目标文件，总数保持 1,239。选取 94,405 个 Java 方法，包含 JDK 与依赖库。链接器仍提示导出了入口，最终 EXE 的实际入口地址与 `boom_process_entry` 一致。已检查调用目标和释放顺序。
- 5 次进入 `Main` 的运行各创建并释放 1 个接口，3 次内存借用均归还，原生分配与释放各 59 次。提前退出那次分配与释放各 43 次。6 次均无遗留分配或借用。
- [独立汇编测试](../native/probe/jna_wbem_locator_probe.asm)通过 3 次，每次创建并释放 2 个定位器，同时检查错误 GUID、越界输出、跨线程调用、清空输出位置和重复清理。
- 124 项 Rust 测试与 1,705 项 Python 回归测试通过，包括[方法来源、布局和报告测试](../tests/jna_wbem_locator.py)。尚未验证客户端或游戏内优化。
