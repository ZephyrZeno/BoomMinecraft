# JNA 原生指针写入（v1062）

在 1.21.1 服务端的 6 次无账号 `nogui` 运行中，每次均进入 `Main`，完成两次空指针写入。进程随后以 70 退出，尚未进入服务端就绪或世界创建阶段。

## 从原版调用到汇编

[构建工具](../scripts/jna-pointer-store.py)核对了 JNA 5.14.0 的原始类、方法体、边界检查、地址转换和[上轮诊断](JNA_POINTER_REFERENCE.md)。`Memory.setPointer` 检查长度后调用父类方法。原始 `Pointer.setPointer` 根据引用是否为空，取出地址值或传入 0，在字节码位置 18 调用静态原生方法 `Native.setPointer`。

[汇编服务](../native/providers/jna_pointer_store.asm.inc)检查模块状态和有符号偏移计算，交给现有内存管理器验证完整的 8 字节目标范围并加锁写入。服务只写入已登记且仍有效的分配，不解引用写入值。报告只统计零值、非零值和两类失败次数。

开发构建新增 1 个目标文件、替换 2 个，合计 1,239 个。选取的 Java 方法数保持 94,405。链接器仍提示导出了 `boom_process_entry`，实测 EXE 的入口地址与该符号一致。已核对两层 Java 调用、原生适配器、汇编服务和内存管理器的最终调用地址。

## 验证范围

- 原版 6 次普通运行共完成 12 次空指针写入，无写入拒绝。每次记录原生内存分配和释放各 59 次。退出时均无未释放的分配或借用，COM 清理正常。
- [独立汇编测试](../native/probe/jna_pointer_store_probe.asm)通过 3 次，覆盖非零值、零值、非对齐写入、负偏移、地址回绕、越界、异常待处理、模块未就绪及释放后写入。原版运行仅观测到零值。
- 124 项 Rust 测试和 1,697 项 Python 回归测试通过，包括[原始调用、接入与报告检查](../tests/jna_pointer_store.py)。

## 下一处缺口

最后记录的 Java 上下文是 `Function.invoke` 字节码位置 200。另两次独立诊断与普通运行的启动报告一致，均记录到尚未支持的 `Ole32.CoCreateInstance`，仅核对函数名和实参类型。对照已选取的 JNA Win32 类，找到 `Wbemcli$IWbemLocator.create()` 位置 20 的匹配调用，参数涉及两个 GUID、空引用、整数和输出指针。尚未创建 Windows 管理接口，也未验证后续查询。
