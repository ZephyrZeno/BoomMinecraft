# JNA 指针返回与 BSTR 生命周期（v1071）

Windows x64 的 1.21.1 服务端 `nogui` 开发构建完成 6 次无账号启动，5 次进入原版 `Main` 并越过[上轮的原生调用停点](JNA_BSTR.md)。另 1 次在 `ClassDefiner.defineClass` 字节码位置 57 退出，未调用本轮新增的服务。退出码均为 70，未创建世界或运行客户端。

## 实际运行

每次进入主方法的运行都完成 5 次 [SysAllocString](https://learn.microsoft.com/en-us/windows/win32/api/oleauto/nf-oleauto-sysallocstring) 调用。4 次空指针输入返回空指针，另 1 次从 22 字节的输入缓冲区复制出 10 个 UTF-16 码元。5 次运行合计产生 5 个非空 BSTR，均在退出清理时通过 [SysFreeString](https://learn.microsoft.com/en-us/windows/win32/api/oleauto/nf-oleauto-sysfreestring) 释放。此处只验证了退出清理，尚未运行到原始 Java 代码主动释放这些 BSTR 的位置。

进入主方法的 5 次运行中，原生内存各分配和释放 61 次，WMI 定位器各创建和释放 1 次。提前退出的 1 次分配和释放各 43 次。两种路径清理后均未留存借用或分配。

## 调用边界

[绑定生成器](../scripts/jna-invoke-pointer.py)核对 JNA 5.14.0 原始声明、`Function.invokePointer` 的直接调用、`NativeString$StringMemory` 的继承字段，以及 `IWbemLocator.ConnectServer` 中的 5 个字符串分配位置。指针返回服务目前只支持这个 Windows 签名。

[Win64 汇编](../native/providers/jna_invoke_pointer.asm.inc)检查库、函数名、调用标志、目标地址和 Java 参数。调用使用固定的系统导入。读取前向内存管理器借用完整输入区间，检查终止符，再核对 Windows 返回的长度。结果登记在独立的原生链表中，关闭时先清理 BSTR 再释放系统库。运行报告仅记录计数。

1,261 个目标文件中替换 3 个。3 个文件均完成双份汇编比对，连同保留的 Java 调用方，核对 1,702 处重定位。通过 SDK 导入库核对了 3 个序号导入及其实际地址。124 项 Rust 测试和 1,758 项 Python 测试通过，包含[绑定与清理检查](../tests/jna_invoke_pointer.py)。[独立汇编测试](../native/probe/jna_invoke_pointer_probe.asm)在 Windows 上通过 3 次，覆盖空输入、空字符串、非 ASCII 字符、代理对、内嵌零、缺少终止符、越界、已释放输入和重复清理。

## 下一处停点

5 次主方法退出时的上下文均指向 `COMInvoker._invokeNativeObject` 的位置 5。原始方法在这里调用 `Pointer.getPointer(0)`，随后在位置 18 按方法索引读取接口函数地址。运行报告各记录 1 次非空指针读取和 1 次不可用读取。尚未观察到接口函数实际执行或 WMI 连接成功。
