# 原版 JNA 主动释放 BSTR（v1074）

Windows x64 上的 1.21.1 服务端 `nogui` 开发构建完成 6 次无账号启动。5 次进入原版 `Main` 并成功[连接本机 WMI](JNA_WBEM_CONNECT.md)，1 次在 `ClassDefiner.defineClass` 位置 57 提前退出。退出码均为 70，服务端未就绪，未创建世界或运行客户端。

## 调用来源与资源归属

[绑定生成器](../scripts/jna-invoke-void.py)从上轮两次独立运行的诊断行 138819 确认原始声明 `Native.invokeVoid`（UID 223808）。外层 `Function.invoke` 的位置 271 调用内层重载，内层在位置 44 调用原生声明。生成器对照了 `IWbemLocator.ConnectServer` 中正常和异常清理路径上的 10 处 `OleAuto.SysFreeString` 调用。仅移除该原生声明对应的未实现标记。

[Win64 汇编](../native/providers/jna_invoke_void.asm.inc)检查函数对象、标志、库引用、函数名、实际导出地址和单参数数组。非空输入必须匹配仍在登记表中的字符串。持锁摘下节点，解锁后调用 [SysFreeString](https://learn.microsoft.com/en-us/windows/win32/api/oleauto/nf-oleauto-sysfreestring)。如仍有借用则保留节点。空输入同样交给系统函数，单独统计。退出清理只释放仍在登记表中的 BSTR。

## 结果

- 5 次进入主方法的运行合计完成 25 次调用，释放 5 个非空 BSTR，另 20 次传入空指针。退出清理时没有剩余字符串。每次的定位器和服务接口均已释放，原生内存分配和释放各 61 次。提前退出的运行中各 43 次，未调用新的释放服务。
- 1,261 个目标文件中替换 3 个，双份汇编结果一致。核对 3,181 处重定位和符号引用、直接调用与两条清理路径。通过 124 项 Rust 和 1,777 项 Python 测试，包含[绑定及计数检查](../tests/jna_invoke_void.py)。
- [独立汇编测试](../native/probe/jna_invoke_void_probe.asm)用系统 OleAut32 实际分配字符串，连续运行 3 次均通过。覆盖空指针、非登记地址、借用冲突、摘除链表中间和头部节点、重复释放及主动释放后再次清理。

5 次主方法退出都指向 `COMInvoker._invokeNativeInt` 的位置 16。每次记录到 2 次接口表读取、1 次连接方法读取和 1 次未识别的读取。下一步核对 `Unknown.Release` 所需的第 2 号表项，并区分原版主动释放与退出清理。
