# JNA 的 COM 线程初始化（v1059）

6 次无账号运行原版 1.21.1 服务端 `nogui` 入口，6 次进入 `Main`。每次调用一次 `Ole32.CoInitializeEx`，Windows 返回 `S_OK`，退出前在发起调用的线程上执行一次 `CoUninitialize`。进程仍以 70 退出，未创建世界。

## 实际执行路径

- [构建工具](../scripts/jna-com-source.py)核对了原版 `WmiQueryHandler.initCOM(int)` 方法、Ole32 接口声明和[上轮观测](OLE32_PROXY.md)。[汇编分支](../native/providers/jna_com_invoke.asm.inc)在已登记的库引用上校验导出地址、参数数组、保留的空指针和整数类型，用具名导入调用 Windows。
- [线程管理](../native/providers/jna_com_apartment.asm.inc)目前只接收服务端入口线程。原始 HRESULT 会返回给 Java。按照 [CoInitializeEx](https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-coinitializeex) 和 [CoUninitialize](https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-couninitialize) 的约定，首次和重复成功都计入清理次数，失败不增加计数。普通退出先清理 COM，再释放 JNA 库，提前退出另有清理路径。尚未接入 Java 主动释放及工作线程的 COM 生命周期。
- 链接 1,236 个目标文件，替换 2 个，核对两份独立汇编结果、最终 EXE 的调用路径和两个 Ole32 导入。6 个进程退出时该线程的 COM 待释放计数均为零，每次原生内存分配与释放均为 53 次。

## 下一步

最终上下文仍然记录在 `Function.invoke`（方法 223573，位置 200）。另两次独立诊断均与普通运行的启动报告一致，实测未支持的调用已变成 `Ole32.CoInitializeSecurity`。原始 `WmiQueryHandler.initCOM()` 方法在字节码位置 47 发出这个九参数调用。这两次诊断和 6 次普通运行都没有复现上轮的提前退出，原因仍待查。

本轮 1,676 项回归测试通过，包含[调用校验及清理报告](../tests/jna_com_source.py)。[独立汇编测试](../native/probe/jna_com_apartment_probe.asm)另跑 3 次，验证了重复初始化、线程模式冲突、其他线程拒绝、重复清理及释放后重新初始化。测试程序独立于原版启动统计。
