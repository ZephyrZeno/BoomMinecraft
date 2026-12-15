# 本机 WMI 服务的代理设置（v1077）

1.21.1 服务端 `nogui` 的 Windows x64 开发构建完成 6 次无账号运行。每次都进入原版 `Main`，在本机 WMI 连接上成功调用一次 `CoSetProxyBlanket`。随后都以退出码 70 结束，服务端未就绪。尚未验证创建世界、客户端或游戏内性能。

## 如何确认上次的停点

[上一版](JNA_SERVICES_CONSTRUCTOR.md)的退出上下文只指向 `Function.invoke` 加载类常量的位置。此次对照 JNA 的原始声明、`WbemcliUtil.connectServer` 位置 47 的参数和已链接的调用，单独记录新分支的执行。6 次都匹配到 Ole32 的同名导出、正确线程和一个仍由运行时持有的服务接口。每次的 HRESULT 均为 0，原有整数调用报告中的未支持次数从 1 降到 0。

[汇编适配](../native/providers/jna_proxy_blanket.asm.inc)按 [Windows 接口定义](https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-cosetproxyblanket)传入 8 个参数。只接受本机连接返回的服务接口和原版参数组合 `10, 0, null, 3, 3, null, 0`。两个可选指针均须为空。调用时保留模块引用，释放共享锁。返回后将 Windows 的实际 HRESULT 交给 Java，单独记录适配器拒绝的请求。

## 验证范围

- 复用 94,413 个已选原始 Java 方法，含依赖库和 JDK。链接 1,262 个目标文件，替换其中 2 个。核对 3,197 处重定位和符号引用，包含实际 Ole32 导入、调用分支和锁操作。
- [独立汇编测试](../native/probe/jna_proxy_blanket_probe.asm)连续通过 3 次，覆盖失效引用、线程不符、重入、参数不符和失败返回。124 项 Rust 测试及 1,800 项 Python 测试通过，包含[来源和报告校验](../tests/jna_proxy_blanket.py)。
- 每次记录 64 次原生内存分配和 64 次释放，退出时未归还的借用为 0。原版释放 1 个 BSTR 和定位器，退出清理另释放 2 个 BSTR 和 1 个服务接口。

## 下一个停点

6 次运行都在 `COMInvoker._invokeNativeObject` 的位置 5 读取指针时停止。两次独立解析均定位到同一处 `Pointer.getPointer`。原始类、Windows SDK 和可执行文件中的 5 个调用点指向后续的 `IWbemServices.ExecQuery` 路径，方法表索引为 20。当前只确认到指针读取失败，尚无实际执行查询的证据。
