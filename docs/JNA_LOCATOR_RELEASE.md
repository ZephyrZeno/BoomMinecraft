# 原版主动释放 WMI 定位器（v1075）

Windows x64 的 1.21.1 服务端 `nogui` 开发构建连续运行 6 次，均无需账号。6 次都进入原版 `Main`，连接本机 WMI，完成[原版字符串释放](JNA_INVOKE_VOID.md)和定位器释放，随后以退出码 70 结束。服务端尚未就绪，未创建世界或启动客户端。此前的 `ClassDefiner.defineClass` 偶发提前退出在本组未复现，仍需跟踪。

## 释放路径

[绑定生成器](../scripts/jna-locator-release.py)核对 JNA 的 `Unknown.Release` 和 `COMInvoker._invokeNativeInt` 原始字节码、前两次实际停点以及 Windows SDK 的接口表。原始调用传入一个接口指针，先在位置 5 读取接口表，再在位置 16 读取第 2 号表项。原有第 3 号连接方法不变。

[汇编实现](../native/providers/jna_locator_release.asm.inc)只匹配当前 COM 线程持有的活动定位器，同时检查接收对象和函数地址。调用 [IUnknown::Release](https://learn.microsoft.com/en-us/windows/win32/api/unknwn/nf-unknwn-iunknown-release) 前先从登记表摘下对应节点，调用后只清理私有节点，原样传回 32 位返回值。服务接口由另一张表管理，不随定位器一起释放。

## 实测结果

- 6 次运行均完成 6 次非空指针读取，无不可用读取。每次在原版路径释放 1 个定位器，退出时没有剩余定位器。每次均在关闭 COM 前释放 1 个服务接口，原生内存分配和释放各 61 次。
- 1,261 个目标文件中替换 2 个，复核 3,189 处重定位与符号引用及 5 处原始调用。通过 124 项 Rust 和 1,783 项 Python 测试，包含[归属、清理和报告检查](../tests/jna_locator_release.py)。
- [独立汇编测试](../native/probe/jna_locator_release_probe.asm)连续通过 3 次，覆盖非所属线程、对象与方法不匹配、关闭或未初始化、重复调用、释放期间再次调用和高位非零的返回值。

## 下一处停点

6 次退出上下文均指向 `Wbemcli$IWbemServices.<init>()V`（UID 226279）。两份独立运行记录对应到同一段 5 字节的原始 Java 构造方法。已链接的入口仍指向待实现构造方法的诊断代码。自动翻译器已生成该方法 3 个字节码位置对应的 x64 汇编，双份目标文件一致，6 个外部依赖全部解析。该方法仍需替换现有诊断入口、更新反射表并重新链接，尚未验证实际执行。
