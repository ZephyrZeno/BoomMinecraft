# 本机 WMI 连接（v1073）

Windows x64 上的 1.21.1 服务端 `nogui` 开发构建完成 6 次无账号启动。6 次均进入原版 `Main`，成功连接本机 WMI 的 `ROOT\CIMV2`，随后在 `Native.invokeVoid` 处以退出码 86 结束。尚未完成硬件信息查询、服务端就绪、世界创建或客户端启动验证。

## 确认调用来源

[上轮](JNA_LOCATOR_READ.md)记录的退出上下文指向 `Function.invoke` 的位置 200。另做 3 次隔离观测，把实际返回位置与可执行文件中的 5 个调用点比对。每次记录的相对偏移均为 4,485，对应偏移 4,480 处的调用，原始字节码位置为 213。三次均确认函数地址与活动定位器的第 3 号表项一致。

[绑定生成器](../scripts/jna-wbem-connect.py)按原始方法逐一检查九个参数的顺序，对照 Windows SDK 的 [IWbemLocator::ConnectServer](https://learn.microsoft.com/en-us/windows/win32/api/wbemcli/nf-wbemcli-iwbemlocator-connectserver) 签名。实测调用使用定位器、已登记的本机命名空间字符串、零标志和 8 字节输出区，其余参数为空。隔离观测只记录类型、相对位置与匹配结果。用于观测的代码未链接进本轮正式验证的开发构建。

## 汇编实现与验证

- [JNA 参数检查](../native/providers/jna_wbem_connect_invoke.asm.inc)复用原有的 `Native.invokeInt` 入口，仅接收已核对的直接调用形式。原有 DLL 调用保持原路径。
- [连接与清理](../native/providers/jna_wbem_connect.asm.inc)从当前 COM 线程持有的定位器读取函数表，在借用 BSTR 和可写范围后发起本机调用。Windows 把返回值写入栈上临时槽。服务接口登记完成后才交给 Java，退出时先释放服务接口，再释放定位器，最后关闭 COM。
- 6 次运行的 HRESULT 均为 0，每次各创建、发布和释放 1 个服务接口。每次原生内存分配与释放各 61 次，退出后未遗留借用。每次 `invokeInt` 的 3 个版本检查请求全部完成。
- 1,261 个目标文件中替换 2 个，双份汇编结果一致。对照链接映像检查 3,177 处重定位和符号引用，并核对 3 种参数对象的实际布局。通过 124 项 Rust 和 1,771 项 Python 测试，包含[调用来源及生命周期检查](../tests/jna_wbem_connect.py)。
- [独立汇编测试](../native/probe/jna_wbem_connect_probe.asm)连续通过 3 次。受控接口覆盖错误目标、命名空间不匹配、非所属线程、关闭与忙碌、输出越界、失败 HRESULT、成功却缺少接口以及重复清理。

## 下一处停点

6 次均记录到诊断行 138819。两份独立的原始方法解析确认目标为 `com.sun.jna.Native.invokeVoid`（UID 223808），这是无返回值的原生声明。位置 271 属于外层 `Function.invoke`，仅凭该位置无法确定待调用的 Windows 函数。当前 BSTR 仍由程序退出路径清理。此前偶发的类定义提前退出仍需跟踪。
