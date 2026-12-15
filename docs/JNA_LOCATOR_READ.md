# WMI 定位器接口读取（v1072）

Windows x64 上的 1.21.1 服务端 `nogui` 开发构建连续运行 6 次，均无需账号。6 次都进入原版 `Main`，越过[上轮的两处接口读取](JNA_INVOKE_POINTER.md)，随后以退出码 70 结束。未验证 WMI 连接成功，服务端未就绪，未创建世界或运行客户端。上轮偶发的 `ClassDefiner.defineClass` 提前退出在本组没有复现，仍需跟踪。

## 接口边界

[绑定生成器](../scripts/jna-locator-read.py)核对原始字节码和 Windows SDK 的 `wbemcli.h`。`IWbemLocator` 的 Java 封装在位置 59 调用 `COMInvoker._invokeNativeObject`。后者在位置 5 读取接口表，在位置 18 读取表中索引为 3 的 [ConnectServer](https://learn.microsoft.com/en-us/windows/win32/api/wbemcli/nf-wbemcli-iwbemlocator-connectserver) 地址。Windows x64 上该表项距表首 24 字节。

现有的 `Pointer._getPointer` 先查询受管原生内存。仅当返回值和任务状态都表示未命中时，才进入[汇编读取逻辑](../native/providers/jna_locator_read.asm.inc)。传入的地址仅用于匹配，实际读取从当前 COM 线程持有的活动定位器出发。只允许读取接口表和这一项方法地址。关闭、忙碌、越界等失败不得改走这条路径。此次没有新增 Java 方法或原生声明。

## 实际执行与回归

- 每次运行读取 1 个接口表和 1 个方法地址，均无拒绝。包含常规内存路径在内，非空指针读取由上轮的 1 次增至 3 次，不可用读取由 1 次降至 0 次。
- 每次各创建和释放 1 个定位器，原生内存各分配和释放 61 次。共完成 30 次 `SysAllocString` 调用，其中 24 次空输入返回空指针，6 个非空 BSTR 均在退出清理时释放。
- 链接的 1,261 个目标文件中替换 3 个，双份汇编结果一致。核对 3,162 处重定位，以及原始调用方到接口读取的 3 个调用点。通过 124 项 Rust 和 1,764 项 Python 测试，包含[绑定检查](../tests/jna_locator_read.py)。
- [独立汇编测试](../native/probe/jna_locator_read_probe.asm)使用两个受控接口，运行 3 次均通过。每次接受 3 个有效请求，拒绝 12 个异常请求，覆盖线程不匹配、无活动对象、地址未对齐、相邻表项、链表异常和空方法地址。

## 下一处停点

6 次退出都记录到 `com.sun.jna.Function.invoke`（UID 223573）字节码位置 200，此处加载 `java/lang/Integer` 类常量。每次 `Native.invokeInt` 都收到 4 个请求，完成 3 个，另 1 个尚未支持。

已将原始字节码中 5 个 `invokeInt` 调用位置（74、114、147、180、213）逐一对应到链接后的可执行文件。位置 213 是位置 200 之后的下一处该类调用，但日志未捕获未支持请求的实际调用位置及参数。下一步先确认该请求的来源，再核对目标、参数和返回对象的释放责任。
