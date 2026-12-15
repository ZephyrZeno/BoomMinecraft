# JNA 原生指针读取（v1065）

6 次独立的 1.21.1 服务端无账号 `nogui` 测试都进入原版 `Main`，越过[上轮的原生读取请求](JNA_POINTER_GET_VALUE.md)，随后在初始化 `OleAuto` 时退出，退出码均为 70。服务端未就绪，未创建世界，尚未验证客户端启动。

## 已执行的路径

[构建检查](../scripts/jna-pointer-load.py)核对了原始 JNA 调用链。由字节码翻译的 `Memory.getPointer` 负责边界与引用检查，`Pointer.getPointer` 计算偏移，`Native.getPointer` 处理空值和对象构造。[汇编实现](../native/providers/jna_pointer_load.asm.inc)只接管 `Native._getPointer(long)`（方法 223842）。它通过原生内存服务在锁内检查并读取 8 字节，保留全部位，不跟随读出的地址。报告只记录计数。

每次运行都创建并释放了 1 个本地 WMI 定位器，读回 1 个非空指针，未发生读取拒绝。每次原生内存分配和释放各 59 次，退出后无未归还的借用。尚未完成 WMI 连接或查询。

## 下一处停止

- 外层记录位于 `IWbemLocator.ConnectServer` 的字节码位置 0，正在读取 `OleAuto.INSTANCE`。尚未执行位置 4 的 `SysAllocString`。
- 另做了 5 次诊断启动，4 次与上述结果一致。两次捕获到完全相同的 12,219 字节代理类，两次定位到类匹配阶段的停止。另 1 次在进入 `Main` 前停于 `ClassDefiner.defineClass` 位置 57，仍有间歇性提前退出问题。
- 代理 `jdk/proxy2/$Proxy20` 实现 `OleAuto`。自研后端已将全部 36 个方法编译为目标文件，核对了 1,538 条字节码指令、101 条异常处理记录和两次独立汇编的代码、符号及重定位。该代理尚未链接到启动程序。还需接入类和字符串数据，并处理 `invoke` 和 `getMessage` 的 18 和 29 个候选分派目标。候选数不能用来推算剩余启动步骤。

## 验证范围

开发程序选入 94,406 个 Java 方法，包含 JDK 和依赖库。本次新增 1 个原生实现，替换 2 个目标文件，新增 1 个，共链接 1,242 个。核对了 1,707 处重定位及最终 EXE 中的指针读取调用。链接器提示入口已导出，实际入口与 `boom_process_entry` 一致。

[汇编测试](../native/probe/jna_pointer_load_probe.asm)覆盖非对齐读取、最高位保留、越界、已释放内存和待处理异常等情况。124 项 Rust 测试和 1,719 项 Python 测试通过，包含[指针绑定检查](../tests/jna_pointer_load.py)。本轮未测游戏内多核、GPU 或内存性能。
