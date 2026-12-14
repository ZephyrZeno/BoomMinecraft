# Windows 处理器查询与原版重试（v1042）

无账号服务端现在能通过自研汇编运行时完成 Windows 处理器拓扑查询。最终程序的 6 次 `nogui` 运行都进入原版 `Main`，查询成功后均在 `WinNT$GROUP_AFFINITY(Pointer)` 构造器入口停止，退出码为 70。服务器世界、客户端菜单、启动器完整启动流程和游戏内性能仍未验收。

## 实际执行路径

[上一版](PROCESSOR_QUERY.md)在第四次 `Native.invokeInt` 请求时停止。这次使用同一批原始 Java 方法，保留已有的 Windows 版本检查，并为处理器查询接入两个汇编入口。

| 顺序 | 原版调用 | 最终程序每次运行的结果 |
| --- | --- | --- |
| 1 | `Kernel32Util` 在偏移 38 调用 `GetLogicalProcessorInformationEx` | 传入 1 字节缓冲区，Windows 返回失败，长度字段更新为 4,512 |
| 2 | 偏移 49 经 `NativeLibrary$2` 调用 `Native.getLastError()` | 读回当前线程保存的错误码 122，原版跳回偏移 16 |
| 3 | 原版按返回长度分配内存，再次调用查询 | 传入 4,512 字节，系统调用成功，实际返回 4,512 字节 |

[查询入口](../native/providers/jna_processor_query.asm.inc)仅接受已核对的 `kernel32` 模块、函数名、函数地址、调用约定和 `RelationAll` 参数。调用期间独占输出缓冲区和 4 字节长度字段，先检查范围、对齐、重叠和可写性。长度由 [Windows API](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getlogicalprocessorinformationex) 提供，表中数字仅代表本机。

[错误读取入口](../native/providers/jna_last_error.asm.inc)通过 [Windows 线程局部存储](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-tlsgetvalue)读取本线程最近一次失败查询留下的结果。成功查询清除旧值，退出时释放索引。当前只支持已验证的处理器查询路径，缺少已保存的错误时仍会给出明确诊断。

[查询校验工具](../scripts/jna-processor-query-runtime.py)沿用原始 `Native.invokeInt` 绑定。[错误入口校验工具](../scripts/jna-last-error-source.py)核对两个 Windows 包装方法的原始字节码和公共原生声明，并只替换对应的诊断入口。程序中选入 94,240 个 Java 方法，含 JDK 和依赖库。共链接 1,194 个目标文件，替换 3 个，导出项保持不变。

## 验证范围

- 仅接入查询的中间版本共运行 3 次。2 次在查询后停于缺失的 `Native.getLastError()`，另 1 次在进入 `Main` 前停止于方法 47313 的偏移 57，原因尚未确定。最终版本的 6 次运行未重现这次提前退出。
- 最终版本每次分配、释放原生内存各 53 次，退出后存活分配、租约和借用的模块引用均为零。没有读取账号文件，没有用 JVM 运行游戏。
- [原生测试](../tests/jna_invoke_int_native.py)两轮各 85 项通过，覆盖 Windows 返回的变长记录头、错误码隔离、范围冲突、过期地址和释放路径。8 个线程混合执行成功与空间不足的查询。该测试使用独立的 Java 对象测试数据，不计入原版启动次数，也不代表游戏多核加速。
- 147 组共 1,435 项回归测试和 124 项 Rust 编译器测试通过。两次独立的进程记录确认最先停止的构造器为 `GROUP_AFFINITY(Pointer)`。该构造器已从原始字节码生成汇编，两次汇编结果一致，9 项依赖均可解析，尚未链接和执行。
