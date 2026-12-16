# WMI 属性读取和结果清理

[上一版](JNA_WBEM_ROW_READ.md)能从查询结果对象读到 `IWbemClassObject.Get` 的方法地址。现在同一份 Windows x64 开发程序连续三次在原版 1.21.1 服务端入口成功调用该方法。三次都在随后的 `IntByReference.getValue()` 处退出，尚未启动到能创建世界的阶段。

## 两个六参数调用

`IWbemServices.ExecQuery` 和 `IWbemClassObject.Get` 都经过 JNA 的整数返回路径。原有分派只看参数数量，第二次请求也进入了查询函数。

[构建检查](../scripts/jna-wbem-property.py)核对了原始 Java 调用、参数转换和 Windows SDK 声明。这条原版路径中，查询需要非空的枚举器输出，属性调用的最后一个参数为空。[汇编实现](../native/providers/jna_wbem_property.asm.inc)先区分这两种情况，再检查对象布局、COM 线程、查询结果归属、回读状态和目标方法地址。

## 返回值的生命期

- 分别借用 UTF-16 名称、24 字节的 VARIANT 输出和 4 字节的类型输出。检查字符串终止符及输出空间，调用期间不持有运行库锁。
- Windows 将返回值写入私有缓冲区。成功后写回 Java 侧的原生内存，失败时保留原输出并传回 HRESULT。每条路径都会归还已借用的内存。
- 保存原始 VARIANT 的所有权，在 COM 线程关闭时调用 `VariantClear`，再释放结果对象。当前只支持已验证的零标志、空附加信息指针和空初始 VARIANT。若原版后续显式清理或重复使用结果，还需将该操作接到同一份所有权记录。

## 实际验证

三次无账号运行都进入了 `Main.main`，未使用 JVM 或 GraalVM 回退。日志保留状态、类型和计数，不记录属性内容。

| 观察项 | 每次结果 |
| --- | --- |
| 查询、取回对象、读取属性 | 各成功 1 次 |
| 属性结果 | HRESULT 为 0，VARIANT 和 CIM 类型编号均为 8 |
| 清理 | 归还 3 个借用，清理 1 个返回值，释放 1 个结果对象 |
| 跟踪的原生内存 | 203 次分配、203 次释放 |
| Java 监视器 | 退出时持有 0 个，上一版为 1 个 |
| 类初始化 | 2,661 个成功，2 个失败 |
| 下一个停点 | `enumerateProperties` 字节码位置 325，诊断 134792，退出码 86 |

[汇编测试](../native/probe/jna_wbem_property_probe.asm)使用测试对象和真实的字符串分配及清理函数，覆盖失败返回、指针不匹配、重叠缓冲区和重复清理。三次独立运行均通过。129 项 Rust 测试、422 项[专项测试](../tests/jna_wbem_property.py)和 2,396 项回归测试通过，专项与回归有重叠。
