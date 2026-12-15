# 本机 WMI 查询（v1079）

1.21.1 服务端 `nogui` 的 Windows x64 开发构建完成 6 次无账号运行。每次都通过[上轮](JNA_SERVICES_READ.md)读到的服务接口调用原版查询，取得并释放 1 个结果枚举器。随后 6 次都在准备接收返回数量时触发相同的 Java 方法诊断，退出码为 86。服务端尚未就绪。

## 从原始调用到 Windows

[生成器](../scripts/jna-wbem-query.py)核对了 OSHI 的处理器属性枚举和类名、JNA 的查询拼接及两个 `ExecQuery` 重载。比对本机 Windows SDK 中的函数签名和方法表索引 20。只接入原版在本机服务上使用的 WQL 语句，标志值为 48，上下文为空。

[汇编实现](../native/providers/jna_wbem_query.asm.inc)验证了 6 个实参、所属线程、仍在使用的服务接口、方法地址和两个 BSTR。通过运行时借用 8 字节的可写输出区，调用时使用独立的临时指针。取得枚举器后先登记所有权，再写回 Java 输出参数。退出时先释放枚举器，再释放服务接口。报告仅记录状态和计数。

[Windows 的接口约定](https://learn.microsoft.com/en-us/windows/win32/api/wbemcli/nf-wbemcli-iwbemservices-execquery)允许成功的查询返回空结果集。本轮确认取得了枚举器，尚未验证读取结果行。

## 验证与新停点

- 6 次均由原版进入 `Main`，每次查询的 HRESULT 为 0，原版显式释放 3 个 BSTR，原生内存分配和释放各 65 次。退出时没有未归还的内存借用。
- 链接 1,262 个目标文件，替换 2 个，核对 3,207 处重定位和符号引用。保留 94,413 个原始 Java 方法。124 项 Rust 测试、1,824 项 Python 测试通过。[独立汇编测试](../native/probe/jna_wbem_query_probe.asm)通过 3 次，覆盖内容不匹配、错误指针、Windows 失败返回及重复清理。
- 两次独立解析均定位到 `IntByReference.<init>(int)` 位置 7 调用的 `setValue(int)`。自动翻译器已处理目标的 10 字节原始方法体，6 条字节码指令，两份汇编目标一致。该方法的 `getPointer`、`setInt` 两个调用点尚缺分派代码，未纳入本轮运行。
