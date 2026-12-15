# WMI 结果对象读取（v1082）

Windows x64 的 1.21.1 服务端开发构建完成 6 次无账号 `nogui` 运行。5 次进入原版 `Main`，从[上轮](JNA_ENUMERATOR_READ.md)接通的枚举器各取回 1 个结果对象。另 1 次在进入 `Main` 之前退出。6 次退出码均为 70，服务端尚未就绪。

## 调用和读回

[构建工具](../scripts/jna-wbem-next.py)核对了原版 `enumerateProperties`、`Next`、JNA 参数转换与读回方法、字节码常量和本机 SDK 声明。原版每次请求 1 个对象。`PointerArray` 多一个引用字段，堆对象内的地址和长度分别位于偏移 16 和 24，普通 `Memory` 的对应偏移是 8 和 16。

[汇编运行时](../native/providers/jna_wbem_next.asm.inc)核对 5 个实参、当前线程、枚举器归属和索引 4 处的方法地址。分别借用 16 字节指针数组和 4 字节返回计数，保留数组末尾的空指针。调用 [Windows Next](https://learn.microsoft.com/en-us/windows/win32/api/wbemcli/nf-wbemcli-ienumwbemclassobject-next) 时使用临时输出区。取得对象后登记其引用，再写回。原版 JNA 从该地址读回同一个指针时计数一次。报告中不记录指针值或查询内容。

5 次实际调用的 HRESULT 均为 0。每次都读回 1 个对象，归还 2 个内存借用。退出时先释放结果对象，再释放枚举器和服务接口。原生内存分配和释放各 67 次。此处仅取得结果对象，尚未读取其中的处理器属性。

## 停点与验证

- 5 次都停在 `WmiQuery.enumerateProperties` 的字节码偏移 212，原始指令为 `new Variant.VARIANT.ByReference`。两次独立解析一致。已核对构造器、父类链和类初始化入口的链接，仍须区分类初始化失败和对象分配失败。
- 另 1 次停在 `MethodHandles.Lookup.ClassDefiner.defineClass` 偏移 57，未执行 WMI 查询。该次原生内存分配和释放各 43 次。
- 保留 94,414 个 Java 方法。链接 1,264 个目标文件，替换的 3 个文件各自两次汇编结果一致，核对了 3,218 处重定位和符号引用。
- [独立汇编测试](../native/probe/jna_wbem_next_probe.asm)通过 3 次，覆盖线程和接口不符、输出区重叠、结束、超时、失败、读回及重复清理。124 项 Rust 测试和 1,879 项 Python 测试通过，其中包含 [21 项新增测试](../tests/jna_wbem_next.py)。
