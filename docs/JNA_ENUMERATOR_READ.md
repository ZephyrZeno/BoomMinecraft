# WMI 枚举器读取（v1081）

Windows x64 上，1.21.1 服务端的 `nogui` 开发构建完成了 6 次无账号运行。每次都进入原版 `Main`，越过[上轮](JNA_INT_REFERENCE_SET.md)的接口读取停点，读到一次本机查询返回的枚举器方法表和一次 `Next` 地址。随后均在 JNA 调用路径中退出，退出码为 70。尚未调用 Windows 取行，服务端尚未就绪。

## 验证读取路径

[构建工具](../scripts/jna-enumerator-read.py)核对原始类文件中的 `enumerateProperties`、`Next`、5 个参数的构造顺序以及本机 Windows SDK 的 `IEnumWbemClassObjectVtbl` 声明。还核对了最终可执行文件中的 3 个 Java 调用点、汇编读取顺序和方法表偏移。索引 4 对应 x64 下的 32 字节偏移。

[汇编实现](../native/providers/jna_enumerator_read.asm.inc)只遍历[查询](JNA_WBEM_QUERY.md)持有的枚举器，检查线程、COM 状态、查询发布和清理状态。传入地址只用作查找键。命中枚举器地址时返回其方法表，命中指定位置时返回 `Next` 地址。未命中时保留原始查找键，继续检查服务和定位器。

## 测试结果

- 6 次运行都成功读取 11 次非空指针，没有无效或不可用的读取。每次原生内存分配和释放各 67 次，释放 1 个枚举器和 1 个服务接口，退出时没有未归还的内存借用。
- 构建保留 94,414 个原始 Java 方法和 1,264 个目标文件。替换的 2 个目标文件均通过双次汇编一致性检查，核对 3,207 处重定位和符号引用。
- [独立汇编测试](../native/probe/jna_enumerator_read_probe.asm)通过 3 次，覆盖两个枚举器、错误偏移、线程不符、清理中及未发布状态。124 项 Rust 测试和 1,858 项 Python 测试通过，包含 [22 项新增测试](../tests/jna_enumerator_read.py)。

## 下一步

两份原版停点记录都指向 `Function.invoke` 偏移 200 的类常量。偏移 213 处存在已链接的 `Native.invokeInt` 调用。运行时记录到 1 次不支持的整数调用，尚未采集其参数类型。

从字节码看，原版一次请求 1 个对象。`Function$PointerArray` 给数组末尾预留了一个空指针，`IntByReference` 使用独立内存。还需核实实际输出区、取行返回状态、Java 读回和结果对象释放。
