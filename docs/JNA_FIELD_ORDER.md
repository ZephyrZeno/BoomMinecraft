# JNA 字段顺序注解代理（v1011）

Windows x64 上的 Minecraft Java 版 1.21.1 汇编服务端已能定义并初始化 `Structure.FieldOrder` 的代理。最终版本的六次独立运行都进入原版主方法，在调用 JNA 的 `Native.malloc(long)` 时以诊断码 86 退出。尚未达到服务端就绪条件，未创建世界。

## 如何接入代理

[上版](JNA_NATIVE_MAPPED_TYPES.md)从两次原版运行中取得相同的 `jdk.proxy2.$Proxy17` 类文件。本次将其 8 个方法接入汇编程序。代理类文件共 2,811 字节，包含 334 字节方法体、17 条异常处理记录和 5 个静态字段。代理的类型编号为 116640，方法编号为 550154 至 550161。

[归档生成器](../scripts/named-annotation-archive-source.py)从锁定的 JNA 5.14.0 JAR 读取 535 字节的 `Structure$FieldOrder.class`，沿用应用类加载器和原有保护域。按类编号插入新记录后，分别更新类定义索引与字节匹配索引，保留原有条目的字节和来源。原版执行定义流程时才改变加载状态。最终程序核对了 1,053 条应用归档记录和 1,109 条类定义记录。

[运行时数据生成器](../scripts/named-retained-runtime-source.py)按各自布局读取已有类的字段，再追加新代理。原有的 109 个隐藏类模板和 872 个槽位保持不变。最终链接 1,126 个目标文件，其中 98 个为本次新增或更新。原版方法选择集仍为 93,786 个，这个数字不能推算启动完成度。

## 三版程序分别验证了什么

| 版本 | 普通运行次数 | 观测结果 |
| --- | ---: | --- |
| A | 4 | 全部在进入主方法前退出。方法 549749 的字节码偏移 16 处遇到错误 20，涉及 `linkToStatic`。 |
| B | 1 | 代理完成初始化，随后 `Structure.getFieldOrder()` 调用 `FieldOrder.value()` 时发生 `IncompatibleClassChangeError`。退出码 70，清理标志 0，原生错误 170。 |
| C | 6 | 18 个代理均已初始化。原版主方法阶段均为 `[1,1,0]`，首条诊断均为 134724，退出码 86。清理标志均为 7，原生错误均为 0。 |

A 版扩大了类型表，但两张静态方法句柄签名表仍使用旧类型容量。[签名表修复](../scripts/named-static-signature-rebase.py)重新生成返回长整数和返回引用的两组记录，每组 8 条，并核对原有签名。

B 版的独立诊断把异常定位到 `Structure.getFieldOrder()` 偏移 36 的常量池项 161。主分派目标文件只覆盖了相关的 11 张表中的 10 张。[分派表检查器](../scripts/named-dispatch-owners.py)按实际定义符号的 COFF 文件查找其余表。第 43441 号表由 JNA 布局代码持有，原先没有接收者。C 版加入一条从类型 116640 到方法 550158 的记录，并从 EXE 回读调用指令、表地址和 `value()` 的可执行入口。

## 下一处缺失的原生方法

六份普通运行记录均保留了诊断 134724。独立诊断进程记录的返回地址位于 `com.sun.jna.Memory.malloc`（方法 223697）。从 EXE 回读该地址前的直接调用，目标为方法 223858。原始类文件在偏移 1 处通过 `invokestatic` 调用常量池第 111 项，两者都指向 `com.sun.jna.Native.malloc(J)J`。

该方法带有 `native` 标志，类文件没有 `Code` 属性。后续需要实现汇编内存分配服务，验证分配失败、地址有效性与配套释放路径。最终传播到外层的错误上下文不能单独确定内存分配调用点。

## 验证范围

117 组离线测试共 1,036 项通过，包括[归档来源](../tests/named_annotation_archive_source.py)、[已有字段布局](../tests/named_retained_runtime_source.py)、[签名表更新](../tests/named_static_signature_rebase.py)和[分派表归属与字节校验](../tests/named_dispatch_owners.py)。普通运行均使用隔离目录、单个 `nogui` 参数和自研汇编程序，没有读取账号信息或回退到 JVM。独立诊断进程未计入普通运行次数。

本次没有复现此前偶发的 `ClassDefiner.defineClass` 主方法前退出，仍需跟踪。客户端、启动器完整流程、世界创建、汇编 Vulkan 渲染及游戏内多核和内存优化均未完成整体验证。
