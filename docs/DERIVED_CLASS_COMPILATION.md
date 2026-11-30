# 捕获 Classfile 到 Context32 汇编

`compiler::derived_emit::emit` 把锁定的派生 Classfile 交给现有自研符号验证器和
numeric 汇编后端。它使用显式的稀疏类型与成员绑定，不重新排序原版 Catalog，
不把缺失的 Java 或 native 实现替换成成功桩。

来源入口与编号账本见 [DERIVED_CLASS_SOURCE.md](DERIVED_CLASS_SOURCE.md)。
实际定义协议见 [HIDDEN_CLASS_DEFINITION.md](HIDDEN_CLASS_DEFINITION.md)。

## 已验证的真实输入

原版运行路径生成的 `java/lang/invoke/LambdaForm$MH` 为 825 字节。
其 `invoke` 有 25 字节 Code、15 条原始指令，`<clinit>` 有 12 字节 Code、5 条指令。
编译器已为八个独立定义发射 16 个方法，保留每条原始 PC 与引用映射。
八个 TypeID 为 111815–111822；方法 UID 为 536447–536462。
这些编号来自当前镜像的显式追加预留，不是其他镜像的固定编号规则。

每份 Code 使用自己的 Class、静态字段和初始化描述符。自身 Class 常量通过规范
JCLS 镜像提供者加载；原始 `MethodHandles.classData` 继续调用已提供的 Java 方法。
`invokeBasic` 常量池调用使用明确的 mode2 Site64 和现有汇编前端，
不会直接调用原始 Code0 声明。

Context32 初始化调用沿用原批量编译器的 ABI 适配规则。`<clinit>` 的初始化描述符
调用其方法体入口；普通静态方法入口仍先确保自身类已初始化。
最终字段只能由所属初始化器写入。类型、成员、来源、字段偏移或加载器域不匹配会拒绝发射。

## 成员元数据

`scripts/derived-class-members-source.py` 从原始 Classfile 的声明顺序、签名和属性产生
NMTH 方法行、MHRM 类及成员区间、方法事实和 MHCT 可调用行。
原目录与旧数组编号保留；稀疏区间的空洞明确不可用。
`<clinit>` 不加入普通反射方法及可调用目录。

运行时目录必须同步更新完整维度。类型数、字段数、UTF-16 名字长度、页数以及方法容量
分别有守卫；扩大一个表不代表其他消费者已经兼容。新增类型的密集索引必须追加对应记录，
不能只改表头或放宽校验。

## 验证边界

来源入口 14 项 Rust 测试、发射器 8 项 Rust 测试和成员来源工具 15 项测试通过。
八份实际汇编已由冻结的编译工具重放并逐字节比较；代码单元和三个成员数据单元
分别通过两次独立 ML64 及完整 COFF 比较，包含符号、重定位和展开信息。

隐藏类内核另有 21 组、39 次原生请求验证，覆盖独立身份、初始化顺序、并发和实际回收。
其中初始化回调是受控夹具；真实 Java 初始化是否完成由整镜像执行单独报告。
上述测试不代表完整 Minecraft、任意运行中 Classfile、弱类卸载或玩家启动流程已经完成。
启动器仍须在最终启动流程中自动完成输入准备、翻译、构建及启动，不向玩家提供编译按钮。
