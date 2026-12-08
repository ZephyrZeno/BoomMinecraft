# 原版 Class 注解字节读取

本轮为 JDK 的 `Class.getRawAnnotations()byte[]` 补充汇编运行时实现。它只返回定义该类的 Classfile 中 `RuntimeVisibleAnnotations` 的原始内容，注解解析仍由原版 Java 代码翻译得到的汇编执行。完整游戏、世界创建、客户端与 Vulkan 整体验证仍未完成。

## 来源和执行语义

[来源生成器](../scripts/class-raw-annotations-source.py)核对锁定的 bootstrap `java/lang/Class` 原始字节、方法身份、描述符及原生标志。该声明为实例原生方法，UID 41438，描述符 `()[B`，没有 Java Code。

固定映像的注解目录逐类关联原始 Classfile、加载器身份和常量池归属。当前覆盖 116048 个类型身份，包括 53660 个原始类、56276 个数组、9 个基本类型或 void，以及 6103 个生成类身份。共提取 2761 个可见注解属性、45653 字节。数组和基本类型没有 Classfile；不能因为它们缺少属性而把尚未验证的普通类也视为没有注解。

[汇编服务](../native/providers/class_raw_annotations.asm.inc)通过已有的 Class 正反索引核对规范 Class 对象，并校验 JCLS 与实际堆单元的身份。属性不存在时返回 NULL；属性存在时每次分配独立的托管 `byte[]`，包括长度为零的属性。返回内容保留原始常量池索引，不解析注解，也不初始化被查询类。

复制发生在现有非移动汇编堆的分配之后，中间没有可能分配或触发 GC 的调用。已有错误和 Context 偏移 16 的 pending Throwable 保持不变；偏移 24 的不透明执行元数据不作为异常判断。分配失败保留现有 OOM 结果。该服务没有永久缓存或新增持久 GC 根。

## 已完成的独立验证

- [来源测试](../tests/class_raw_annotations_source.py)：12 项，包括缺失与空属性的区分、常量池索引保留，以及重复、越界、缺少来源和不完整类型目录的拒绝检查。
- [汇编运行时测试](../tests/class_raw_annotations_native.py)：18 项，使用真实汇编堆与 Class 镜像服务，覆盖全部字节值、独立返回数组、返回值修改隔离、基本类型和数组、错误及 pending Throwable、无效元数据、内存不足与 4 个线程的 64 次独立分配。

这些是受控运行时测试，不代表 Minecraft 完整启动或游戏内多核优化完成。

## 原版入口验证

当前实际图为 592 个对象、312 个元数据所有者。本轮新增两个注解服务对象，仅从原诊断对象中移除已实现的 `boom_m41438` 诊断入口，其他原始字节保持可逆核对；既有 Java Code、类型身份、常量池、根区间和运行时 DLL 均保持不变。

三组实际与规范汇编目标的完整 COFF 一致，其中未变化的诊断候选复用已独立汇编的配对结果，两个服务对象重新汇编。实际链接映像进一步核对了全部三个变化对象、保留的入口对象及被引用的命名重定位闭包；没有宣称所有 592 个对象都重新完成了来源与 COFF 审计。

原版执行路径中的硬件断点直接观测到：查询 `AbstractStyleNameConverter$Black`（类型 51562）时返回一个 28 字节托管 `byte[]`，与锁定 Classfile 的完整属性逐字节相同，Context 错误及 pending Throwable 均为空。调试器只更改调试寄存器，没有修改 Context、Java 数据或游戏代码。

无调试器的原版入口自然退出 86，未超时。System 初始化完成，Main 标记仍为 000；清理标志为 7、原生错误为 0、最终持有监视器为 0，目录句柄与缓冲区租约均已释放。尚无完整帮助输出、世界或客户端启动成功证据。

本次验证的下一阻塞为 `Class.getInterfaces0()Class[]`（UID 41376），诊断行 106565。单独的原生入口观测确认，真实接收者表示 `java/lang/annotation/Retention`（类型 4770）；其原始直接接口为 `java/lang/annotation/Annotation`。最终 Context 的 `Class.reflectionData`（UID 41433、PC 15）是保留的调用路径信息，不能冒充导致诊断的原生方法。后续该接口读取已实现并在原版路径验证，见[直接接口反射](CLASS_INTERFACES.md)。

本地回执位于 `.boom/class-raw-annotations-v816-a`，主要入口为 `source-d/verification.json`、`machine-b/verification.json`、`PE-b/verification.json`、`return-observation-a/verification.json`、`run-a/strict-reports.json` 和 `next-original-with-receiver-a.json`。

## 更新与模组边界

目录属于当前固定映像的来源快照。新增类、定义隐藏类的新模板或变换已有 Classfile 时，启动编译流程必须重新投影目录，并同时更新常量池与加载器身份；不能把新增类型默认填成 NULL。运行时遇到未验证的行会报错。

这里只覆盖类级可见注解的原始字节。方法、字段、参数、类型注解及其他反射原生入口仍按各自的来源和 ABI 单独实现、验证。新实现没有 JVM、GraalVM、OpenGL 或宿主语言的游戏运行时回退。
