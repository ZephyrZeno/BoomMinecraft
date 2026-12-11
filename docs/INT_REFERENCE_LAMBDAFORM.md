# int 返回引用组合 LambdaForm：汇编翻译与执行边界

## 当前结论

原版实际生成的 `invoke(Object,Object)I` 已通过自研 Java 字节码后端翻译为 x86-64 汇编；Object 中间结果、真实 int 返回值、原始 ClassData 初始化以及异常传播均保留。8 个独立预约槽完成 actual/canonical 两次翻译和完整 COFF 配对核对。

**完整原版启动仍未完成。** 下面保留 v897 翻译阶段的输入与边界；v898 已完成整图闭包、链接、PE 验证及原版入口复跑。实际定义并初始化的是 Class 116196，不将 8 个预约槽全部记作定义成功，也不据此声称已启动游戏。

## 机制与范围

`scripts/derived-reference-lambdaform-int-source.py` 从完整原始指令流推导类型和表达式：

- 入口为静态、直线、Object 参数、精确 Java `I` 结果；Object 字段来自原始 final holder。
- 每个 invokeBasic CP 单独保留描述符及所有原始 PC；允许 Object 或精确 I 结果，不把 Z/B/C/S 当作 I 声明。
- 跟踪 aload/astore、iload/istore、cast、dup、字段和调用的类型流；整数覆盖引用局部变量后，该局部变量退出 GC 引用映射。
- 保留有序调用表达式与 Object 中间值，最终使用真实调用结果执行 ireturn；没有返回固定值、删除调用或把 int 包装成伪 Object。
- 所有原始 Code 仍由 Rust 编译工具验证和翻译；游戏执行使用生成的汇编。没有新增 Rust/JVM 游戏运行时或 JVM 回退。

未知指令、数组、分支、处理器或其他原语签名仍须独立限定；不宣称这一规则已经覆盖任意 Java。

`scripts/derived-reference-lambdaform-int-support-source.py` 将每份调用签名接入现有汇编服务；真正的 int 结果不是 GC oop。准备器核对当前完整 BSPC 源码及类型表：I 的 canonical ID 为 109940、sort 为 6，Object 为 4591、sort 为 1。不是从返回指令或阶段数字猜测类型。

## 自动准备与集成顺序

1. `scripts/generated-reference-int-prepare.py` 读取当前已验证的实际构建、PE、命名空间、对象清单及下一请求。
2. 从该请求已 hash 固定的来源中选择唯一完整观察；核对观察证明、父映像、Classfile、原始参数及全部原始字段均未改变。保留 kind-store 后捕获范围，不把失败后的 Context 改称为干净 native 入口。
3. 按当前命名空间推导容量，保留全部既有隐藏、普通、具名身份和根；复核当前编译器的 447 个 Rust/native 输入。
4. 无窗口运行自研分析器与字节码发射器，逐原始 Code/CP/PC 校验结果，独立配对汇编。
5. `scripts/derived-reference-lambdaform-int-runtime-source.py` 通过共同元数据生产器重建既有表并追加新身份，保留旧汇编过程。后续仍须完成所有耦合表、实际链接和执行验证。

玩家启动器仍只负责启动；上述是构建侧 API，不增加玩家可见的编译或测试按钮。最终启动编排尚待完成。

## 本次真实输入

- Classfile：893 字节，SHA256 `ee5f2c221e1fc9154c5e8a1c877fa2fc3fcce86d823e7d87ee1d927c24538848`。
- 入口 Code：35 字节；初始化 Code：12 字节，保留 `_D_0:LambdaForm`。
- 原始数据流：读取 Species_LL.argL1；CP22 调用 `(Object)Object`；读取 argL0；CP28 调用 `(Object)I`；ireturn。
- 原始定义标志 10、initialize 1、bootstrap lookup、ClassData type 4925；捕获于已验证的 HCD kind20 写入之后。
- 当前实际容量为 116196 types / 549222 methods / 196638 fields；候选由此追加 8 / 16 / 8，保留全部 14 个具名代理及既有 55 模板、440 槽。候选为 56 模板、448 槽，并非已经定义了 8 个新 Class。

## 验证与复跑

| 验证 | 范围 |
| --- | --- |
| 准备器 | 23 项容量/对象/PE 结构检查；10 项观察绑定拒绝检查 |
| 原始类型流 | 30 项拒绝；2 种合法 int 局部变量流；2 份旧 Object/void 输入回归；完整预约重放相等 |
| 支持绑定 | 19 项拒绝；完整支持与 Context 生产器重放相等；逐 CP、返回类型及引用映射检查 |
| 受控汇编执行 | 552 项；8 槽、normal/body、真实 32 位 int 截断、负值和边界值、Object 中间身份、逐调用失败、pending-only、初始化与首错保留 |

受控 peers 是测试服务，不是原版 MethodHandle、受管堆或 GC；这些数字不是游戏、多核性能或图形测试结果。Rust 后端与汇编运行时源码未因本次规则而修改，复用的是经当前源码门控的编译器。

正式测试入口位于 `tests/derived_reference_lambdaform_int_{source,support_source,native}.py` 和 `tests/generated_reference_int_prepare.py`。它们接受 hash 固定的本地输入和新的 `.boom` 输出目录；本机通过既有无窗口运行器执行，日志和进程回执位于 `.boom/int-reference-result-v897-a/`。生成物、临时 Python 和 PowerShell 文件不提交 Git。

v897 的候选整图接入步骤已在下面的 v898 验证中完成。后续继续保留原始 MethodHandle 调用，不以测试输出冒充启动成功。完整原版、客户端、世界、汇编 Vulkan 游戏渲染、多核性能与完整玩家启动流程均未完成。

## 整图与真实入口（v898）

- 871 个链接对象；68 个变更对象为 2 个新增、66 个替换，全部完成当前 PE 的完整 COFF 字节、符号及重定位物化。未声称重新物化全部保留对象。
- 当前命名空间 116204 types / 549238 methods / 196646 fields / 110318 runtime rows；56 模板、448 槽，保留全部 14 个具名代理及旧隐藏身份。
- 实际根范围：122 总 span、112 selected span、55217 selected cell；普通静态根 73147、Class/module/loader cell 116335；新增 ClassData/failure cell 16，文件初始 BSS 均为零。
- 原始返回类型不同的 16 份 MHSI 请求在 PE 中逐项核对，其中 8 份请求返回真正的 I；没有将它们改称完整 BSGN。
- 真实原版入口完整解码并核对 14 个代理；保留旧线程、堆/GC、监视器、资源及清理协议检查。System 111 / Main 000，进程自然退出 70、cleanup 7、native error 0。
- 独立首错观察在同一进程中确认 Class 116196 的 HCD 状态 4、Class 初始化状态 2、真实 mirror 与 ClassData 非空、failure 为零，其余 7 槽未使用。另一份新请求捕获保留其自身进程的 Class 状态，不将独立进程拼接成一条执行轨迹，也不推断特定非初始化方法已经完整执行。
- 声明驱动的 `scripts/hidden-reference-integration-source.py` 同时核对当前父图、追加声明、原始 CP/调用点、精确返回类型、根增量和原始参数向量。32 项纯结构/报文检查通过；它是构建工具，不是游戏运行时或游戏性能测试。

下一份实际捕获为 `java/lang/invoke/LambdaForm$DMH`，Classfile 941 字节，SHA256 `c023ff611dab16ccd8d0efb805957f0eeba5a6d1315c4ad690cce5f024926ef4`。入口 `invokeSpecial(Object,Object,Object,int)V` 保留 `DirectMethodHandle.internalMemberName`、带 I 参数和末尾 MemberName 的 `MethodHandle.linkToSpecial(Object,Object,int,MemberName)V`；不是 int 返回的 MH 组合，应按已有 DMH/special 域核对。

该输入与全部 56 份既有模板逐字节不同，不是槽耗尽证据。捕获仍是已验证 HCD kind20 store 之后的原始参数，不将其改称干净入口；本阶段未预约、翻译或链接这份后续输入，也不把单一 MH 限定规则的拒绝当作整个编译器缺少 special 支持。

生成物继续位于忽略目录 `.boom/int-reference-result-integration-v898-a/`。仅对本轮 hash 完全相同的汇编输入进行硬链接去重，41 个路径及全部内容哈希保留，观察到约 0.528 GiB 空间回收；独立 actual/canonical 对象、源代码、原版输入和世界未删除。这不属于游戏内存或性能优化。
