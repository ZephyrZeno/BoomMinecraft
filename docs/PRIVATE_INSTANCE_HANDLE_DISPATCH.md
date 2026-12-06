# 私有实例方法引用的汇编后端

进入本阶段前，实际原版入口在 `com/mojang/serialization/MapCodec.xmap` 的 UID222322、PC11、CP79 停止。原始句柄为 `REF_invokeVirtual`，指向同一原始类的私有合成方法 `lambda$xmap$1()String`（UID222341），工厂捕获 `MapCodec` 接收者并返回 `Supplier`。

259 处引用已接入 534 对象映像并执行原版入口，实际观察到 MapCodec 工厂正常返回，接收者捕获正确。本阶段首次停止前进至原版 `yv.b` 的 CP156，接口分派进入尚未接入的 `yx.a(Function, Function)` 默认方法。后续[默认方法接入验证](INTERFACE_DEFAULT_JAVA_CODE.md)已越过该位置。完整原版、世界、客户端、Vulkan 和游戏内性能优化仍未完成。

## 方法选择与来源边界

对于已解析的私有成员，`invokevirtual` 选择该成员，不搜索接收者的覆盖方法，依据为 [JVMS 5.4.6](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-5.html#jvms-5.4.6)。这里使用独立的私有规则，保留原始 REF5 和 opcode182，不将其改写成历史 REF7，也不放宽公开 REF5/9 或私有接口规则。

- 核对原始 Class、Code、CP、标准 metafactory 及实际 MethodType／MethodHandle 常量类型。
- 要求目标为原始 lookup 宿主自己声明的私有、具体、非静态 Java 方法，拒绝构造函数、native、abstract、CallerSensitive 和签名多态目标。
- 保留原始加载器、模块和隐藏 nestmate 的宿主身份，不由类名推断 nest，不编造 `NestHost` 属性。
- 为共享 CP 保留每个原始方法、Code 摘要和 PC；每个调用者都需要实际已选的正常入口或原始类初始化体。
- 目标调用必须具有已选的正常 Java 方法入口和方法体来源，保持监视器、追踪与异常封装，不直接跳到未限定的声明方法体，不额外初始化目标宿主。

当前参数边界为引用捕获和引用 SAM 参数；返回值支持原始引用、精确基本类型或丢弃后返回 void，不提供装箱或基本类型参数适配。剩余 51 处私有引用保留诊断：48 处涉及基本类型参数，2 处跨原始宿主，1 处需要装箱。该边界是当前编译组件的实际覆盖范围，不是完整游戏的验收标准。

## 实现与验证

259 处引用生成 259 个 Class、777 个方法和 374 个引用捕获字段，包含 9 组共享 CP。独立读取生成字节码，核对字段、三方法声明、实际捕获顺序、转换、私有调用和返回指令；全部 Class 字节与原有通用 Class 写出器结果一致。来源检查通过 22 项拒绝用例，包括错误原始 Code、权限、加载器、句柄种类、宿主、根前缀、字段偏移和调用指令。

接入资格另外核对 271 个原始调用位置和 317 个原始 Class，当前没有新增原始数组类型。正常入口检查拒绝未选目标、错误 Code、只提供声明体、缺少正常入口或方法体来源，以及绕过调用封装等八种情况。

汇编从实际 SAM 指令逐步降低。独立操作数栈为 16 个单元，位于 480 字节栈帧的偏移 352 起；参数区、转换临时值、追踪和异常清理区不与其重叠。所有接受 Context32 的调用检查错误和待处理异常，清理保留第一处完整现场。整数和布尔返回位按既有值 ABI 规范化。当前仍沿用静止期堆收集边界，不据此声称支持活动帧中的自动或并发收集。

完整代码和失败根对象通过实际／规范 COFF 比较；259 个失败根及别名已核验为 2,072 字节真实零初始化存储。26,847 个受控原生用例执行全部当前编译对象，检查工厂身份、引用字段、参数顺序、空值、返回位、已有异常、帮助函数失败与清理二次异常。这些用例的 Java 目标、堆、类型与追踪服务是明确的汇编对照，不证明原版业务 SAM、真实 GC 或游戏启动成功。

开发 JDK 对照直接加载实际生成的 MapCodec Class，通过原始宿主 lookup 定义隐藏 nestmate，执行原始私有方法并比较五个真实 MapCodec 接收者的字符串结果、引用捕获与新对象身份，另检查结构和空接收者，共七例。该 JVM 仅用于独立对照，不接入交付游戏运行时，也不替代汇编实际原版执行证据。

依赖选择先补入 87 个不同的原版方法根，再补齐两个原始 SAM 调用者，当前得到 219 个新选原始方法、691 个过程和 38 个 Class 状态；新增原始过程已通过完整 COFF 对照。19 个运行时模块及 38 个最终消费者对象也已通过双次汇编比对。113 张自研 SAM 表按全部 5,838 个派生候选重新核验，来源字节与实际旧对象一致，因此保留原对象；新增 259 个 SAM 由原版表覆盖，不把空的表增量记为新编译对象。

新增依赖中，原始 `jdk/jfr/internal/JVM.shouldRotateDisk()Z` 由 `invokevirtual` 调用，但尚无汇编 native 实现。诊断规则现同时接受有原始 Class／Code／CP 证明的静态或实例 native 调用：静态分支保持原规则，实例分支核验实际 opcode182、非静态 native 声明及不存在 Java Code。三个来源检查组和十项拒绝检查通过，仍保留明确停止诊断，不补返回值、实现体或可捕获异常。另有 36 处新引导协议和 115 个尚未接入的方法保留来源限定的诊断。

## 实际映像与原版入口

新映像保留 469 个旧对象，替换 60 个并新增五个，共 534 个对象、252 个元数据所有者。65 个变更对象及三个保留依赖完成 COFF 到 PE 的代码、数据、重定位、初始 BSS 和栈展开核对；其他对象通过实际引用和命名重定位闭包核验，不声称所有 534 个对象均重新逐字物化。变更中包含 64 对完整实际／规范 COFF 和一个只读常量池对象。

根区间由 84 个增至 85 个，普通根由 34,021 增至 34,112 单元。选定 provider 根目录包含 75 个区间、53,912 单元，新失败根为 259 个；旧根和 UFST 索引保持不变，53 个新静态引用字段及 15 个标量字段已核对原始 Field64、实际存储与根注册。原版可见帧记录增至 90,377 条，新增 777 个生成方法的 StackWalker 元数据单独计数。

无需账号的原版入口自然退出，退出码 86，没有超时。System123 完成，Main 初始化／调用／返回标记为 `1/1/0`，清理标志为 7，native 错误与持有监视器数均为零。UFST、根目录、信号、资源、引用等待和原生内存报告通过严格检查。该入口仍是开发用原版服务器帮助路径，不代表完整服务器、世界或客户端启动。

只读硬件断点观察到 MapCodec CP79 工厂 UID547806 正常返回生成类型 115705；对象有一个 8 字节引用字段，字段值等于原始接收者，接收者的实际类型 26744 具有原始 MapCodec 祖先。Context 错误与待处理异常均为零。观察仅改变所属进程的调试寄存器，没有修改 Java、Context 或代码；它不证明原始 `lambda$xmap$1` 的业务 SAM 已执行。

首个真实停止为 `yv.b(Ljava/util/function/Supplier;)Lyx;`，UID530365、PC14、CP156、opcode185。接口调用对应原始表 107865，目标为 `yx.a(Ljava/util/function/Function;Ljava/util/function/Function;)Lyx;`（类 53610、UID530569）。该表的 53 行都在实际 PE 中核对到目标的明确停止函数。原始方法 Code SHA256 为 `3f107d53dd29f71f63dffd4b9f8cf2eb0499ba5afdac45876d2e7d8b04894e23`；缓存汇编已生成、操作数已验证且无诊断，但当前方法选择尚未纳入它。下一步接入该真实默认方法及依赖。最终清理 Context 的 UID175260、PC130 继续与首个停止分别记录。

可执行文件大小为 843,003,392 字节，SHA256 为 `68a95615e55da9a63fdcbff394713603ed651d755db95dfaecbd4eedb2815698`。实际回执位于本地忽略目录 `.boom/private-instance-cohort-v781-a/`：`image-a/verification.json`、`PE-a/verification.json`、`run-a/execution.json`、`run-a/strict-reports.json`、`factory-observation-a/verification.json`、`frontier-a/verification.json`、`next-source-stop-a.json`、`next-unselected-details-b.json` 和 `context-current/verification.json`。

类身份、加载器、成员、Class／Code 或命名空间变化后，必须重做来源和调用资格检查；后续模组变换不能复用旧资格。启动器仍仅面向玩家提供启动操作，生成和编译属于自动启动流程。

相关文件：

- [原始私有 REF5 及全部调用来源](../scripts/normal-lambda-private-instance-cohort-source.py)
- [独立 Class 语义、原始镜像与运行时元数据](../scripts/normal-lambda-private-instance-cohort-runtime-source.py)
- [实际调用指令到汇编与正常入口资格](../scripts/normal-lambda-private-instance-cohort-assembly.py)
- [全部来源和拒绝检查](../tests/normal_lambda_private_instance_cohort_source.py)
- [完整编译对象的受控原生检查](../tests/normal_lambda_private_instance_cohort_native.py)
- [原始正常入口资格拒绝检查](../tests/normal_lambda_private_instance_cohort_assembly.py)
- [生成 Class 的开发 JDK 对照](../tests/normal_lambda_private_instance_cohort_jdk.py)
- [原始静态及实例 native 停止诊断](../scripts/original-native-call-declaration-diagnostic-source.py)
- [native 调用来源与拒绝检查](../tests/original_native_declaration_call_diagnostic_source.py)

本地回执位于忽略目录 `.boom/private-instance-cohort-v781-a/`：`discovery-b.json`、`source-a/records-only.json`、`source-a/verification.json`、`source-tests-a/verification.json`、`code-machine-a/verification.json`、`native-tests-a/verification.json`、`original-code-c/verification.json`、`original-code-machine-b/verification.json`、`source-qualified-b/verification.json`、`binding-tests-a/verification.json`、`jdk-reference-b/verification.json`、`runtime-machine-a/verification.json`、`consumers-machine-preflight-a/verification.json`、`source-owned-table-tests-a/verification.json`、`source-owned-epoch-a/verification.json`、`native-declaration-tests-c/verification.json` 和 `pending-available-tests-a/verification.json`。
