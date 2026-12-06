# 私有实例方法引用的汇编后端

当前实际原版入口在 `com/mojang/serialization/MapCodec.xmap` 的 UID222322、PC11、CP79 停止。原始句柄为 `REF_invokeVirtual`，指向同一原始类的私有合成方法 `lambda$xmap$1()String`（UID222341），工厂捕获 `MapCodec` 接收者并返回 `Supplier`。

本阶段实现该类引用的来源规则、生成 Class 与汇编后端。259 处引用已通过来源及受控原生检查，尚未接入新的实际游戏映像。当前已执行基线仍为[构造引用阶段](REFERENCE_CONSTRUCTOR_COHORT.md)的 529 对象映像；完整原版、世界、客户端、Vulkan 和游戏内性能优化仍未完成。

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

依赖选择先补入 87 个不同的原版方法根，再补齐两个原始 SAM 调用者，当前得到 219 个新选原始方法、691 个过程和 38 个 Class 状态；新增原始过程已通过完整 COFF 对照。19 个运行时模块及 36 个消费者对象也已通过双次汇编比对。113 张自研 SAM 表按全部 5,838 个派生候选重新核验，来源字节与实际旧对象一致，因此保留原对象；新增 259 个 SAM 由原版表覆盖，不把空的表增量记为新编译对象。完整链接和真实入口执行仍待完成。

新增依赖中，原始 `jdk/jfr/internal/JVM.shouldRotateDisk()Z` 由 `invokevirtual` 调用，但尚无汇编 native 实现。诊断规则现同时接受有原始 Class／Code／CP 证明的静态或实例 native 调用：静态分支保持原规则，实例分支核验实际 opcode182、非静态 native 声明及不存在 Java Code。三个来源检查组和十项拒绝检查通过，仍保留明确停止诊断，不补返回值、实现体或可捕获异常。另有 36 处新引导协议和 115 个尚未接入的方法保留来源限定的诊断。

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
