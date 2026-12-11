# void 引用组合 LambdaForm：翻译与真实启动边界

## 当前状态（v894）：当前容量准备器与下一具名代理

已接入从当前已验证状态推导身份容量的构建侧准备工具；紧凑对象所有权视图不再复制庞大导出清单，也不为只读 COFF 杜撰汇编文件。23 项结构回归通过。工具只准备编译输入，不定义 Class、不安装执行图，也不作为玩家的编译按钮。接口与限制见 [引用组合自动准备](REFERENCE_VOID_INTAKE.md)。

### 本次翻译与映像验证

原始输入为 969 字节，SHA256 `5db9c625c71719ee1472ed998c807403ce38e932ad5740d2e1e04ec64eee830d`。保留 56 字节的 `invoke(Object,Object,Object)V`、12 字节的初始化方法和三次调用的完整引用数据流。沿用既有泛化规则，没有新增固定 PC/opcode 特判或修改 Rust 后端。其来源是 v892 的 post-kind-store 捕获，不改称为干净入口捕获。

源码 36 项、支持绑定 27 项拒绝用例及受控汇编执行 536 项通过。受控 peers 不是真实 MethodHandle、堆、GC 或整游戏性能证据。当前编译器仍与全部 447 项 Rust/native 输入一致，沿用已修复字段偏移域的汇编运行时。

实际映像为 **843 个对象、55 份隐藏模板和 440 个槽**。68 个变更组件（新增 2、替换 66）完成全量 COFF/PE 字节、重定位和命名目标闭包核对；16 个新原始 MHSI 请求从实际 thunk 地址解析，保留 8 个 void 结果，不将其记作完整 BSGN。两个只读单字节损坏视图被拒绝，实际 EXE 和对象未修改。程序集、编译及测试均无窗口运行。

### 实际运行没有被夸大

原版入口仍为 System `111`、Main `000`，自然退出 70、清理标志 7、native error 0。现有 12 个具名代理均已提交并初始化。

一次首错观察的 Context 为 **kind 20 / PC122 / UID50646**，位于 `boom_class_bytes_match`。在**该同一进程**同时读取的新隐藏类槽 `116186..116193` 均未使用：HCD 状态、Class 初始化状态、镜像和 ClassData 均为零。这次运行先遇到了具名代理分支；不把新隐藏类的映像接入或其他进程的初始化状态拼接成它已被本次启动使用。

### 下一份原始请求

独立的干净 native 调用捕获取得 `jdk/proxy2/$Proxy12` 的完整 7 项参数、原始字节、实际加载器及模块。Classfile 为 2,814 字节，SHA256 `06a9bf731e7dffc558ce5ee3115a4fe30fc7e5b80256108b66183476484e38a3`；父类为原始 `java/lang/reflect/Proxy`，接口为 `org/apache/logging/log4j/core/config/plugins/PluginElement`，含 5 个字段、8 个方法、334 字节 Code。

加载器为实际非空的应用域 2，模块为实际已发布的 `jdk.proxy2`（ID66），包目录与请求吻合，原始 ProtectionDomain 为 NULL。既有通用具名请求限定器已核对当前构建、PE、12 个旧具名类和这些参数；未把 NULL-PD 请求改写成其他定义策略。

当前具名来源库中没有该类，原始调用者 `Proxy$ProxyBuilder.defineProxyClass` 已有 Code；这是生成类接入缺口，不是调用者方法体缺失。该代理**尚未编译、定义或接入**。干净请求与首错观察来自独立进程，分别保留，不宣称同一执行时间线。

本机回执在 `.boom/void-reference-orders-v893-a/` 与 `.boom/void-reference-orders-integration-v894-a/`。生成物和临时 Python/PowerShell 保持 Git 忽略；新增正式准备器及其长期回归测试进入版本管理。完整原版、客户端、世界、汇编 Vulkan 渲染、多核性能及玩家启动流程均未完成；没有 JVM/GraalVM 回退、桌面操作或账号测试。

此前的运行时修复见 [字段偏移记录（v892）](UNSAFE_FIELD_OFFSETS.md)。以下保留此前阶段的实际验证范围。

## 阶段记录（v890）

969 字节的三字段组合已保留原始 Code，通过自研后端翻译并接入实际汇编映像；SHA256 为 `bbd3480cb14ea223e6984e2274803f62a738a3c30f26a8934e3a8d090205d6e3`。入口 `invoke(Object,Object,Object)V` 为 56 字节，初始化为 12 字节，读取 `Species_LLL.argL2/argL1/argL0`。CP22 在 PC15、PC32 各调用一次，void CP31 在 PC52 调用；没有为这一序列新增固定 PC/opcode 翻译规则或修改 Rust 后端。

### 重复 CP 与中间结果验证

受控汇编记录器改为有界的逐次调用记录，不再只保存某个 CP 的最后一次参数。同一 CP 的两次调用分别保存接收者、参数向量、调用者、签名、模式及原始 CP；每次返回独立中间引用。期望值由完整原始指令流独立回放，检查别名、空引用、参数交换、每次调用的首错传播、ClassData 初始化及 void 的非零 RAX 被忽略。

源码 **36 项**、支持绑定 **27 项**拒绝用例通过；新三调用输入 **536 项**、旧两种参数顺序各 **472 项**受控汇编执行通过，共 **1,480 项**。这些 peers 不是原始 MethodHandle、托管堆、GC 或整游戏性能证据。

### 实际映像与同进程初始化

实际映像为 **841 个对象、54 份模板、432 个槽**。68 个变更组件（新增 2、替换 66）完成全量 COFF/PE 字节、重定位及命名目标闭包核对；16 个新原始 MHSI 请求含 8 个 void 结果，从实际 thunk 地址解析验证，不将其记作完整 BSGN。两个只读单字节损坏视图被验证器拒绝，实际 EXE 和对象未修改。编译器仍与全部 **447 项**当前输入一致。

一次原版入口运行在首个运行时错误处，同时读取了本阶段 8 个新槽：Class `116178` 的 HCD committed=4、初始化状态=2，镜像与 ClassData 均非零，失败根为零；其余 7 个新槽未使用。这证明该次运行使用并初始化了新类，**不凭这些状态推断其 56 字节入口体完整执行成功**。现有 12 个具名代理仍全部提交并初始化。

### 下一个实际阻塞：字段偏移域

首个运行时错误为 **kind 7 / PC33 / UID549127**。该 UID 属于已翻译的 37 字节字段 setter（Class `116154`），PC33 调用 `Unsafe.putReference(Object,long,Object)`；不是一份新的隐藏类请求，也不是缺失的原始 Java Code。

按实际模块归属检查，错误现场位于 `boom-runtime.dll` 的 `boom_java_unsafe_memory` 内。DLL 的相对地址不得用 EXE 链接图解析；此前临时检查器给出的 EXE 初始化函数归属已废弃。

另一独立、只读的原生分派观察捕获到：Unsafe 接收者有效，base 是普通对象 `PatternLayout$Builder`（Class `51418`），值是 String，偏移为 `0x02d4ff80`。同一次观察中的 UFMP 记录将其低位解码为字段 `185598`、声明槽 0、`pattern:String`、引用宽度 8，地址函数非零；偏移高 32 位为零，而当前字段协议要求 `UFL2` 高位标记。现有运行时因此按数组偏移域处理它，与普通对象不符。

原始 JDK `DirectMethodHandle$Accessor.fieldOffset` 的声明确为 `int`；`DirectMethodHandle.fieldOffset(Object)J`（UID `45864`）在 PC4 读取该 `I` 字段，PC7 执行 `i2l`。下一步是修正这种原始 int 投影与字段/数组偏移域的兼容，保留字段来源、对象类型和边界校验，而不是压掉 kind 7。完整的工厂到字段投影链尚未逐段观测；独立分派观察不与首错进程拼接为一条执行时间线。

原版仍为 System `111`、Main `000`，自然退出 70、清理标志 7、native error 0。**完整原版、客户端、世界、Vulkan 游戏渲染、多核性能及玩家启动流程均未完成。** 没有 JVM/GraalVM 回退、桌面操作或账号测试。

本机回执在 `.boom/void-reference-repeat-v889-a/` 与 `.boom/void-reference-repeat-integration-v890-a/`；生成物、PowerShell 和临时 Python 文件保持忽略，不提交 Git。

## 历史状态（v888）

已将参数顺序变体 `07c7269ca555322a638638fbe3f82c011494ac0f0e0be84c247b49ddb5298b65` 送入既有泛化规则，完成原始 Code 翻译、独立身份预约及整个汇编映像接入；没有为该变体添加固定 PC/opcode 特判或修改 Rust 后端。

原生测试从完整源码表达式推导期望参数顺序，不再把中间结果固定在某个尾调用参数位置。新旧两种参数顺序各通过 416 项受控汇编测试（共 832 项），源码 34 项及支持绑定 26 项拒绝用例通过，早期输入也由同一算法回放。受控 peers 仍不是实际 MethodHandle、GC 或整游戏证据。

实际映像为 **839 个对象、53 份模板与 424 个槽**；68 个变更组件通过全量 COFF/PE 字节、重定位与命名目标闭包核对，16 个新原始 MHSI 请求从实际 thunk 地址解析验证。12 个具名代理保持已提交并初始化，编译器仍对应全部 447 项当前输入。

### 同一进程内的事实

在入口 Context 的下一隐藏类请求处，同时读取了两种参数顺序的 16 个槽。较早的 Class `116162` 已处于 HCD committed=4、类初始化状态=2，ClassData 是原始 LambdaForm 对象且与镜像字段一致；本次新增的 8 个槽 `116170..116177` 均仍为零。**不把映像接入等同于新增类已经在这次启动中被使用。**

该进程请求的是另一份 969 字节 Classfile，SHA256 `bbd3480cb14ea223e6984e2274803f62a738a3c30f26a8934e3a8d090205d6e3`。它与全部 53 份模板均不同，故不是已有模板槽耗尽。

新请求仍为 `invoke(Object,Object,Object)V`：入口 Code 56 字节、初始化 Code 12 字节，读取 `Species_LLL.argL2/argL1/argL0`。Object 调用 CP22 出现在 PC15 与 PC32，void 调用 CP31 出现在 PC52。泛化源码规则已限定并保留完整三调用数据流；尚未为它预约身份、翻译和接入独立代码。下一步补齐该编译闭包，并扩展受控记录器覆盖同一 CP 的多次调用。

原版仍为 System `111`、Main `000`，自然退出 70、清理标志 7、native error 0。完整原版、客户端、世界、Vulkan 游戏渲染、多核性能及玩家启动流程均未完成。回执在 `.boom/void-reference-permutation-v887-a/` 与 `.boom/void-reference-permutation-integration-v888-a/`，生成物保持 Git 忽略。

## 历史状态（v886）

已实现完整原始引用数据流的 void 结果支持，并接入实际汇编映像。**完整原版启动、客户端、世界和性能验收仍未完成。**

本阶段输入为实际捕获的 932 字节 Classfile，SHA256 `a1e261c5ebbf15791b734a6bdcaa6cfe7210b21f42230c25a923768feae41551`。入口 `invoke(Object,Object,Object)V` 为 38 字节，`<clinit>()V` 为 12 字节。原始 Code、CP、PC、字段声明和 VM 属性保留，由自研后端生成汇编。

## 翻译规则

- 从完整类型流发现 final 引用字段、每个 `invokeBasic` CP 域、参数顺序与全部 PC 的引用图；不使用固定 opcode/PC 序列描述这一份类。
- 保存按执行顺序排列的调用表达式与副作用。中间调用返回 Object，尾调用返回 void；不改为返回 null，也不丢弃实际调用。
- 两个 CP 分别保留 `(Object)Object` 和 `(Object,Object)V`，使用原版 Code0 注解声明及现有汇编调用服务，不冒充新增 Java 方法体。
- void 调用返回类型 ID 为已有原始 `109944`，其 BSPC 稠密 sort 为 10；参数、隐式 MethodHandle 接收者、调用者与原始 PC 分开校验。终止 `return` 的操作数引用图为空。
- Object 返回值的已有规则保持不变。原始 ClassData 初始化、pending/kind 首次失败传播及旧混合命名空间全部保留。

## 已验证范围

源码拒绝用例 **34 项**、支持绑定拒绝用例 **26 项**、受控汇编执行 **416 项**通过。受控 peers 检查 Object 中间结果、第二个用户参数、两组调用签名、空引用、首错传播、ClassData 顺序及 void 调用的非零 RAX 不被当作结果；它们不是实际 MethodHandle、堆、GC 或整游戏执行证据。

当前映像为 **837 个对象、52 份隐藏模板、416 个槽**。68 个变更组件完成 COFF/PE 字节、重定位与命名目标闭包核对；16 个新原始 MHSI 请求（其中 8 个 void 结果）从实际 thunk 的 RIP 相对地址重新解析，校验参数向量、返回类型与代际。没有将这些原始请求记作完整 BSGN。

两个只读单字节损坏视图被相同物化验证器拒绝，实际 EXE 和对象未修改。现有 12 个具名代理仍全部提交并初始化；原始方法选择仍为 92,506，原始 Class 状态仍为 45,315。重用与全部 447 项当前 Rust/native 输入一致的编译器，本阶段未修改 Rust 后端或新增原生实现。

## 不跨进程合并执行结论

一次独立原生复跑中，硬件断点观察到 Class `116162` 的原始 `<clinit>`（UID `549144`）正常返回：`_D_0` 由零变为 Class 镜像携带的同一 LambdaForm 对象，kind/pending 为零且深度恢复。此观察不证明 38 字节入口已执行，也不证明每次原版启动都已越过这一类。

另一份**同一进程内关联**的原版入口观察，在首个隐藏类失败之前同时捕获实际请求、入口 Context 与新槽状态：8 个新槽均未使用，镜像、ClassData 与失败根均为零。该进程先请求的是下述另一字节码变体。因此，不把独立初始化观察拼接成首个失败点之后的启动成功。

## 下一个实际请求

Classfile 同为 932 字节，SHA256 `07c7269ca555322a638638fbe3f82c011494ac0f0e0be84c247b49ddb5298b65`，与当前全部 52 份模板均不同；不是槽耗尽。

它的调用域和字段相同，但数据流不同：先处理参数 2，再以参数 1 和中间结果作 void 尾调用。已接入的变体则先处理参数 1，再传入中间结果与参数 2。泛化规则已对新请求完成完整源码限定，保留不同表达式；**尚未为此变体预约身份、生成并接入其独立代码与元数据**。下一步是自动编译闭包/注册接入，不是再补一个固定 PC 特判。

原版 System 为 `111`、Main 为 `000`，自然退出 70、清理标志 7、native error 0。外层仍是已选中的 `ClassDefiner.defineClass`（UID `47313`、PC `57`）；它描述发生请求的调用者，不是缺失的 Java Code。

本机回执在 `.boom/void-reference-lambdaform-v885-a/` 与 `.boom/void-reference-lambdaform-integration-v886-a/`；生成物保持忽略，不提交到 Git。没有 JVM/GraalVM 回退、Computer Use 或账号会话测试。
