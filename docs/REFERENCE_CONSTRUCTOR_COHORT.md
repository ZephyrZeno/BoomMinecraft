# 公开构造方法引用的汇编后端

本阶段针对[实际启动记录](INSTANCE_HANDLE_DISPATCH.md)中 `axw.b` 的 CP698 阻塞，实现标准 `LambdaMetafactory.metafactory` 的公开 `REF_newInvokeSpecial` 构造方法引用。该位置的原始目标是 `com/mojang/authlib/GameProfile.<init>(UUID, String)V`。

这是编译组件与接入准备。当前已运行的实际启动图仍是上一阶段的 524 对象映像；本阶段的新构造路径尚未接入并执行该完整图。完整游戏、世界创建、Vulkan 渲染及游戏内性能优化仍未完成。

## 来源与边界

- 从实际剩余诊断中枚举引用，核对原始 Class、Code、CP、引导方法、方法类型和构造句柄，不按目标类名称特判。
- 当前覆盖无捕获、公开具体构造函数和引用参数，包含无参数构造函数。调用 ABI 最多容纳接收者与 15 个参数。
- 共享 CP 保留全部原始调用方法与 PC，不能只选择一个调用者。普通方法和类初始化调用分别核验原始入口、方法体或类状态。
- 保留原始宿主的加载器、模块和隐藏类身份；来自 Java 命名引导模块的记录需要原始镜像索引证明。
- 超出本规则的非公开构造函数、基本类型参数或其他引导协议继续保留诊断。该规则不把这些位置改成成功返回。

本轮盘点得到 578 处引用，涉及 572 个原始构造函数；对应候选尾部为 578 个类、1,734 个方法，不新增捕获字段。它们是候选身份，尚未成为已运行游戏映像的一部分。

## 汇编执行顺序

生成的 Class 保留 `new → dup → 参数加载和转换 → invokespecial → areturn` 的实际顺序。汇编从这些指令解析分配类、转换类型和构造目标，并调用原版构造函数的正常 Java 方法入口。

构造调用使用独立的值参数区；分配对象保留在独立操作数栈中。构造函数返回 `void`，返回寄存器不能替代此前分配的对象。栈提供 17 个单元，容纳保留对象、构造接收者与最多 15 个引用参数；生成方法的栈帧为 496 字节，操作数不覆盖参数、追踪或异常清理区域。

每个接受 Context32 的帮助函数和 Java 调用后都检查错误与待处理异常。清理时保留第一处完整异常现场，并平衡当前方法的深度；清理自身产生的错误不能覆盖已有错误。当前堆仍沿用显式静止期收集边界，不据此声称已支持活动栈帧中的自动或并发收集。

玩家界面仍只提供启动操作。上述来源检查、Class 生成和汇编生成接口供自动启动编译流程接入，本阶段尚未完成整体验证。Rust/Python 开发宿主不属于交付的游戏运行时。

## 验证

原始来源与 Class 检查覆盖全部 578 处引用；其中 512 处与已有构造规则生成的 Class 字节完全一致，并通过 17 项来源、调用位置和命名模块身份拒绝检查。

生成代码和物理失败根存储分别进行实际与规范对象的完整非调试 COFF、符号及重定位比较；578 个失败根及其别名已核验为真实存储。

原生执行检查使用完整编译对象和根对象，共通过 20,140 个受控用例，覆盖全部 578 处引用。检查内容包括参数保持、空引用传递、构造返回寄存器干扰、已有异常拒绝、帮助函数错误、仅待处理异常，以及清理时第二处错误对第一处现场的影响。本轮实际原版参数数量覆盖 0 至 6；15 参数是编译 ABI 边界，不记作本轮原版原生执行覆盖。

这些执行检查中的堆、类型查询、追踪服务及原版构造函数由受控汇编对照实现提供。它们证明生成代码的 ABI 与控制流，不证明原版构造函数业务、真实堆收集或完整游戏执行成功。

相关实现与检查：

- [原始构造引用及全部调用来源](../scripts/normal-lambda-reference-constructor-source.py)
- [Class 语义与运行时元数据生产接口](../scripts/normal-lambda-reference-constructor-runtime-source.py)
- [实际指令到汇编的转换](../scripts/normal-lambda-reference-constructor-assembly.py)
- [原始来源、旧 Class 一致性与镜像身份检查](../tests/normal_lambda_reference_constructor_source.py)
- [完整对象的原生 ABI 与异常执行检查](../tests/normal_lambda_reference_constructor_native.py)
- [构造引用接口的完整继承分派检查](../tests/normal_lambda_reference_constructor_dispatch_source.py)

本地回执位于忽略目录 `.boom/reference-constructor-cohort-v780-a/`：`discovery-b.json`、`source-a/verification.json`、`source-tests-a/verification.json`、`code-machine-a/verification.json` 和 `native-tests-a/verification.json`。

## 启动图接入准备

候选引用需要补入 375 个尚未选择的原版构造或调用方法，以及 151 个分配类初始化根。原版依赖选择已进一步推导出 739 个原始方法、1,893 个原始函数和 318 个类状态；原有来源事实保持不变，新依赖未获得额外原生实现授权。

这些原始方法也已通过实际与规范对象的完整 COFF 比较，回执为 `original-code-machine-a/verification.json`。下一步需要完成运行时目录和分派扩展、物理根注册及完整启动图接入，再观察首次真实停止现场。候选 Class、单独原生用例或依赖选择均不替代这一步。

接入资格检查已核对全部 615 个原始调用位置及其入口、方法体或初始化状态，并固定 717 个原始 Class 和一个原始数组类型的来源。继承选择检查通过 7,007 个实际解析用例及五项拒绝检查。本批接口没有超出 `Object` 和声明接口的额外具体继承目标，验证据实记录零个额外目标，同时保留抽象遮蔽、默认方法歧义和伪造祖先的检查。

相应回执为 `source-qualified-a/verification.json`、`source-qualified-a/normal-proof.json`、`inherited-tests-b/verification.json` 和 `inherited-tests-b/constructor-profile-verification.json`。它们属于接入前的来源与选择资格证明，尚未证明新路径在实际原版映像中执行。

完整分派接入随后补入两个真实原版 SAM 调用方法，累计依赖为 742 个原始方法、1,910 个函数和 319 个类状态。另一个接口由已有生成代码调用，需要重建旧自研表；该来源、完整接收者失效边界及验证见[自研 SAM 分派记录](SOURCE_OWNED_SAM_DISPATCH.md)。

19 个运行时模块的来源投影已完成，原有过程文本保持一致。原版可见栈追踪记录增加至 90,158 条，新生成方法的 StackWalker 元数据仍需单独接入；原版帧对象已通过完整 COFF 比较。常量池已核对 2,796 个实际绑定（含一个数组绑定）并保留全部旧 ROM 字节，失败复跑留下的无引用 ROM 副本在与新副本摘要完全匹配后已清理。
