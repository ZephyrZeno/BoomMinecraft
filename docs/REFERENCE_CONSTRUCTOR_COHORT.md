# 公开构造方法引用的汇编后端

本阶段针对[实际启动记录](INSTANCE_HANDLE_DISPATCH.md)中 `axw.b` 的 CP698 阻塞，实现标准 `LambdaMetafactory.metafactory` 的公开 `REF_newInvokeSpecial` 构造方法引用。该位置的原始目标是 `com/mojang/authlib/GameProfile.<init>(UUID, String)V`。

该后端已接入 529 对象映像并执行原版入口，实际越过 `axw.b` CP698 的工厂调用。观察到类型正确的无捕获闭包返回，错误和待处理异常均为零。这里证明的是构造引用工厂执行，尚未证明原版构造函数的业务调用。完整游戏、世界创建、Vulkan 渲染及游戏内性能优化仍未完成。

## 来源与边界

- 从实际剩余诊断中枚举引用，核对原始 Class、Code、CP、引导方法、方法类型和构造句柄，不按目标类名称特判。
- 当前覆盖无捕获、公开具体构造函数和引用参数，包含无参数构造函数。调用 ABI 最多容纳接收者与 15 个参数。
- 共享 CP 保留全部原始调用方法与 PC，不能只选择一个调用者。普通方法和类初始化调用分别核验原始入口、方法体或类状态。
- 保留原始宿主的加载器、模块和隐藏类身份；来自 Java 命名引导模块的记录需要原始镜像索引证明。
- 超出本规则的非公开构造函数、基本类型参数或其他引导协议继续保留诊断。该规则不把这些位置改成成功返回。

本轮盘点得到 578 处引用，涉及 572 个原始构造函数；对应尾部为 578 个类、1,734 个方法，不新增捕获字段。它们已接入实际映像，实际原版运行证据目前覆盖下文记录的工厂路径。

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

原版依赖的逻辑选择与映像中的物理所有权分别核对。`SystemMillisClock` 的无 `<clinit>` 初始化过程已由早先的真实对象提供：本轮重新核验原始 Class、依赖顺序、完整编译过程、现有异常保护适配、未初始化的 Class 描述符，以及实际 COFF 中的失败根。根位于已注册的 331 单元存储内，实际入口只注册该区间一次。

核验通过后，仅建立用于计算物理增量的基线视图，保留原始逻辑清单和保护过程，不重复分配 Class、根或初始化帮助函数。构造依赖包含 742 个新选原版方法；物理增量为 1,909 个过程、318 个 Class 状态。来源检查通过 17 项拒绝用例，覆盖保护丢失、预置初始化状态、重复根注册、越界根、重复对象和错误过程哈希。该过程已随完整当前映像接入，不将来源检查记作 Java 业务执行。

这部分由 [既有初始化来源核验](../scripts/original-retained-initializer-source.py) 与 [实际来源及拒绝检查](../tests/original_retained_initializer_source.py) 实现；不新增 Java 方法体或编号，也不运行 JVM 回退。

相关实现与检查：

- [原始构造引用及全部调用来源](../scripts/normal-lambda-reference-constructor-source.py)
- [Class 语义与运行时元数据生产接口](../scripts/normal-lambda-reference-constructor-runtime-source.py)
- [实际指令到汇编的转换](../scripts/normal-lambda-reference-constructor-assembly.py)
- [原始来源、旧 Class 一致性与镜像身份检查](../tests/normal_lambda_reference_constructor_source.py)
- [完整对象的原生 ABI 与异常执行检查](../tests/normal_lambda_reference_constructor_native.py)
- [构造引用接口的完整继承分派检查](../tests/normal_lambda_reference_constructor_dispatch_source.py)

本地回执位于忽略目录 `.boom/reference-constructor-cohort-v780-a/`：`discovery-b.json`、`source-a/verification.json`、`source-tests-a/verification.json`、`code-machine-a/verification.json` 和 `native-tests-a/verification.json`。

## 实际启动图与下一处阻塞

来源资格检查覆盖全部 615 个原始调用位置，固定 717 个原始 Class 和一个原始数组类型。继承检查通过 7,007 个解析用例及五项拒绝检查。本批没有额外具体接口继承目标，检查据实记录零个额外目标，并保留抽象遮蔽、默认方法歧义和伪造祖先的拒绝边界。两个真实原版 SAM 调用方法及已有生成调用者所用的旧表也已接入，详见[自研 SAM 分派记录](SOURCE_OWNED_SAM_DISPATCH.md)。

19 个运行时模块与 38 个消费者完成实际／规范对象比较。成员目录包含 1,156 条 NMTH 行、1,156 条 MHCT 行和 1,734 个声明方法，360 个原始宿主的索引检查通过。常量池核对 2,796 个实际绑定并保留旧 ROM 字节；StackWalker、归档及 293 个完整签名键已接入，保留 413 次真实汇编规范化调用的证据。原版可见栈追踪记录为 90,158 条，新生成方法元数据单独计数。

当前映像保留 462 个旧对象，替换 62 个并新增五个，共 529 个对象、247 个元数据所有者。67 个变更对象及三个保留依赖完成完整 COFF 到 PE 的代码、数据、重定位、初始 BSS 和展开信息核对；其余对象通过实际引用与命名重定位闭包核验，不声称 529 个对象均重新逐字物化。根区间为 84 个，普通根为 34,021 单元；新增 308 个静态引用字段和 232 个标量字段的原始 Field64 来源及存储已核对。

无需账号的原版入口运行自然退出，退出码为 86，没有超时。System123 完成，Main 初始化／调用／返回标记为 `1/1/0`；清理标志为 7，原生错误和最终持有监视器数为零。根目录、UFST、信号、资源、引用等待与原生内存报告通过严格检查。该入口仍是开发用原版服务器帮助路径，不是完整原版、世界或客户端启动。

对所属进程使用硬件调试寄存器观察到 `axw.b` CP698 的构造引用工厂正常返回，生成类型为 114974，工厂 UID 为 545613，Context 错误与待处理异常均为零。观察没有修改 Java、Context 或代码。它不证明 `GameProfile` 构造函数或业务 SAM 已完成。

首次真实诊断已前进至 `com/mojang/serialization/MapCodec.xmap`，UID222322、PC11、CP79、opcode186。其原始句柄是 `REF_invokeVirtual` 的私有合成方法 `lambda$xmap$1()String`（UID222341、访问标志 4098），工厂捕获 `MapCodec` 接收者并返回 `Supplier`。原始 Class SHA256 为 `7447fe19609f4dc73086a88a15438d2503170b2550908734f7d2a9804d35e73d`；目标 Code SHA256 为 `4b28daf003d7d6fd5d6cad8ba2bb6461e8841c12b6c9b64da93a2b1cc1cb8164`。对应的[私有实例后端与受控检查](PRIVATE_INSTANCE_HANDLE_DISPATCH.md)已实现，其实际映像接入仍在继续。清理覆盖后的最终 Context（UID175260、PC130）不是第一处阻塞。

实际回执位于上述本地目录：`original-code-machine-c/verification.json`、`original-components-machine-a/verification.json`、`consumers-machine-a/verification.json`、`SignatureSource/qualified-a/handoff.json`、`image-a/verification.json`、`PE-a/verification.json`、`run-a/strict-reports.json`、`factory-observation-a/verification.json`、`frontier-a/verification.json`、`next-source-stop-a.json`、`next-handle-details-a.json` 及 `context-current/verification.json`。可执行文件大小为 841,092,608 字节，SHA256 为 `2e6ba58383019a3162ace18e3c40869309c7fe89cd2fe72379a595653ecdd6bc`。
