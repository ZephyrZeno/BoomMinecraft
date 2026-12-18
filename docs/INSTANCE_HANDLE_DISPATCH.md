# 公共实例方法引用与汇编分派

本阶段补充 Java 字节码中公共 `REF_invokeVirtual` / `REF_invokeInterface` 方法引用的来源校验和汇编生成。目标输入仍为 Minecraft Java 版 1.21.1。

本组件已接入实际原版入口的汇编启动图，并通过下文限定范围的运行验证。它不代表完整原版启动、进入世界、Vulkan 渲染或游戏内性能优化完成。此前的静态引用阶段见[上一份实现记录](STATIC_MODULE_REFERENCE_COHORT.md)。

## 实际启动图验证

本轮实际映像含 524 个对象和 242 个有效来源拥有者。变更的 69 个对象包括 68 对经过完整非调试 COFF、符号及重定位比较的对象，以及常量池 ROM。PE 验证物化了其中 72 个对象；该数字不表示全部 524 个对象都在本轮重新物化。

实际原版入口运行时，`kg.<clinit>` 的 CP312 工厂已经返回，生成对象的类型为 114876，返回时错误和待处理异常均为零。这证明该工厂完成，不证明其业务 SAM 已执行。原生进程自然退出，退出码为 86，启动标记仍为 `Main110`。

首次停止现场来自硬件断点观测，并已与原始 Class、Code、常量池和实际 PE 行核对：

- 原版 `axw.b`，方法 UID184324，PC43，CP698，`invokedynamic`。
- 标准 `LambdaMetafactory.metafactory`，无捕获的 `BiFunction` 工厂。
- 实现句柄为 `REF_newInvokeSpecial`，目标是原始 `com/mojang/authlib/GameProfile.<init>(UUID, String)V`。

进程清理会改写最终 VM 报告的停止位置，因此下一步使用上述首次现场；不把清理后的 UID175260、PC130 当作最初阻塞。下一阶段的[构造方法引用后端](REFERENCE_CONSTRUCTOR_COHORT.md)需要保留原始构造入口、分配布局和类初始化资格。

本地验证回执位于忽略目录 `.boom/public-instance-cohort-v779-a/`：`image-a/verification.json`、`PE-a/verification.json`、`run-a/execution.json`、`run-a/strict-reports.json`、`factory-observation-a/verification.json`、`frontier-a/verification.json` 和 `next-source-stop-a.json`。清理后的完整性核对另见 `.boom/readme-bilingual-20261206-a/post-cleanup-verification.json`，保留的实际对象和变更对象对摘要均匹配。

## 编译范围

- 只接受原始 Class 中的标准 `LambdaMetafactory.metafactory`，校验三个引导参数的实际常量池类型及原始方法句柄。
- 当前覆盖公共实例目标、引用捕获和引用参数；返回值沿用已验证的引用及精确基本类型规则。
- 每个调用位置都保留原始 Class、Code、常量池位置和加载器身份。共享常量池项需要核对全部原始调用位置。
- 不把抽象声明当作可执行 Java 方法体，不为原生声明伪造 Java Code。超出当前范围的输入保留明确诊断。

游戏执行代码由汇编组成。Rust 工具和 Python 来源校验器属于离线编译流程；玩家启动器继续只提供启动操作。

## 三种实例调用来源

1. 有匹配原版调用位置时，继续使用已选中的原始分派代码及完整分派表。
2. 原始 Class 或方法的 `final` 属性证明无法覆写时，使用已选择的正常 Java 方法入口，并保留接收者检查。
3. 缺少匹配原版调用位置时，从原始 Class 和全部已保留、已生成的派生 Class 重新选择目标，生成独立的汇编分派表及调用封装。此路径不声称存在一个原版 Java 调用者。

第三种路径由 [Rust 工具](../src/bin/boom-instance-handle-source.rs)调用项目现有的方法选择实现，并由[独立 Class 校验器](../scripts/instance-handle-dispatch-source.py)重算接收者与目标。表中保留完整接收者集合、正常方法入口和选择错误，不通过删减接收者制造成功。

命名空间、Class 字节、方法编号或选择结果改变后，必须重新生成并核验。类加载器、后续变换链及优化缓存不能跨越这些身份边界复用结果。

## 原生 Class 查询适配

原始 `java.lang.Class.isInstance(Object)` 是原生方法。当前汇编适配器把 `boom_java_class_pool` 和操作号 7 传给 [`boom_java_class_query`](../native/runtime/java_classes.asm)，与批量编译的直接调用保持一致。进入时已有错误或待处理异常会原样保留。

早期版本使用的 `boom_class_is_instance` 仅支持旧版类型表。适配器修复及原版启动结果见[管理接口查询与日志初始化](PLATFORM_NAMES_LAUNCH.md)。受控服务仅用于验证封装参数、返回值和错误传递。

## 类初始化与身份

原版 `<clinit>()V` 通过真实类状态调用初始化方法体，有些方法不需要独立的普通调用入口。来源检查分别要求：

- 原始静态初始化方法和 Code 摘要匹配；
- 已选类状态明确指向该方法，且没有诊断替代；
- 对应初始化方法体已生成。

普通 Java 调用者仍须具备正常入口和方法体。不能借初始化路径放宽普通方法检查。

生成的 lambda 类保留宿主的加载器、模块和 nestmate 来源。非 `java.base` 的命名引导模块使用原始镜像索引核验，不重标为应用类或 `java.base` 类。

## 开发入口

```powershell
cargo run --locked --bin boom-instance-handle-source -- --request .boom/<request>.json
```

请求绑定锁定的原版 IR、命名空间摘要、原始成员身份和完整派生 Class 清单。输出为分派表、汇编及来源回执。该命令供开发验证使用；最终输入准备、翻译和编译仍应由启动流程自动执行。

相关实现和检查：

- [原始实例方法引用协议](../scripts/normal-lambda-instance-cohort-source.py)
- [汇编调用适配与来源资格](../scripts/normal-lambda-instance-cohort-assembly.py)
- [生成类的运行时元数据](../scripts/normal-lambda-instance-cohort-runtime-source.py)
- [原始调用者、类初始化与镜像检查](../tests/normal_lambda_instance_cohort_source.py)
- [完整分派表重算与拒绝检查](../tests/instance_handle_dispatch_source.py)
- [实际分派机器代码测试](../tests/instance_handle_dispatch_native.py)
- [Class 查询封装测试](../tests/instance_class_query_bridge_native.py)
- [完整汇编来源重放](../tests/normal_lambda_instance_cohort_assembly.py)
- [生成工厂与 SAM 的机器代码测试](../tests/normal_lambda_instance_cohort_native.py)

## 验证边界

本阶段已有以下组件验证：

- 869 处方法引用、174 个类初始化方法中的 280 处调用位置，以及 16 个命名引导模块镜像通过来源核验。
- 生成的完整汇编及失败根存储重放一致，15 类调用资格或身份篡改被拒绝。
- 受控机器代码测试完成 86,749 项工厂、捕获、返回位和调用上下文检查。
- 开发 JDK 完成 2,565 项生成类、工厂和调用前类型检查；未执行原版业务 SAM 目标。
- 113 张独立分派表的来源及机器代码检查见[分派表记录](INSTANCE_HANDLE_TABLES.md)。
- 19 个运行时元数据模块通过非调试 COFF 内容、符号和重定位的一致性检查。

本地回执位于忽略目录 `.boom/public-instance-cohort-v779-a/`。其中 `cohort-source-tests-a`、`cohort-assembly-tests-b`、`cohort-native-tests-a`、`factory-jdk-a` 和 `runtime-machine-a` 分别记录上述范围。实际游戏图的链接和入口运行必须另行验证。

原始业务方法、堆、类型查询和跟踪服务在受控测试中可由明确的汇编替身替代。这些测试检查工厂分配、捕获字段、参数、返回位、调用上下文和错误传播，不能当作完整原版执行或 GC 验收。

后续接入实际游戏图时，仍须完成全部运行时表的容量更新、失败根登记、原版依赖和诊断归属核对，再验证真实入口。不得把独立 COFF、开发 JDK 对照或服务器帮助探针记作完整游戏启动。

原版尚未选择执行的目标继续保留来源明确的诊断。对于一个额外的签名多态调用，[来源校验器](../scripts/original-polymorphic-stop-source.py)和[拒绝测试](../tests/original_polymorphic_stop_source.py)只核验其真实 Class、Code、调用描述符和原生声明，追加明确的开发停止点；此路径没有提供原生实现。
