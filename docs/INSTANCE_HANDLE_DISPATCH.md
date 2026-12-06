# 公共实例方法引用与汇编分派

本阶段补充 Java 字节码中公共 `REF_invokeVirtual` / `REF_invokeInterface` 方法引用的来源校验和汇编生成。目标输入仍为 Minecraft Java 版 1.21.1。

这是启动依赖的编译组件。它不代表完整原版启动、进入世界、Vulkan 渲染或游戏内性能优化完成。当前已验证的完整链接图仍见[上一份实现记录](STATIC_MODULE_REFERENCE_COHORT.md)；本组件接入该图后的验证需要单独记录。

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

原始 `java.lang.Class.isInstance(Object)` 没有 Java Code。它通过一个汇编封装调用现有的 [`boom_class_is_instance`](../native/runtime/runtime_types.asm) 服务，传入正式运行时类型映射，并保留进入时的错误与待处理异常。

此处复用真实汇编服务的调用协议，不生成假的 Java 方法体。受控测试中的查询服务替身只用于检查封装参数和错误传递，不计为原版业务执行成功。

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
