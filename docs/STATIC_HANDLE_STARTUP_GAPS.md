# 静态方法句柄缺口与日志启动依赖

完整原版游戏仍未启动。当前已发布映像为 v931；本轮继续补齐真实启动观察暴露的日志组件依赖。候选代码、链接结果和实际入口执行分别记录。

## 从真实观察定位原版目标

对 v931 进行了四次预先安排的只读终态观察。两次停在已有的动态类定义路径；另两次在 `DirectMethodHandle$Holder.invokeStatic` 的 `UID45964 / PC18` 停止。

后两次记录的分派帧字段均指向 Mojang 的 `QueueLogAppender.createAppender`（UID221454）。独立读取原版 Class 后，确认调用点是 `MethodHandle.linkToStatic`，目标为 62 字节的普通静态 Java 方法。当前调用目录中的目标行尚未提供可执行入口。

这些记录来自各自独立的进程。它们不证明先前未命中捕获点的进程也走了同一路径，也不证明目标方法体已经执行。

## 可复用的编译根发现

新增 [`original-static-handle-frontier-source.py`](../scripts/original-static-handle-frontier-source.py)。`discover(observed_sites, directory, selection, classes, read_class)` 接受已绑定来源的观察现场和当前调用目录，返回去重后的原版方法根及完整调用现场。

工具重新核对：

- 原版 Class 的散列、版本、声明、方法归属和调用者 Code 选择。
- 原始 PC 上的 `invokestatic`、常量池中的 `MethodHandle.linkToStatic` 及末尾 `MemberName` 控制参数。
- 原始目标的静态声明、Code、完整参数数量及基本类型签名；引用类型按原调用协议核对。
- 当前目录中同一目标的未就绪状态；已就绪或已选择的目标留给其他诊断路径。

进程所有权、实际映像和原生栈帧归因由调用方单独验证。此工具只发现构建输入，不授予访问权限、不执行 Java，也不把目录行直接改成成功。生成类、变换后的类及模组加载域不进入这一阶段的原版选择。

## 候选接入

`createAppender` 已使用当前自研后端重新翻译。正常依赖选择还找出 `LogQueues.getOrCreateQueue`、`LogQueues.<clinit>` 和 `QueueLogAppender.<init>`，并要求增加 `LogQueues` 的真实类状态、两个静态引用字段、异常表和分派数据。

四方法候选完成独立来源核对与配对汇编。整图导入检查随后发现，新类的构造目录还需要 `LogQueues.<init>`；后续五方法候选把该原版构造方法一并加入翻译。此前未通过导入检查的候选及日志保留，没有记作链接成功。

原始 `LogQueues` Code 还包含一个尚未接入的 lambda 现场。该依赖保持明确诊断；诊断入口不提供 Java 实现，也不计作功能完成。完整图的实际链接、PE 核对和原版入口运行仍需各自回执。

## 验证与回执

来源工具新增 11 个测试方法；连同原始方法重编译和调用目录就绪检查的相关回归，共 35 项通过。覆盖错误 Class/Code、PC、常量池目标、参数数量、原始归属、原生声明、类版本、加载域，以及已就绪目录和重复观察。

相同工具也已回放两份真实观察，得到同一个原版编译根，并与实际重编译请求逐字段一致。这些是来源验证结果，不是完整游戏性能或启动验收。

- 观察与当前发布映像：`.boom/hidden-outcome-integration-v931-a/`。
- 四方法候选、35项来源验证及失败导入检查：`.boom/queue-appender-original-v932-a/`。
- 补齐构造入口的五方法候选：`.boom/queue-appender-code-v933-a/`。

四次已退出诊断任务的 8 个输入路径改为共享相同文件数据，保留路径及全部散列，约 4.66 GB 副本无需重复占用。配对 COFF 保持独立；原版输入、存档和清理恢复基底保留。

完整原版、世界、汇编 Vulkan 游戏渲染、整游戏多核/GPU/内存性能，以及启动器自动准备到成功启动的最终流程均未验收。模组兼容保持后续阶段。所有辅助进程无窗口运行；没有读取账号或使用 JVM/GraalVM 回退。
