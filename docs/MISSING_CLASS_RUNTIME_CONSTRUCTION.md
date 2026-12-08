# 缺失类错误路径：真实异常构造验证

## 本轮结果

[定向重编译](ORIGINAL_METHOD_REPLAY.md)之后，新增原始调用绑定生成器，并验证了已有汇编解析桥的真实异常构造路径。

- 12 个原始调用位置合并为 8 个汇编尾调用适配入口，保留每个原始方法 UID 和 PC。
- 3 个目标名称行分别是 `io/netty/internal/tcnative/SSL`、`org/apache/commons/logging/Log`、`org/apache/log4j/Level`。只存在于绑定清单、但未生成实际调用的后续目标不加入运行时行。
- 13 个构造用例通过：12 个来源调用位置的独立上下文，以及 1 个 `Context+24` 显式为 null 的用例。
- 8 个保护分支通过，保留已有错误及完整 pending QWORD，不用新的错误覆盖已有错误。
- 原版 `ClassNotFoundException(String)`、`NoClassDefFoundError(String)`、同步 `Throwable.initCause`、`getCause` 和 `getMessage` 均使用当前实际对象图的正常入口，不替换回调或手写 Java 字段。

**验证范围是隔离的异常构造，不是游戏启动成功，也不是这 12 个 Netty／日志方法体已经执行。** 测试上下文的 UID／PC 来自原始调用来源；原方法体仍待生产运行图接入。

## 已验证的行为

正常路径分配两个不同的真实对象，调用原版构造器，再经同步的原版 `initCause` 建立原因链。原生报告随后通过原版 getter 读取并核对：

1. pending 为真实 `NoClassDefFoundError`，使用当前图中正确的具体类布局。
2. cause 为另一个真实 `ClassNotFoundException`，不是 pending 自身。
3. 主异常消息为原始斜杠名称，cause 消息为对应的点分名称。
4. 发布后 kind 为 16，原始调用位置的 PC、UID、深度及 opaque 指针保持不变。
5. 独立 getter 上下文保持干净；原版同步入口正常释放其监视器。

保护用例包括：已有 kind、高 32 位非零的 pending、未准入 profile、未准入 row、未知加载器、epoch 不匹配、名称越界、未绑定 heap。未知或未准入状态返回 kind 20，名称元数据错误返回 kind 7；已有错误或 pending 不被清除。

首次运行把独立测试上下文的深度错误设为 2，而没有对应的父影子帧租约，导致原版构造器入口按真实帧检查返回元数据错误。修正为合法的顶层深度 0 后重新汇编、链接、校验 PE 并复跑，全部构造用例通过。未绕过帧检查，也未改成空构造器；首次失败的报告和汇编仍保留用于诊断。

## 资格边界

[`class-resolution-replay-bindings-source.py`](../scripts/class-resolution-replay-bindings-source.py) 生成的正式来源计划仍为：

- `closed_source_profile_qualified=0`
- 每行 `negative_proof_qualified=0`
- `production_profile_bound=false`
- 不生成已准入的生产 pool

原生测试中资格为 1 的 pool **仅属于测试夹具**，用于验证桥接的分配、构造、同步、发布和错误保护合同。这个开关不是完整类路径或实际加载器行为的证明，也没有进入玩家启动图。

生产接入仍需完整锁定类路径／运行时模块的否定证明、固定父委派与动态定义边界、变换失效 epoch，以及同一实际堆和图代际的绑定。[后续输入核对](LOCKED_CLASSPATH_NEGATIVES.md)已完成 31 个 JAR 与 70 个 JDK 模块的搜索证据；实际 VM 加载器与动态定义范围的资格仍未授予。之后还要合入原始方法选择计划、类静态存储和相关元数据，再进行自然入口验证。

## 实现与证据

| 项目 | 本轮证据 |
| --- | --- |
| 原始调用适配 | 8 个尾调用入口、12 个原始位置，重复标签保留全部调用者；冲突来源报错 |
| 可移植回归测试 | 28 项通过：14 项本轮绑定／观察测试，加 14 项前轮来源校验测试 |
| 配对汇编 | 4 对、8 次 ML64；完整非调试 COFF、符号和重定位一致 |
| PE 检查 | 4 个变更对象及 3 个保留原版回调所有者完整物化；命名重定位闭包核对 |
| 原版来源核对 | 构造器祖先及 getter 共 12 个原版方法、24 个入口／方法体，与当前选择的完整过程摘要一致 |
| 实际运行 | 隔离 EXE 自然退出，13 个构造用例及 8 个保护用例通过 |
| 原游戏入口 | 原始 Main 上下文完整保留；System 阶段 1/1/1，Main 阶段 0/0/0 |

测试镜像在原生产图上替换 1 个入口对象、增加 3 个对象，共 602 个链接对象；不是对全部对象重新做机器码准入。Object 构造器的保留来源所有者仍在实际图中；直接回调所有者的完整 PE 物化与其余保留来源检查分开记录。

原始入口仍在 UID 50646、PC 122 处返回 kind 20、pending 为 0，自然退出码为 70。资源、引用、线程及监视器报告检查通过，错误清理后的实际监视器占用归零。生产图仍是原来的 599 个对象；生成代理类、原版 Main、世界和客户端图形尚未启动成功。

主要文件：

- [`class_resolution_missing.asm.inc`](../native/providers/class_resolution_missing.asm.inc)：既有汇编桥，运行时执行全部为汇编，本轮未更换实现。
- [`class-resolution-replay-bindings-source.py`](../scripts/class-resolution-replay-bindings-source.py)：原始调用绑定到未准入的行和尾调用入口。
- [`class_resolution_missing_entry.py`](../tests/class_resolution_missing_entry.py)：保留原游戏调用和返回值的独立汇编夹具。
- [`class_resolution_missing_report.py`](../tests/class_resolution_missing_report.py)：只读原生报告解码与验证。
- [`class_resolution_replay_bindings_source.py`](../tests/class_resolution_replay_bindings_source.py)、[`class_resolution_missing_observations.py`](../tests/class_resolution_missing_observations.py)：正反例回归测试。

本地回执位于忽略目录 `.boom/missing-class-runtime-v831-a`。`source-a` 为正式未准入来源计划，`machine-c`／`image-b`／`PE-b`／`run-b` 为有效隔离运行链，`callback-verification-a.json` 为原版过程核对，`source-tests-b` 为回归测试。辅助进程无窗口启动；未运行 JVM 回退、账号、桌面、世界或 GPU 测试，没有新增玩家界面按钮。
