# 原版选项声明、解析与构建器批次

从原版 Main 的真实调用点批量选择代码，已接入 228 个原版方法及其类状态、调用表和异常表。实际入口越过 `OptionParser.accepts(String)`，推进到默认值设置；下一处显式诊断为 `ArgumentAcceptingOptionSpec.defaultsTo(Object[])`。

**当前仍在执行专用服务器 `--help` 开发入口前缀，帮助输出尚未完成。完整原版游戏、世界创建、汇编 Vulkan 游戏画面及游戏内多核/GPU/内存优化仍未完成。** 实际 Entry 的参数和 PE 内嵌 UTF-16 字节已核对，不能将此结果记为客户端或世界启动成功。

## 由原版调用点自动展开

独立读取 `net.minecraft.server.Main.main`（Class 49839、UID 491841）的完整 Code，发现 38 处 jopt-simple 调用，整理出八个尚未选择的方法根。虚调用保留完整原版接收者表；不在虚表中的直接调用必须由原版 final 方法或 final 接收者证明，包含 `forHelp`、默认值和类型转换等构建器操作。

选择器自动展开原版依赖，再将完整表中有 Code 的目标和构造器目录暴露的 Code 根并入。最终增加 228 个方法、650 个过程、187 处调用位置、87 个完整原版表、六个异常表方法和一个数组 clone 契约。当前新增代码批次的虚调用与构造器 Code 根达到固定点，没有新增 native 实现，也没有删减接收者。

这个固定点限定于本批次新增代码。以前已选择的方法没有全部重新展开，其既有依赖仍可能停在诊断；本轮实际运行中的 `defaultsTo` 重载就属于这种情况。后续将同时检查原版 Main 已选择 API 的依赖，继续推进运行时图。

## 原版类状态与静态字段

新增九个原版 Class 状态：`ParserRules`、`internal.Strings`、`util.PathProperties` 及其六个原版匿名子类。声明、常量、初始化器和依赖均来自原版 Class 与自研编译缓存，没有生成替代的类初始化行为。

新增 14 个静态字段绑定（13 个引用、一个标量）和 22 个普通根单元，包括九个类失败根。旧类初始化映射、根前缀及原有过程可完整逆变换还原；构造器目录按当前 Code 重算。UFST 增至 50495 行、72952 个普通静态根，旧行和根索引保持。

十二处原版 Class literal 复用已保留的 Class 组件。其调用者、CP、表示类型和完整原版指令均已重放，没有重复添加 literal 函数或 Class 行。类型、方法和字段数值命名空间保持 116031 / 548775 / 196423，运行时类型行 110145，GET 八处和 SET 两处保持。

## 构建与验证范围

实际图为 580 个对象、300 个元数据所有者：新增三个、替换五个、保留 572 个。八对汇编分别组装并完整比较 COFF；共享不可变源文件，保留十六次独立汇编进程及十六个独立对象。本轮避免 241705529 字节重复输入存储，约 231 MiB；没有删除或替换旧源码文件。

第一次链接发现构造器诊断库仍保留 24 个已有真实 Code 的占位符。逐项核对原版 Class、方法、描述符及 Code 摘要后，可逆移除这 24 个占位符；共享错误处理器和其余 42443 个诊断过程保持。重新链接通过，没有使用强制链接或忽略重复定义。

当前 PE 完整核对 28 个对象（八个变更、20 个保留），包括 Entry、JCLS、Trace、UFST、GET/SET 和目录组件；其余对象按引用目标核对，没有宣称全部重新完成全段验证。候选来自同次链接 map，仍须通过字节、重定位、初始数据、BSS 和展开信息核对；成熟 PE 校验器保持不变。PE 导出仍为 65295。

通过的来源检查包括：原诊断移除七项拒绝、构造器诊断移除九项拒绝、完整调用表八项拒绝、Class literal 八项拒绝；类状态批处理另完成三个类与冻结实现的全文比较及八项拒绝检查，生产九类声明均有来源和完整旧源逆变换。配对输入十项拒绝检查通过。没有将受控同伴或历史 native 测试记为本轮新增原版执行。

根跨度仍为 92 个，选定组件 82 个跨度、54424 个单元；普通根另增至上述 72952。可见原版帧增至 90945，Trace 元数据 518982 保持。这些数量不是执行覆盖率。堆仍为 explicit/quiescent 非移动模型，不支持 native 与 GC 重叠执行。

## 实际入口与下一停点

原生程序自然退出 86，无超时。Main 标记 `1/1/0`、清理标记 7，原生错误码和退出后持有监视器均为零；严格报告通过，目录句柄、根和缓冲租约平衡。只读硬件观察确认：

| 下一边界 | 当前结果 |
| --- | --- |
| 原版目标 | Class 49517，`ArgumentAcceptingOptionSpec.defaultsTo(Object[])ArgumentAcceptingOptionSpec`，UID 489121 |
| 调用者 | 原版另一 `defaultsTo(Object,Object[])` 重载，UID 489120、PC 7、CP 24，invokevirtual |
| 诊断 | 行 128348、类别 1、`boom_m489121` |
| 首次 Context | kind 45057、UID 489120、PC 7、深度 2、pending 0 |

该调用者属于此前已选择的前缀，本轮没有将它重新展开。下一步从这里补齐，并检查 Main 已选择 API 的后续调用表目标，减少逐停点补齐。观察只修改硬件调试寄存器，没有改写代码、Context、Java 数据或返回值；没有声称 228 个方法已逐项执行。

## 本机回执

输入、生成物和回执位于忽略目录 `.boom/option-declaration-code-v805-a`，有效图为 `image-b`，失败的第一次链接保留为历史记录。辅助进程无窗口运行，未读取账号或令牌，未创建世界，未使用 Computer Use 或 JVM/GraalVM 回退。此前被拒绝的删除目标没有重试，本轮通过创建时共享输入减少重复存储。

| 回执 | SHA-256 |
| --- | --- |
| `Main-option-call-cohort-a.json` | `9df1bfc9677c2141a17ada388e3e3b278d773c551e8615dd511cf88f474d26ea` |
| `closed-selection-a.json` | `4ebd0bb37c092abc64515a145b3b162649f66298fbb9d6d21ac1c022056243a5` |
| `original-code-j/verification.json` | `1b6481b98268ed591f29d81e869d50089d135d1a995181ae3d2ea0effe71ba2d` |
| `components-source-a/verification.json` | `f0ad91323b1d8ae5ea2455cc691c863723501930b8e350282af674c8212b9ed6` |
| `components-machine-a/verification.json` | `523d99481222a048492a295e48fd26d2a5baa5435efb111b3b3f33bd44d6ffdc` |
| `frames-machine-b/verification.json` | `1391b0a81f8f91d31b1b17a4ad39d62fa5998717480316c009925974be3d997b` |
| `retirement-tests-a/verification.json` | `829317ab44b1a6a0cd3cc85049788ffe33ce5589acc5ef2fb696060195b7f2e8` |
| `constructor-retirement-tests-a/verification.json` | `728910ac20710057ef99d6d72841465d5bf120c8a173a7f7219cce0605472ae5` |
| `dispatch-tests-a/verification.json` | `c9e9fcf92f3fa50cda34105c01b2d228a6cb9722e3fabe542c62031b149eb485` |
| `literal-tests-a/verification.json` | `8517c78efd0448c3593ca69bbcc97b12cb05db7a5e2f574f895714b20911a6bc` |
| `Class-state-tests-a/verification.json` | `5df93cd3ef050d732cf57e9aa41897ba6b94584accd66c689303f81e08edf0b8` |
| `PE-a/verification.json` | `82699e502aeda4ac891518b7b15a86eb6f9117fcc67a20039be16e84d304c772` |
| `run-a/strict-reports.json` | `f45b97a235ea051d913da473ff6d37a8d4a2b8feaebec6dda9f57b620874c1fc` |
| `entry-scope-a.json` | `9fbb02212da850f999d70f8c22c96e5e95b0973a4e9b0584b0c6c8384a1c5f5e` |
| `next-source-stop-a.json` | `6d879ee8c8a2375e809302af7726e7081d9602782af0b437690c09b408273884` |
| `paired-input-production-a.json` | `e8043d78d50ec91f68a7b8796ae9119a87446740cceadf84628f97ffeb53226c` |

前一轮：[原版选项映射批次](OPTION_MAP_STARTUP.md)。
