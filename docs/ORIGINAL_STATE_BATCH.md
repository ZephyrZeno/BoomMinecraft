# 原版类状态批量接入

本轮用自研后端的原版汇编产物批量补齐类状态，实际启动入口已越过 `sun/security/provider/DRBG` 的缺失状态停点。**完整原版启动、客户端画面、世界创建、汇编 Vulkan 及游戏内多核/GPU/内存优化仍未完成。**

## 实现范围

新增的三个构建模块分别负责来源检查、元数据接入和现有对象片段核对：

- `scripts/original-state-batch-source.py`：按原始 Class 文件核对静态字段、ConstantValue、父类与接口初始化顺序，选择依赖闭合且没有 Java `<clinit>` 的类。归档及目录在阶段开始、结束各校验一次，每个 Class 保留独立摘要及版本检查。
- `scripts/original-class-state-batch-delta.py`：一次读取初始化映射，批量追加类描述符、静态存储和引用根。三次可逆修改能还原整个旧源码，避免对每个类反复扫描大文件。
- `scripts/retained-coff-fragments.py`：核对嵌在较大 COFF 对象中的现有函数和数据记录，比较完整函数字节、具名重定位、加数、节权限和 Windows x64 异常展开记录。它不声称两个完整对象相同，也不反汇编已有程序生成后端。

这些 Python 模块用于构建和验证；新增游戏侧初始化代码、类状态操作和静态存储均为汇编。没有新增 Java 方法实现、游戏侧 Python/Rust 运行时或 JVM 回退。

## 逻辑选集与实际存储

| 项目 | 本轮结果 |
| --- | ---: |
| 通过来源及依赖检查的新增逻辑类状态 | 33,779 |
| 复用的现有物理类状态 | 331 |
| 新增物理类状态 | 33,448 |
| 新增原版初始化汇编过程 | 28,995 |
| 新增静态引用字段存储 | 5,326 |
| 新增静态标量字段存储 | 12,700 |
| 为现有标量存储补充静态字段目录绑定 | 1 |

复用部分包含历史初始化对象中的 330 个本轮候选类，以及 `selected-dispatch` 已提供的 `Log4jProvider`。历史对象还有一个此前已进入逻辑选集的 `SystemMillisClock`，不再重复追加。`QueueLogAppender.MAX_CAPACITY` 复用原有标量存储，其原版初始化写入值为 250。

逻辑选集累计为 45,262 个原版类状态。这是类状态覆盖数量，不能换算为完整游戏进度。没有把类状态预设为已初始化，也没有用空方法替代原版 `<clinit>`。

普通引用根由 34,125 增至 72,899，原索引保持不变；静态字段目录由 32,432 行增至 50,459 行。现有的 87 个根区段、其中 77 个选定提供者区段及其 54,149 个引用槽保持原状，新增引用根位于现有普通根区段的尾部。

## 验证结果

- 对全部 33,779 个类重放来源检查，并独立抽查 91 个归档或系统类；拒绝 9 种常量、依赖、来源及旧状态损坏。
- 五个真实类的批量元数据输出与冻结的逐类实现逐字节相同，包括 DRBG、引用字段、标量字段和稀疏类 ID；拒绝 8 种元数据损坏。
- 对现有对象重放 155 个完整函数和 331 个类记录，并核对保留标量的零初始化存储；13 种操作码、重定位、权限及异常展开损坏均被拒绝。
- 四个新增或替换的组件各进行两次汇编，比较去除调试信息后的完整 COFF。最终映像含 542 个对象，替换 3 个、增加 1 个、保留 538 个。
- 对最终 EXE 重新物化全部 4 个改动对象及 6 个相关保留对象，并核对具名重定位闭包。没有宣称全部 542 个对象都在本轮重新物化。
- 定位新停点时，另行完整物化现有隐藏类内核及定义表，核对写入 Context 的实际指令和 39 项模板目录；该检查有独立回执。
- 原版 Main 入口隔离运行自然退出，退出码为 70；初始化及调用标记为 `1/1/0`，Main 尚未返回。资源清理标志为 7，原生错误和残留监视器计数为零。

只读硬件观察在新停点确认：DRBG 及其父类均已就绪，失败根为零，`PROP_NAME` 为原版字符串 `securerandom.drbg.config`，`serialVersionUID` 为 9。观察只修改调试寄存器，没有写入游戏代码、Context 或 Java 数据。

## 当前停点

首次异常路径发生在 `MethodHandles$Lookup$ClassDefiner.defineClass`，UID 47313、PC 57，对应 `JavaLangAccess.defineClass` 接口调用。现场捕获了完整的隐藏类定义参数及 876 字节的 `java/lang/invoke/LambdaForm$MH`：

- Class SHA-256：`01a161d133b16975483e1ffb69435f0c348c792a2bd8149d0c3d0f003e269dcf`。
- 入口：`invoke(Object,Object)Object`，另有原版 ClassData 初始化器和 `_D_0` 字段。
- 初始化请求为 1、定义标志为 10，使用 bootstrap LambdaForm 查询类与 ClassData。
- 该 Class 不在当前 39 个模板中，仍需实现其原版字段读取和 MethodHandle 调用语义；没有放行未知定义或伪造成功返回。

Context 种类 20 的写入属于当前隐藏类内核的未支持定义分支；此观察不证明已经构造可捕获的 Java 异常对象。新模板尚未接入或执行。

## 本地回执

生成物及原版输入不提交到 Git。回执位于忽略目录 `.boom/original-state-batch-v785-a/`：

- `qualified-source-a/verification.json`、`source-a/verification.json`：原始来源与逻辑选集。
- `retained-state-a/verification.json`、`retained-fragment-tests-b/verification.json`：保留存储和函数片段。
- `batch-source-tests-a/verification.json`、`batch-delta-tests-a/verification.json`：来源和元数据检查。
- `machine-b/verification.json`、`image-a/verification.json`：成对汇编及实际链接。
- `PE-a/verification.json`、`run-a/strict-reports.json`：最终 EXE 和未调试运行。
- `frontier-b/verification.json`、`next-source-stop-a.json`：DRBG 完成状态和下一处实际请求。
- `frontier-physical-a/verification.json`：保留的隐藏类内核、定义表及错误写入指令。

测试代码保留在 `tests/original_state_batch_source.py`、`tests/original_class_state_batch_delta.py` 和 `tests/retained_coff_fragments.py`。它们消费已锁定的本地原版输入及生成回执；开发对照和来源检查均保持各自验证范围。
