# 自研分派表中的 SAM 覆盖与失效边界

在[构造引用接入](REFERENCE_CONSTRUCTOR_COHORT.md)时，完整 SAM 覆盖检查发现 60 个生成类缺少已选原版普通调用表，涉及三个接口。其中两个接口已有真实原版调用者；第三个 `czn$a.create(Lcyo;)Lcyq;` 由此前生成的方法引用代码调用。

原始服务端 Jar 扫描没有找到对第三个接口的直接调用，但已保留的生成 Class 中有一条真实 `invokeinterface`，对应汇编调用 `boom_handle_invoke_252460_1`。因此这里使用已有的自研声明分派表，不伪造原版 Java 调用位置。

## 当前命名空间必须重新选择接收者

新增生成类会改变旧方法引用的接收者集合。已有 113 张自研实例分派表须按完整当前命名空间重新生成，不能只为新构造引用追加一张局部表。

本轮保留全部 113 个原始声明，候选派生类从 5,001 个增加到 5,579 个，表中共有 4,325 行和 470 个目标。原始布局候选与全部保留、隐藏和新增生成类一同参与选择，不按当前是否执行或目标是否已选择来删减接收者。

Rust 生产器和独立原始 Class 读取器分别计算结果。旧表的全部接收者行保持原值和顺序，旧的 113 个调用过程保持完整来源文本一致。只有新命名空间证明成立时，新的覆盖资格才有效。

这个边界同样适用于后续类加载与模组变换：类身份、布局、方法、加载器或命名空间发生变化后，需要重新生成和验证，不能复用旧接收者集合。

## 覆盖资格与物理接入分开核验

[SAM 覆盖接口](../scripts/normal-lambda-source-owned-sam-dispatch.py)先独立重放完整分派表，再核对候选 Class、方法编号、原始公共抽象声明及真实生成 SAM 入口。覆盖检查使用原版调用表与合格自研声明表的并集，仍要求每一个候选 SAM 都有完整表覆盖。

自研表保留独立符号和来源类型，不占用或冒充原版数字表编号。此处新增的 14 个 SAM 由既有自研声明表覆盖；其余需要真实原版表的接口仍须补入原始调用方法。

来源覆盖不会自动成为游戏执行成功。实际对象替换、根注册、目录更新、完整链接、PE 核对和原版入口执行已随[构造引用接入](REFERENCE_CONSTRUCTOR_COHORT.md)完成；实际业务 SAM 和完整游戏执行仍需分别验证。

本轮完整运行时目录投影已通过，19 个模块均已扩展，全部旧过程来源文本保持一致。严格覆盖检查同时核对原版表和当前自研表，覆盖本批全部 578 个 SAM；不因某个接口没有原版直接调用位置而省略生成类。来源回执为 `runtime-source-a/verification.json` 和 `source-owned-coverage-a.json`，实际所有者见 `context-current/verification.json`；不把来源覆盖记作业务 SAM 执行成功。

这 19 个模块随后完成 38 次实际／规范汇编，完整非调试 COFF、符号及重定位比较通过，回执为 `runtime-machine-a/verification.json`。三项注册器容量 EQU 有意更新并重新汇编，不据来源过程文本一致声称其旧机器指令立即数也保持不变。

## 已验证范围

- 113 张表经完整原始 Class 选择重放；与九张可对照原版表的原始接收者前缀匹配，并通过九项篡改拒绝检查。
- [覆盖检查](../tests/normal_lambda_source_owned_sam_dispatch.py)核对全部旧表前缀和当前候选，拒绝六项命名空间、方法身份、访问标志、目标和接收者删减错误。
- 实际与规范对象通过完整非调试 COFF、符号及重定位比较。
- 原生分派检查通过 9,428 个用例，执行实际表对象、调用封装与汇编分派内核；Java 目标与类型服务是受控对照。该结果不表示原版构造函数业务或完整游戏已执行。

本地回执位于忽略目录 `.boom/reference-constructor-cohort-v780-a/`：`source-owned-SAM-inspection-a.json`、`retained-generated-SAM-callers-a.json`、`source-owned-tables-a/verification.json`、`source-owned-table-tests-a/verification.json`、`source-owned-SAM-tests-a/verification.json`、`source-owned-table-machine-a/verification.json` 和 `source-owned-native-tests-a/verification.json`。
