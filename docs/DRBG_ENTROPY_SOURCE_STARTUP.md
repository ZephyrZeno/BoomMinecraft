# DRBG 熵源工厂与整型参数接入

实际原生入口已越过 `AbstractDrbg.<clinit>` 的 PC 12 熵源工厂停点，进入后续配置过程。只读观察确认，真实原版静态字段 `AbstractDrbg.defaultES` 已保存新生成类的对象，该类状态为已初始化。**完整游戏启动、世界创建、汇编 Vulkan 及游戏内多核/GPU/内存优化仍未完成。**

前一实际基线见 [PrivilegedAction 工厂接入](DRBG_PRIVILEGED_ACTION_STARTUP.md)。本轮没有使用 JVM/GraalVM 回退，也没有替换原版熵源实现的业务逻辑。

## 翻译与接口调用

原始站点为 `sun/security/provider/AbstractDrbg` 的常量池项 321。SAM 为 `EntropySource.getEntropy(IIIZ)[B`，对应三个整数和一个布尔参数，结果为字节数组；静态实现是 UID 141173、`lambda$static$0(IIIZ)[B`。

现有精确原始类型 API 已支持 Class 序列化及独立字节码验证，本轮将它接入受限的汇编执行规则：

- 引用捕获、精确 `I`/`Z` 动态参数、引用结果；引用参数可保留已有的检查转换。原始类型参数不做装箱或数值类型转换，其他原始类型形状继续明确拒绝。
- 实际 Class 使用对应局部变量的 `iload`，汇编按原始参数顺序读取 32 位整数及布尔低位，保留每次加载和调用的真实 PC。
- 复用现有正常方法入口、类初始化、调用深度、Context 错误传播和清理模板。首个错误不得被清理过程覆盖，参数区不得覆盖清理或 Trace 存储。
- 成员元数据通过专门的类型化参数适配器，绑定同一 Class 验证器和完整索引读取器；旧模块的引用参数入口保留原有边界。

生成类类型编号为 116029，三个方法编号为 548769–548771，没有捕获字段。另通过原有自研后端补入一个原版 Java 方法及其完整入口、方法体，缓存 Class、Code 和汇编逐项核对；未增加原版类状态或 Java native 实现。

接口的原始访问标志为 `0x601`，接口本身是 `public`。原始调用表 29835 尚未进入实际图，其原版接收者集合为空。本轮按完整原始表接入，再加入真实生成类及 SAM 目标；没有虚构原版接收者、实现或调用者，也没有放宽访问权限。

## 验证范围

- 实际生成汇编通过 103 个受控原生用例。整数测试包含不同参数位置、非零高 32 位、符号边界和布尔低位；同时覆盖空上下文、已有异常、深度限制及清理时的首个错误保留。对照被调用者和堆服务不计作原版业务执行。
- 来源测试重放 Class、完整汇编和失败存储，保留四个旧标量谓词类的检查，拒绝 11 种变更；额外拒绝错误加载指令、错误局部变量及六种未支持的原始参数类型等九种变更。
- 空原版接口表独立重放通过，拒绝四种重复或身份错误；113 张编译器拥有的接口表覆盖全部 6,085 个生成候选，输出的 4,325 行保持原样，独立检查拒绝九种损坏。
- 实际图包含 553 个对象：替换 60 个、新增三个、保留 490 个，源码所有者为 271 个。62 个汇编单元通过成对完整 COFF 比较，另一个常量池 ROM 由确定性写入器生成并核对旧内容。
- 主 PE 检查完整物化 63 个改动对象和四个相关保留对象，验证重定位闭包、初始 BSS、节权限及展开信息。停点来源另行物化保留的 DRBG 原版代码对象；合计 68 个不同对象，没有宣称全部 553 个对象均重新物化。
- 未调试入口自然退出，退出码 86，没有超时。Main 标记为 `1/1/0`，清理标志为 7，原生错误与残留监视器为零。

只读观察在首次错误时读取 `defaultES` 的实际存储：对象类型为 116029，生成类描述符状态为 2；PE 初始状态检查则为 0。这证明真实工厂已创建对象、完成类初始化并写入原版静态字段，没有预置初始化成功。它不证明熵源 SAM 或原版目标 UID 141173 已在此次入口运行中执行；其参数行为由受控原生用例验证。

## 当前原版停点

首次错误发生在 `AbstractDrbg.configure(SecureRandomParameters)V`，UID 141169、PC 332、深度 20、Context 种类 45057、待抛引用为零。原始指令是常量池项 287 的 `invokevirtual chooseAlgorithmAndStrength()V`；实际诊断目标为 `AbstractHashDrbg.chooseAlgorithmAndStrength()V`，UID 141183，其 438 字节原版 Code 尚未进入选集。

它属于构造器调用的配置过程，不能写作构造器自身的 PC 332。最终退出报告中的 UID 67129、PC 0 属于之后的时间点，不能替代首次错误现场。DRBG 构造器及完整游戏仍未返回完成。

原版可见栈帧 ROM 为 90,625 条，完整 Trace 元数据为 518,979 行。两者属于不同范围，都不是游戏执行覆盖率。普通引用根仍为 72,913 个，新增一个生成类失败根；完整根快照共 90 个跨度。

下一步补入算法与强度选择的真实原版方法，并检查同一分派域内其他未选择目标的依赖。不得把接口表、工厂、受控用例或 Main 已调用记作完整原版启动。

本地回执位于忽略目录 `.boom/drbg-entropy-source-v790-a/`：

- `source-a/verification.json`、`source-tests-a/verification.json`、`code-machine-a/verification.json`、`native-tests-a/verification.json`：生成类及参数翻译。
- `original-code-b/verification.json`、`original-code-machine-a/verification.json`、`frames-machine-b/verification.json`：原版目标和栈帧。
- `original-SAM-tables-source-a/verification.json`、`original-SAM-tests-a/verification.json`：原始空接口表。
- `runtime-machine-a/verification.json`、`consumers-machine-a/verification.json`、`image-a/verification.json`、`PE-a/verification.json`：实际图及物化范围。
- `run-a/strict-reports.json`、`frontier-b/verification.json`、`frontier-b/default-entropy-source.json`、`next-source-stop-a.json`：真实运行、静态字段存储和下一原版停点。

原版输入、生成物和临时脚本不提交到 Git。历史清理仍待处理：自动审批以 `blocked by policy` 拒绝六个旧产物的删除，没有删除或计入回收空间。
