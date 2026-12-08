# 生成类的批量方法体依赖

在[普通生成类编译](NAMED_GENERATED_CLASS_COMPILATION.md)之后，新增了从编译结果自动提取原版方法根的正式来源工具，并将代理类报告的 48 个缺失目标交给既有依赖选择器批量展开。两批共新增 374 个原版 Java 方法、1140 个汇编过程，均已实际配对汇编。**这些对象尚未链接，运行时仍是上一轮实际图，代理类与完整游戏启动均未完成。**

## 自动提取与校验

[`generated-provider-roots-source.py`](../scripts/generated-provider-roots-source.py) 的 `discover` 接收已完成类型验证的生成类编译结果、锁定的原始类目录和类字节读取接口。它从完整分派来源中提取缺失目标，核对编译器报告的依赖集合，拒绝遗漏、重复、非分派目标、互相矛盾的声明和虚假的“方法体已提供”标记。

每个目标再次核对原始 Class 哈希、加载器、方法归属、声明槽、访问标志、名称、描述符和 Code 哈希。没有 Java Code 的 native 或 abstract 声明必须进入独立提供者路径，不会生成虚构 Java 实现。默认读取来源回执时检查文件摘要；调用者仍须保证输入来自同一不可变来源版本。

本轮实际 48 条根记录全部由正式工具重新提取，与批量选择器输入逐项一致。这些根原有 Code 共 3477 字节，没有手工维护 UID 清单。工具只提供构建输入，不代表递归依赖已经闭合，也不负责运行时加载器、模块、访问权限或类定义准入。

## 两批机器码验证

第一批从这 48 个根递归选择出 207 个原版方法及 17 个类静态状态；第二批从其 54 个延迟方法目标继续选择出 167 个方法及 11 个类静态状态。旧来源事实保持不变，第二批明确以前一批的未链接来源计划为前缀，未把它描述为实际已安装对象。

原始 Code 投影沿用自研编译器已有的来源缓存，并独立核对原始类和 Code。两批分别生成完整汇编单元，各执行实际与规范两次 ML64 汇编；完整非调试 COFF、符号与重定位一致。输入汇编共享存储，两个对象文件分别生成。28 个类静态状态目前也只是来源计划，没有发布到运行时。

[`来源测试`](../tests/generated_provider_roots_source.py)共 9 项通过，覆盖真实目标保留、依赖遗漏与重复、非目标与假就绪声明、原始类或 Code 被改写、方法归属冲突、native 目标隔离、运行时成功标志拒绝、空依赖集和默认文件摘要校验。没有因本轮纯构建工具变更重复执行游戏或登录测试。

## 尚未闭合的部分

两批来源计划合并后仍保留：

- 15 个 Lambda `invokedynamic` 调用点。对现有来源规则的检查得到 11 份生成类文件，另外 4 项保留具体规则拒绝原因；这些类尚未分配身份、编译为机器码或接入运行时。
- 4 个 native 声明：`java.lang.reflect.Array.getLength`、`Array.get`，以及 JNA 的 `Native.getLastError`、`Native.createNativeCallback`。本轮没有新增这些接口的运行时实现。
- 167 个新的延迟分派方法目标；尚未宣称递归依赖固定点已经达到。

后续还须处理这些依赖，以及新静态状态、Class literal、分派/异常/字符串拼接数据、构造器目录和帧元数据。普通代理类自身的 TYPE、字段、初始化、模块和定义事务接入也仍待完成。已有机器码不会自动使原先的准入回执或命名空间失效边界变为通过。

实际运行权威状态仍是 [NULL 加载器定义路径](BOOTSTRAP_CLASS_DEFINITION.md)：596 个对象、316 个元数据所有者，Main 为 000。本轮没有新 LINK、PE 或原版入口运行，没有新增世界、客户端、汇编 Vulkan 或游戏内多核/GPU/内存优化成功证据。

本地 `.boom/proxy-provider-code-v822-a` 的主要回执为 `formal-root-replay-a.json`、`original-code-a/verification.json`、`original-code-b/verification.json`、`Code-machine-a/verification.json`、`Code-machine-b/verification.json`、`lambda-discovery-a/verification.json` 和 `checkpoint-a.json`。构建辅助进程均无窗口启动，输出保留在日志中。
