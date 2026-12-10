# CLDR 与 JRE locale provider 的混合 Lambda 工厂

本轮把 **8 个原版 Lambda 工厂**的来源绑定汇编接入实际程序，同时补齐原版实现 UID 150176 的 Java Code。746 对象镜像已通过变更对象的 PE 验证并执行原版入口。**完整原版、客户端和世界尚未完成，原版 Main 仍未进入。**

## 实现范围

- 原版 CLDR Class 16759 的 CP7、46、58、65、84、94、106，以及 JRE Class 16815 的 CP305，共用一个连续的新类账本。5 个静态工厂和 3 个捕获宿主、调用自身私有实例方法的 REF5 工厂分别按已有规则验证；没有把私有方法改成 public，也没有伪造 REF7 归一化。
- 新的 mixed Source 适配器逐条重放原始 Class、调用方 Code、CP、bootstrap、loader/module 和隐藏 nestmate 访问合同，再独立验证实际生成的 Classfile。它使用私有函数及模块副本，保留已有 9 个命名代理、普通 Lambda 与隐藏类账本。
- 新增 8 个生成类、24 个生成方法和 4 个引用捕获字段。UID 150176 `lambda$createSupportedLocaleString$13(String)String` 的原版 Code 及 6 个汇编过程单独选择；没有新增替代 native 或使用 JVM 回退。
- 栈帧、反射成员、Class 查询、常量池、签名消费者、Unsafe、Class 归档、StackWalker、分派与根目录同步投影。类查询的两个 lexical 目录与成员表逐字一致后复用，避免重复物理 owner。
- 原版 4 个新分派调用约束引用已有表，完整原始表及负载保持不变。新的 retained-table Source 工具显式支持“有新约束、无新表”，仍核对原始 CP/Code、表来源和当前唯一物理 owner；未选目标不被当作实现完成。
- 8 个 Class 失败根注册到实际汇编根消费者；执行前均为零，Class 描述符均未初始化。普通静态根仍为 73,063；总根跨度 109、选择跨度 99、选择单元 54,566，Class/module/loader 根 116,253。原版与生成方法的 STE ROM 共 91,375 行。

本轮实际图替换 65 个对象、增加 4 个、保留 677 个，共 746 个；472 个来源 owner 全部指向实际链接对象，包括更新后的常量池 ROM。旧数字 ID 前缀和运行时 DLL 保持原值。游戏执行部分使用汇编，Python/Rust 仅用于来源验证和构建。

## 验证范围

- 68 组汇编单元分别执行两次独立 ML64 汇编；完整非调试 COFF、符号与重定位比对通过。输入汇编可以共享只读存储，两个对象文件独立生成。另一个常量池 ROM 单元使用完整自定义只读 COFF 重放与独立对象比对。
- 实际镜像的 69 个变更对象完成 PE 材化与命名重定位闭包检查，核对 8 个 Class 的初始状态、失败根地址，以及完整选择根目录。该检查没有宣称重新完整材化全部 746 个保留及变更对象。
- 45 个 portable unittest 方法通过，覆盖 mixed 适配器、混合栈帧与 Class 查询；其中使用 mock 隔离接口边界。真实合同验证单独核对本批 8 条原版输入和生成 Class，不把 mock 用例计作原版执行。
- retained-dispatch 的真实输入 CLI 验证包含 14 类拒绝检查；Class 查询实际输入包含 18 类拒绝检查。错误的来源、表裁剪、错误 owner、缺失 PUBLIC、私有访问或账本边界均须拒绝。
- 现有 113 张 compiler-owned SAM 表按全部 6,177 个生成候选重新选择，原有 4,325 行及实际汇编保持一致。其工具重新通过格式、4 项单元测试和构建；主编译器 443 个 Rust/native 来源输入及工具摘要重新核对。

这些证据证明本批来源、机器数据与实际执行范围；没有证明游戏多核加速、Vulkan 游戏渲染或完整游戏启动。

## 实际入口边界

自动启动流程核对并准备时区资源后，隐藏执行真实 EXE。本次自然退出 **70**，System 为 `111`、Main 为 `000`、cleanup 为 7、native error 为 0，标准错误为空。全局首次诊断行为 0。

最新原版 Context 为 kind **20**、UID **67882**、PC **17**、depth 0、pending 0。原始 Classfile 映射到 `java/util/concurrent/ConcurrentHashMap.putVal(Object,Object,boolean)Object` 的 CP98 `Object.hashCode()I` 虚调用。当前原版方法、虚调用入口和 Object native provider 均存在，新增 8 个接收者的分派行也存在且 error 为 0。实际接收者、所选目标及首次写入 kind 20 的位置尚未观测，不能把它定性为缺实现或工厂回归；下一步先补齐这些观测证据。

## 本机回执

忽略目录 `.boom/cldr-lambda-v865-a/` 保存 `factory-source-a`、`metadata-source-a`、各消费者来源及独立机器比对、`image-a`、`PE-a`、`run-a`、`native-observation-a.json`、`next-source-a.json` 和统一最终核验。第一次发布归属检查发现常量池 ROM 的旧 owner 引用，已由独立恢复回执纠正，没有重复链接或隐去失败记录。

上述生成物与原版输入只保留在本机忽略目录，不提交到 Git。历史阶段见[原版 CLDR 执行闭包](CLDR_ORIGINAL_CODE.md)。

本轮还合并 68 份字节相同的汇编输入存储，回收约 0.87 GiB；所有路径与摘要保持原值，独立对象文件和验证回执保留。
