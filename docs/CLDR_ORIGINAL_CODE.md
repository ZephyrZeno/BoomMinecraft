# 原版 CLDR locale provider 执行闭包

此页记录 v864 阶段。后续 8 个工厂的实际接入与当前入口边界见 [CLDR 混合 Lambda 工厂](CLDR_MIXED_LAMBDAS.md)。

原版 CLDR locale provider 及其依赖新增 **68 个 Java 方法、13 个 Class 状态**，已由自研后端的来源绑定汇编接入实际对象图。新的 **742 对象**镜像已执行原版入口，首次停点从 CLDR 类初始化缺口前进到构造器中的 Lambda 工厂。**原版 Main 尚未进入，完整原版、客户端和世界仍未完成。**

## 实现范围

- 原版 Class 16759 `sun/util/cldr/CLDRLocaleProviderAdapter` 的 `<clinit>()V`、构造器及可达依赖按原始 Classfile、Code 和常量池选择。保留全部旧来源事实，没有改写原版方法、增加替代 native 或使用 JVM 回退。
- 68 个方法共投影 184 个汇编过程。方法体来自已绑定原版 Class/Code 的自研后端缓存，并独立重放核对；本轮没有把这批方法描述为由当前 Rust 编译器重新生成。
- 原版构造器调用目录、45 个分派调用点、10 个分派表、55 个分派数据片段、5 组异常处理数据与 3 个 Class 字面量同时纳入来源检查。新增表引用的原版方法及构造器闭包已检查；没有宣称整个原版所有待选目标都已闭合。
- 48 个新增静态字段包含 38 个引用字段和 10 个标量字段。引用字段及 13 个 Class 失败根使实际普通静态根从 73,012 增至 **73,063**；同步更新 Unsafe 静态字段目录。Class/module/loader 根仍为 116,245 个，总根跨度仍为 108 个。
- 原版栈帧 ROM 增加这 68 个方法，现为 **91,350 行**，旧行及其负载保持原样。13 个 Class 描述符在执行前均为未初始化状态，新增根单元为零；没有预填初始化成功状态。
- 退休 19 个已补齐的旧诊断入口。仍缺少的 **8 个原版 invokedynamic 工厂**通过正式诊断来源检查追加明确停点；保留其他未实现入口的停止行为。

实际图替换 5 个对象、增加 3 个、保留 734 个，共 742 个对象；468 个来源单元、213 个 overlay 组件均唯一归属。原版数字 ID、当前 9 个命名代理、隐藏类账本、运行时 DLL 及 65,523 个 PE exports 保持原值。游戏执行路径使用汇编，Python/Rust 工具只负责开发和启动编译阶段。

## 验证范围

- 新增或替换的 8 个来源单元各执行两次独立 ML64 汇编，16 个对象文件独立生成；完整非调试 COFF、符号和重定位比较通过。相同输入汇编可共享只读存储，没有共享对象冒充独立汇编。
- 8 个变更对象的完整 PE 材化与命名重定位闭包通过，检查实际 742 对象链接图、根表和未初始化 Class 描述符。
- Class 状态批量验证工具移除与批次无关的固定 Class 样例，支持 `--all-classes`，并允许引用或标量字段形状缺席。本批 13 个 Class 全部与冻结的逐 Class 实现比较，完整旧来源逆变换、旧映射行及根前缀一致，8 类错误输入被拒绝。
- 对 8 个原版协议停点检查 Class/CP、调用方 Code、bootstrap、标准行布局及完整旧来源逆变换；5 项正向检查和 13 类拒绝检查通过。
- 39 项可移植 unittest 通过，实际用例来自栈帧、Unsafe 静态字段和组件选择三个模块。其他以命令行运行的验证分别记录，不把仅导入模块计作执行了测试。
- 当前编译器的 443 个 Rust/native 来源输入和工具摘要重新核对一致，保留其此前通过的 22 项来源测试和 61 项 emitter 测试结果；本轮没有重复构建未改变的编译器。

这些检查验证原版代码接入、数据与机器图一致性，尚未证明游戏内多核加速、Vulkan 渲染或完整游戏启动。

## 实际运行与下一停点

正式开发启动命令自动核对并复用时区资源后，隐藏启动实际 EXE。程序自然退出 86，System 为 `111`、Main 为 `000`、cleanup 为 7、native error 为 0，标准错误为空。九个命名代理的当前 clinit 状态为 `[2,2,2,0,0,0,0,0,0]`。

最新原版 Context 为 kind `0xB001`、UID **149652**、PC **4**、depth 0、pending 0；对应 CLDR 构造器中的 **CP7** `invokedynamic ()Ljava/security/PrivilegedExceptionAction;`。全局首次诊断与主 Context 映射均指向行 **138337**，映射错误为 0，行内容与原始 Classfile 和当前汇编停点一致。

下一批是 CLDR 的 7 个及 JRE locale provider 的 1 个 Lambda 工厂。来源核对表明可使用已有 5 个静态工厂规则和 3 个捕获私有实例方法的规则，仍需完成组合账本、实际机器接入和运行验证；另需补齐原版实现 UID 150176 的 Code 闭包。没有将来源资格检查当作工厂已经运行成功，也没有把 13 个新增 Class 的执行前 PE 检查当作其初始化均已完成。

## 本机回执

忽略目录 `.boom/cldr-locale-provider-v864-a/` 保留：

- `original-code-d`：最终原版选择、来源差分、方法体投影及 8 个显式协议缺口。
- `components-source-a`、`components-machine-a`：数据投影、旧来源逆变换与 8 组独立配对汇编。
- `class-state-tests-e`、`protocol-tests-a`、`regressions-b`：13 个 Class 全量比较、协议检查及 39 项 unittest。
- `image-a`、`PE-a`、`run-a`、`native-observation-a.json`：实际链接图、PE 核对、资源准备后的原版执行和报告。
- `next-source-a.json`、`lambda-intake`：原版 CP7 停点定位及 8 个工厂的来源合同；工厂尚未安装。
- `final-verification-a.json`、`current-source-owners.json`、`current-components-a.json`、`current-hand-view-a.json`：统一核验与当前有效来源上下文。

先前轮次的选择、构造器闭包拒绝和测试修正记录按历史范围保留。源码、原版输入和存档保留；辅助进程隐藏窗口。
