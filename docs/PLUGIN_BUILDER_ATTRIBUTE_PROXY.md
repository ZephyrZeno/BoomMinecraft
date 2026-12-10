# 原版 PluginBuilderAttribute 代理

实际生成的 `jdk.proxy2.$Proxy8` 已经自研字节码后端翻译为汇编并接入原版入口。当前程序完成第九个代理的真实定义与初始化，前八个代理和 InetAddress 工厂／SAM／原始数组返回均重新核对通过。

**完整游戏仍未启动。** 当前是隔离服务器入口开发前缀：System `111`、Main `000`，自然退出码 70，清理标志 7、native error 0。完整帮助输出、客户端、世界、Vulkan 和游戏内优化仍待实现及验证。

上一阶段：[PluginBuilderFactory 代理](PLUGIN_BUILDER_FACTORY_PROXY.md)。

## 来源与执行

Classfile 实现 `org/apache/logging/log4j/core/config/plugins/PluginBuilderAttribute`：2,986 字节，SHA-256 `ac70d79947ea5d3134a3e5d3b4d1d775e81b1abe0f2cb7f5de67e5cf6ef06b84`；包含 9 个方法、6 个静态 Method 字段、385 字节完整原始 Code、20 行异常处理器。

同次干净请求位于原始 `Proxy$ProxyBuilder.defineProxyClass` 的 UID 50646、PC 122、CP 77；核对为 app loader 2、Module 66 `jdk.proxy2`、NULL ProtectionDomain。来源校验后，依次执行完整 Code 分析和 emit、保留对象链接符号核对、配对汇编、加载及元数据投影、链接和 PE 验证，再由原版代码实际完成定义及初始化。

- 新 Class ID 116113，方法 UID 548992–549000，字段 ID 196538–196543。既有 named、normal、hidden 身份和 HCD 392 个 slot／49 个 template 保持不变。
- 保留 application policy7 及 48 个潜在原始 provider 方法的部分闭包边界，不授予完整执行闭包 policy4。
- 原始接口 Class 51141 已有 policy1、app loader 2，以及 `[Object 4591, Annotation 4761]` 依赖；实际入口中该接口的定义 phase 为 2。原始 `Deprecated` 接口 4511 的 policy2、代理 116110 的 bootstrap policy6 继续保留。
- 新增接口名和 `sensitive` 两个 String 常量，使用真实 canonical 绑定，增加 4 个缓存根 cell、1 个根 span。根投影按实际字符串模型核对，不沿用上一代理的两个根 cell。
- 旧观察器来源由已发布观察器清单恢复并逐一重放，再投影当前名称目录；新观察器只在原版返回后读取结果，不定义类或写 Java 状态。

## 实际验证范围

- 738 个唯一对象：替换 71 个、新增 13 个、保留 654 个。84 个变更组件包含 83 份独立配对汇编和 1 份自定义只读 COFF，全部变更对象通过 PE 材化和命名重定位闭包核对。
- Source owner 464 个、overlay 209 个；类型／方法／字段容量 116114／549001／196544，RTYP 110228，STE 91,282 行。五种 Class 查询目录完整覆盖当前类型容量。
- 根共 108 个 span，selected 98 个、54,558 个 cell；普通静态根 73,012 个，Class／Module／loader 根 116,245 个。六个静态字段、初始化失败根与四个字符串缓存根分别核对。
- PE export 65,523 个，仅新增 `boom_named_PluginBuilderAttribute_observe`；18 个新 Code 符号使用真实 COFF-public／MAP 绑定。
- 九个代理及其依赖定义条目均为 phase 2，九个 clinit 均为 2，canonical mirror 彼此不同，并共享实际原版 Context 和返回结果。
- 243 项便携 Source／报告测试通过。当前编译器的 442 个 Rust／native 输入匹配，九个 named Class 完整重新 emit 后一致；七份旧 hidden Code 回执只保留原机器及行为范围。
- 113 个 owned SAM 表对 6,169 个派生候选独立重选，4,325 行及汇编保持一致。
- 当前程序再次观测到同一工厂 receiver 和同一类型 59000、长度 4、填充前全零的引用数组。kind／pending／深度平衡、失败根为空；原始 UID 51886 的完整 Context 不变。工厂／SAM 的诊断 UID／PC 会变化，未宣称完整 Context 不变。

这些结果未覆盖完整原版、竞争、callback 故障矩阵或性能验收。构建辅助进程的并行执行也不算游戏运行时多核优化证据。

## 下一实际请求

本节描述时区资源尚未准备时的历史运行。后续[启动前资源自动准备](JDK_RUNTIME_RESOURCES.md)已进入此前未覆盖的 CRC32 路径，当前实际首次缺口以该文档为准；下面捕获的代理保留为后续候选。

首次 kind20 仍在 UID 50646、PC 122，现在对应 `jdk.proxy1.$Proxy9`，实现 `java/lang/annotation/Documented`。Classfile 为 2,611 字节，SHA-256 `0e26b364c18e319b069cbfbcef0deef39ca3edabc010d2141f1355b14981a9a2`；7 个方法、4 个字段、286 字节 Code、14 行异常处理器。同次请求为 bootstrap loader 0、Module 65 `jdk.proxy1`、NULL ProtectionDomain，后续应按该来源核对 bootstrap profile。

下一类仅完成捕获和来源核对，尚未分配全局 ID、编译或接入图。来源绑定的 JDK 时区资源自动准备、异常退出资源 drain、早期 hostname kind16 一致性、完整客户端／世界、汇编 Vulkan 和游戏内多核／GPU／内存优化仍未完成。

## 本机回执与清理

产物位于忽略目录 `.boom/plugin-builder-attribute-proxy-v860-a/`：`intake-a`、`machine-b`、`namespace-source-a`、`runtime-source-b`、`loading-source-b`、`metadata-machine-a`、`machine-all-a`、`image-a`、`PE-a`、`run-a`、`cohort-verification-a.json`、`array-return-a`、`Code-replay-a`、`source-owned-tables-run-b` 和 `frontier-source-a.json`。

此前元数据进程及工具句柄消失时，`runtime-source-a` 仅有部分输出，未作为完成证据。保留已核验的成员元数据后，在独立 `runtime-source-b` 中续建并完成验证；根数量断言的失败记录也保留。生成副本按完整字节和摘要做硬链接去重，源码、原版输入、存档、当前对象与必要回执保留；辅助进程均隐藏窗口。独立磁盘清理见[存储维护](STORAGE_MAINTENANCE.md)。
