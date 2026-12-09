# 原版 PluginBuilderFactory 代理

实际生成的 `jdk.proxy2.$Proxy7` 已经自研字节码后端翻译为汇编，接入原版入口。当前程序完成第八个代理的真实定义与初始化，前七个代理和 InetAddress 工厂／SAM／原始数组返回均重新复核。

**完整游戏仍未启动。** 当前仍是隔离服务器入口开发前缀：System `111`、Main `000`，自然退出码 70，清理标志 7、native error 0；不代表完整帮助输出、客户端、世界、Vulkan 或游戏内性能验收。

上一阶段：[PluginFactory 代理](PLUGIN_FACTORY_PROXY.md)。

## 原始来源与接线

Classfile 实现 `org/apache/logging/log4j/core/config/plugins/PluginBuilderFactory`：2,679 字节，SHA-256 `226004564b2fa2ca0be75bb43a6bc8454db89b536d92fd01a913913469db6dd3`；7 个方法、4 个静态 Method 字段、286 字节完整原始 Code、14 行异常处理器。

原始请求位于 `Proxy$ProxyBuilder.defineProxyClass` 的 UID 50646、PC 122、CP 77。同次干净请求核对为 app loader 2、Module 66 `jdk.proxy2`、NULL ProtectionDomain。依次执行来源及 Module 绑定校验、完整 Code 分析和 emit、保留对象符号核对、配对汇编、元数据投影、链接与 PE 核验，再由原版代码完成定义及初始化；没有使用 JVM／GraalVM 回退或代写成功状态。

- 新 Class ID 116112，方法 UID 548985–548991，字段 ID 196534–196537。既有 named、normal、hidden 身份及 HCD 392 个 slot／49 个 template 保持不变。
- 使用 application policy7，保留 48 个潜在原始 provider 方法的部分闭包边界，不提升为完整执行闭包 policy4。
- 原始接口 Class 51142 已有 policy1、app loader 2 及 `[Object 4591, Annotation 4761]` 依赖，均保留并由实际定义流程提交。`Deprecated` 接口 4511 的 policy2 与其代理 116110 的 bootstrap policy6 也继续保留。
- 新接口名 String 常量有真实 canonical 绑定，增加 2 个缓存根 cell、1 个根 span。此前 `PluginFactory` 观察器重新投影到新名称目录；bootstrap `Deprecated` 观察器的完整来源重放不变。

## 实际验证范围

- 725 个唯一对象：替换 70 个、新增 13 个、保留 642 个。83 个变更组件包含 82 份独立配对汇编和 1 份自定义只读 COFF；核对全部变更对象的 PE 材化和命名重定位闭包，不声称所有保留对象都在本轮重新汇编。
- Source owner 451 个、overlay 196 个；类型／方法／字段容量 116113／548992／196538，RTYP 110227，STE 91,273 行；五种 Class 查询目录完整覆盖当前类型容量。
- 根共 107 个 span，selected 97 个、54,554 个 cell；普通静态根 73,005 个，Class／Module／loader 根 116,244 个。四个新静态字段、初始化失败根及两个字符串缓存根分别核对，没有混算。
- PE export 65,522 个，仅新增 `boom_named_PluginBuilderFactory_observe`；14 个新 Code 符号使用真实 COFF-public／MAP 绑定。
- 八个代理和各自依赖的定义条目均为 phase 2，八个 clinit 均为 2，canonical mirror 彼此不同，实际 Context 与原版返回一致。观察器仅在原版返回后读取结果，不调用定义 helper 或写 Java 状态。
- 243 项便携 Source／报告测试通过；当前编译器的 442 个 Rust／native 输入匹配。八个 named Class 完整重新 emit 后一致；七份旧 hidden Code 回执仍只保留原机器和行为范围，不冒充新执行。
- 113 个 owned SAM 表对 6,168 个派生候选独立重选，4,325 行及汇编不变。
- 当前程序中重新观测到同一工厂 receiver，以及同一类型 59000、长度 4、填充前全零的引用数组；kind／pending／深度平衡、失败根为空。原始 UID 51886 的完整 Context 不变；工厂／SAM 的诊断 UID／PC 会变化，未宣称完整 Context 不变。

上述测试不是竞争、callback 故障矩阵、完整原版或性能测试。辅助汇编／构建并行也不算游戏运行时多核优化证据。

## 下一实际请求与未完成项

首次 kind20 仍在 UID 50646、PC 122，现在对应 `jdk.proxy2.$Proxy8`，实现 `org/apache/logging/log4j/core/config/plugins/PluginBuilderAttribute`。Classfile 为 2,986 字节，SHA-256 `ac70d79947ea5d3134a3e5d3b4d1d775e81b1abe0f2cb7f5de67e5cf6ef06b84`；9 个方法、6 个字段、385 字节 Code、20 行异常处理器；同次请求为 app loader 2、Module 66。

本阶段结束时下一类仅完成实际捕获和来源核对；后续编译、接线与验证见 [PluginBuilderAttribute 代理](PLUGIN_BUILDER_ATTRIBUTE_PROXY.md)。相同 UID／PC 是通用定义调用位置，不能据此认定上一个代理仍失败，也不代表完整动态类行为已覆盖。

来源绑定的 JDK 时区资源自动准备、异常退出资源 drain、早期 hostname kind16 一致性、完整客户端／世界、汇编 Vulkan 及游戏侧多核／GPU／内存优化仍未完成。

## 本机回执与清理

产物在忽略目录 `.boom/plugin-builder-factory-proxy-v859-a/`：`intake-a`、`machine-b`、`namespace-source-a`、`loading-source-b`、`metadata-machine-a`、`machine-all-a`、`image-a`、`PE-a`、`run-a`、`cohort-verification-a.json`、`array-return-a`、`Code-replay-b`、`current-Code-qualification-b.json`、`source-owned-tables-run-b`、`frontier-source-a.json`。

112 个完整同字节的生成副本做硬链接去重，保守逻辑副本大小约 0.98 GiB，不作为实际卷释放量。保留源码、原版输入、存档、当前对象及必要回执；辅助进程均隐藏窗口。独立磁盘清理见[存储维护](STORAGE_MAINTENANCE.md)。
