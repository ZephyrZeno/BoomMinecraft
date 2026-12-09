# 原版 PluginFactory 代理

本阶段把实际生成的 `jdk.proxy2.$Proxy6` 通过自研字节码后端翻译为汇编，接入原版入口。当前程序完成第七个注解代理的真实定义与初始化，前六个代理和 InetAddress 工厂／SAM／原始数组返回均重新核对通过。

**完整游戏仍未启动。** 本次验证是隔离服务器入口的开发前缀：System `111`、Main `000`，自然退出码 70，清理标志 7、native error 0。没有完成原版帮助输出、客户端、世界或游戏内性能验收。

上一阶段：[Deprecated 代理及原始接口定义](DEPRECATED_PROXY.md)。

## 来源与实现

实际 Classfile 为 `jdk.proxy2.$Proxy6`，实现 `org/apache/logging/log4j/core/config/plugins/PluginFactory`：2,665 字节，SHA-256 `d5c94ebdc6154c9151b329c1a469980c1115ebbc0e036536874e399711102ffe`；包含 7 个方法、4 个静态 Method 字段、286 字节完整原始 Code 和 14 行异常处理器。

请求来自原始 `Proxy$ProxyBuilder.defineProxyClass` 的 UID 50646、PC 122、CP 77。同次干净请求核对为 app loader 2、Module 66 `jdk.proxy2`、NULL ProtectionDomain；使用 application policy7，不套用前一阶段的 bootstrap policy6，也不把部分 provider 闭包提升为完整执行闭包。

流程为：捕获并锁定原始字节与 loader／Module／包绑定 → 自研后端分析和 emit 全部 Code → 核对保留对象的真实链接符号 → 配对汇编 → 投影加载、成员、反射及根目录 → 链接并验证 PE → 由原版入口实际定义与初始化。观察器仅在原版入口返回后读取结果，不代替定义流程或写入 Java 状态。

- 新 Class ID 为 116111，方法 UID 548978–548984，字段 ID 196530–196533；原有 named、normal 和 hidden 身份不变，不增加 HCD slot 或 template。
- 原始接口 Class 51145 已在选择和定义目录中，保留其 policy1、app loader 2、Module 44 及原始来源；生成代理属于动态 Module 66，两者不混用。
- 保留原始 `Deprecated` 接口 4511 的 policy2 及 `[Object 4591, Annotation 4761]` 依赖，前一代理 116110 仍为 bootstrap policy6；没有删除旧观察依赖来绕过缺项。
- 新增的接口名 String 常量使用真实来源和 canonical 绑定，增加 2 个缓存根 cell、1 个根 span；不使用上阶段“零新增字符串根”的特殊情况。

## 实际图与验证

- 712 个唯一对象：替换 69 个、新增 13 个、保留 630 个。82 个变更组件包含 81 份独立配对汇编与 1 份自定义只读 COFF；全部变更对象通过 PE 材化及命名重定位闭包核对，不声称所有保留对象都在本轮重新汇编。
- 当前 Source owner 438 个、overlay 183 个；类型／方法／字段容量 116112／548985／196534，RTYP 110226，STE 91,266 行；五种 Class 查询目录完整覆盖当前类型容量。
- 根共 106 个 span，selected 为 96 个、54,552 个 cell；普通静态根 73,000 个，Class／Module／loader 根 116,243 个。静态根增量来自四个真实字段及一个初始化失败根，另有上述两个字符串根 cell。
- PE export 65,521 个，仅新增 `boom_named_PluginFactory_observe`；14 个新代理 Code 符号采用真实 COFF-public／MAP 绑定，不占用额外 export。
- 七个代理的定义条目及其依赖均为 phase 2，七个 clinit 均为 2；canonical mirror 彼此不同，并共享实际原版 Context 与返回结果。没有预置定义或初始化成功状态。
- 243 项便携 Source／报告测试通过；当前编译器的 442 个 Rust／native 输入保持匹配。七个 named Class 重新完整 emit，结果一致；七份旧 hidden Code 回执仍只保留原验证范围，不冒充本轮新机器／行为测试。
- 113 个 owned SAM 表对 6,167 个派生候选独立重选，4,325 行和汇编保持一致。
- 在当前程序重新观测到同一个 InetAddress 工厂 receiver，以及同一个类型 59000、长度 4、填充前全零的引用数组。工厂、SAM 与原始 UID 51886 的 kind／pending／深度平衡，失败根为空。原始目标的完整 Context 保持不变；工厂／SAM 的诊断 UID／PC 会变化，不声称完整 Context 不变。

48 个潜在原始 provider 方法仍属于部分闭包依赖。便携测试和上述原生观察不等于竞争、callback 故障矩阵、完整原版或性能测试。

## 下一实际请求

当前首次 kind20 仍位于 UID 50646、PC 122，但现在对应新的真实生成类 `jdk.proxy2.$Proxy7`，实现 `org/apache/logging/log4j/core/config/plugins/PluginBuilderFactory`。不是把相同调用位置误认为上一代理仍失败，也不是声称 `JavaLangAccess.defineClass` 的全部行为已经覆盖。

下一 Classfile 为 2,679 字节，SHA-256 `226004564b2fa2ca0be75bb43a6bc8454db89b536d92fd01a913913469db6dd3`；7 个方法、4 个字段、286 字节 Code、14 行异常处理器；同次请求为 app loader 2、Module 66。本阶段结束时仅捕获并核对来源；后续编译、接线与实际验证见 [PluginBuilderFactory 代理](PLUGIN_BUILDER_FACTORY_PROXY.md)。

启动流程自动准备来源绑定的 JDK 时区资源仍未完成，冻结 java.home 缺少 `lib/tzdb.dat` 的问题未用手工复制掩盖。异常退出资源 drain、早期 hostname kind16 一致性、完整客户端／世界、汇编 Vulkan 及游戏侧多核／GPU／内存优化仍未完成。

## 本机回执与清理

完整产物位于忽略目录 `.boom/plugin-factory-proxy-v858-a/`：`intake-a`、`machine-b`、`namespace-source-a`、`loading-source-b`、`metadata-machine-a`、`machine-all-a`、`image-a`、`PE-a`、`run-a`、`cohort-verification-a.json`、`array-return-a`、`Code-replay-a`、`source-owned-tables-run-b` 和 `frontier-source-a.json`。

该阶段完成后，111 个完整同字节的生成副本做硬链接去重，保守逻辑副本大小约 0.98 GiB；不把它作为实际卷释放量。源码、原版输入、存档、当前对象与必要回执保留，辅助进程全程隐藏窗口。此前独立磁盘清理另见[存储维护记录](STORAGE_MAINTENANCE.md)。
