# 原版 PluginAliases 代理：完整 Code 与运行时接线

本阶段把实际生成的 `jdk.proxy2.$Proxy4` 接入自研汇编图。原版入口完成第五个代理的定义和初始化，并再次通过前四个代理及地址数组工厂的验证。

**仍未完成完整原版启动。** 当前仅验证隔离的原版服务器入口开发前缀：System 阶段为 `111`，Main 阶段为 `000`，自然退出码为 70；没有进入客户端或世界，也没有新的 Vulkan、游戏多核或性能验收。

上一阶段：[原版地址数组工厂](INET_ARRAY_FACTORY.md)。

## 机制与实际来源

1. 在真实原版 `Proxy$ProxyBuilder.defineProxyClass` 请求中读取生成的 Classfile，而不是伪造代理类或替换原版方法。调用位置为 UID 50646、PC 122、CP 77，指令为 `invokeinterface JavaLangAccess.defineClass`。
2. 同次干净请求中核对 canonical app loader 2、Module 66 `jdk.proxy2`、包 `jdk/proxy2` 和真实 NULL ProtectionDomain。不得用另一次进程的 Module 地址冒充当前身份。
3. 自研字节码后端翻译原始方法，再投影 Class、成员、调用分派、加载、根、栈帧及容量目录；汇编和链接后验证真实 PE 的字节及重定位。
4. 由原版入口执行类定义和初始化。观察器只在原版入口返回后读取报告，不调用定义辅助函数，不预置 Java 状态。

实际 Classfile：

| 项目 | 值 |
| --- | --- |
| 名称 | `jdk.proxy2.$Proxy4` |
| 接口 | `org/apache/logging/log4j/core/config/plugins/PluginAliases` |
| Classfile 大小 | 2,862 字节 |
| SHA-256 | `db67fc1170169bd730ad800c5b382f74d5101974ec67bb57701f9ec89daa4605` |
| 方法 / 字段 | 8 / 5 |
| 原始 Code / 异常处理器 | 334 字节 / 17 行 |
| 新 Class ID | 116109 |
| 方法 UID | 548961–548968 |
| 字段 ID | 196519–196523 |

保留 policy7 的非空内置加载器定义约束，没有授予完整 provider 闭包 policy4。48 个原始 provider 方法仍由开发阶段的部分闭包策略记录；编译完该代理不等于这些依赖全部完成。

## 完整候选图与 PE 验证

- 实际链接 687 个唯一对象：替换 68 个、新增 13 个、保留 606 个。
- 对全部 81 个变更对象完成 PE 材化，并解析保留对象的完整命名重定位闭包；不是声称所有 687 个对象都重新汇编或逐个重新材化。
- 当前 Source owner 413 个，组件 overlay 158 个；只读 ConstantPool ROM 也在实际对象选择和来源核对中。
- 类型 / 方法 / 字段容量为 116110 / 548969 / 196524，RTYP 行数为 110224。所有旧 normal Lambda、hidden carrier 和五个 named 记录保留。
- 根共 105 个 span，其中 selected 95 个、54,550 个 cell；普通静态根 72,988 个，Class / Module / loader 根 116,241 个。StackTraceElement 行数为 91,250。
- 五种 Class 查询目录均含完整的 116,110 行。SIBN 目录与字符串 arena 完整匹配；MHVD 只扩大容量头，旧行和过程保留。
- PE export 为 65,519 个。保留父图全部 export，仅增加新的观察器 export；代理 Code 的 16 个符号通过 COFF-public 和 MAP 绑定，不用耗尽 PE export 表。

## 实际执行与回归

五份原版执行报告分别覆盖最初的 bootstrap 代理、application 代理、ConverterKeys、Order 和 PluginAliases。五个生成 Class 都已提交，所有报告中的依赖条目 phase 均为 2，五个 clinit 均为 2；canonical mirror 彼此不同，观察器保留相同的原版 Context 和返回值。

报告读取器增加完整 cohort 校验，覆盖中间代理未初始化、报告缺失或多出、只保留镜像但未提交、依赖未完成、原版 Context / 返回值不一致、重复 Class / mirror 等拒收情形。不能只检查第一个与最新代理，而漏掉中间失败。

- 235 项便携 Source / 报告测试通过。这些测试不是完整游戏、真实竞争或性能测试。
- 当前编译器的 442 个 Rust / native 输入仍精确匹配已验证工具；五个 named Class 全量重新 emit，完整输出一致。七份旧 hidden Code 回执只保留原来的来源及机器范围，不冒充新运行验证。
- 独立工具重新选择 6,165 个派生候选，重建现有 113 个 owned SAM 表、4,325 行；汇编与当前实际 owner 完整一致，没有遗漏 named 或 normal / hidden 候选。
- 在本次 687 对象程序中重新观测原版 InetAddress 工厂、SAM 与 UID 51886 的实际返回：同一个生成 receiver、同一个类型 59000 的引用数组，长度 4，填充前元素为零，Class 状态为 2，failure root 为空。工厂 / SAM 的 kind、pending 和调用深度平衡；它们的诊断 PC / UID 会更新，不声称完整 Context32 不变。原始五字节数组目标的完整 Context32 实测不变。

## 下一处真实请求

首次 kind 20 写入仍位于原版 UID 50646、PC 122，但现在对应另一份生成类，不是 PluginAliases 代理再次失败，也不是缺少 `JavaLangAccess.defineClass` 这个原版方法。

已在同次实际干净请求中捕获：

- `jdk.proxy1.$Proxy5`，实现 `java/lang/Deprecated`，共 9 个方法、6 个字段，原始 Code 385 字节。
- Classfile 2,893 字节，SHA-256 为 `b4d89debbe582fce8e2eced4dc117c96211bbe54c3adec523efb209c409e4668`。
- **bootstrap loader 0、Module 65 `jdk.proxy1`、NULL ProtectionDomain**。下一阶段应使用 bootstrap policy6，不能照搬本阶段 app loader 的 policy7。
- 本阶段仅捕获并核对来源；后续已完成其编译、原版接口定义补全和实际初始化验证，见 [Deprecated 代理](DEPRECATED_PROXY.md)。以下回执仍保留本阶段范围。

自动部署来源绑定的 JDK 时区资源、最终异常退出资源 drain、早期 hostname kind16 的处理一致性、完整客户端 / 世界 / Vulkan 和游戏内优化仍未完成。实际日志仍会报告冻结 java.home 下缺少 `lib/tzdb.dat`；没有手工复制文件掩盖启动流程缺项。

## 本地验证回执与存储

完整产物在忽略目录 `.boom/plugin-aliases-proxy-v856-a/`，不上传原版输入、生成二进制或一次性脚本：

- `intake-a`、`next-request-a`、`namespace-source-a`、`machine-b`：真实输入、Code 和全局身份。
- `metadata-machine-a`、`machine-all-a`、`image-a`、`PE-a`：配对汇编、完整对象选择和 PE 证据。
- `run-a`、`cohort-verification-a.json`、`array-return-a`：自然执行、五代理及数组返回验证。
- `portable-tests-b`、`Code-replay-a`、`current-Code-qualification-a.json`、`source-owned-tables-run-b`：当前来源闭包。
- `error-a`、`error-source-a.json`、`next-generated-a`、`frontier-source-a.json`：首次停点与下一份真实 Classfile。

已对完整同字节的配对生成副本做硬链接去重，不改写内容或验证摘要。较大规模旧对象清理及磁盘观察值另见[存储维护记录](STORAGE_MAINTENANCE.md)；清理或去重不构成游戏启动证据。
