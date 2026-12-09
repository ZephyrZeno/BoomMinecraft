# 原版 Deprecated 代理与 bootstrap 接口定义补全

本阶段把实际生成的 `jdk.proxy1.$Proxy5` 翻译为汇编并接入完整候选图。原版入口完成第六个代理的定义与初始化，同时补齐原始 `java/lang/Deprecated` 接口的受限定义目录。

**完整游戏仍未启动。** 当前是隔离服务器入口开发前缀：System 为 `111`、Main 为 `000`，自然退出码 70、清理标志 7、native error 0。没有把这次代理验证记作完整帮助输出、客户端、世界、Vulkan 或游戏内性能验收。

上一阶段：[PluginAliases 代理](PLUGIN_ALIASES_PROXY.md)。

## 来源与机制

实际 Classfile 为 `jdk.proxy1.$Proxy5`，实现 `java/lang/Deprecated`：2,893 字节，SHA-256 为 `b4d89debbe582fce8e2eced4dc117c96211bbe54c3adec523efb209c409e4668`；共 9 个方法、6 个静态 Method 字段、385 字节原始 Code 和 20 行异常处理器。

原始请求发生在 `Proxy$ProxyBuilder.defineProxyClass` 的 UID 50646、PC 122、CP 77。此次是 **bootstrap loader 0、Module 65 `jdk.proxy1`、NULL ProtectionDomain**，不同于上阶段 app loader 的代理。

处理流程为：同次干净请求核对 canonical Module 和包 → 自研后端分析完整原始 Code → 解析实际保留对象的绑定 → 配对汇编 → 投影加载及元数据目录 → 链接并验证 PE → 由原版入口完成真实定义与初始化。

- `qualify_clean_module` 为 NULL bootstrap loader 核对实际根槽、Module 对象、包及来源请求；不是借用 app loader，也不是伪造“下一次失败后仍已发布”的旧回执。
- `qualify_bootstrap` 显式使用 policy6，保留完整 Code 校验及待完成 provider 依赖；不复用 application policy7，不授予完整执行闭包 policy4。
- 原有非空 loader 路径和旧 bootstrap 回执格式保留；声称干净请求验证失败时，不得降级到旧回执路径绕过检查。
- 新 Class ID 为 116110，方法 UID 为 548969–548977，字段 ID 为 196524–196529；旧 named、normal 和 hidden 身份不变。

## 原始接口缺项与修复

接线时发现原始接口 **Class 4511 `java/lang/Deprecated`** 已在原版选择中，真实 Class 状态、初始化描述符和失败根也已存在，但不在字节匹配／定义目录中。没有把它从观察器依赖中删掉来绕过问题。

重新核对锁定 JDK Classfile、当前 TYPE、JCLS、MHRM、NMTH、方法事实、java.base 包和 PD 状态后，以现有 policy2 加入原始接口定义：

- 两个方法 `since()String` 和 `forRemoval()boolean` 均为原始 public abstract 声明，无 Java Code；没有字段、native 方法或 clinit。
- 正确保留依赖 `Object` 4591 和 `Annotation` 4761；接口的 Java 反射 superclass 为 null，不意味着 VM 的 Object 取得依赖可以省略。
- 只补原始字节与受限结构定义，不添加 Java 实现、逻辑 ID、类状态或根，不预置 loaded／definition／clinit 状态。
- 字节书扩至 1,080 行，重新连接所有旧 matcher 和 archive definition 下标；原始 Jar、字节 blob 前缀及来源不变，没有把生成代理伪装成 Jar 条目。

实际复跑中，接口 4511 与生成代理均经真实定义流程提交。观察器读取到六个代理及其各自依赖条目 phase 全为 2，六个 clinit 全为 2。

## 无新增字符串根的处理

该代理使用的所有 String 常量都已存在于保留的 canonical 字符串目录，实际 COFF 中的 getter 绑定也经过检查。因此没有生成额外字符串缓存或空根 span：新增字符串单元为零、根 cell 为零，根 span 总数保持 105。

普通静态根从 72,988 增至 72,995，来自六个真实静态字段和一个初始化失败根；不是来自额外字符串。Class / Module / loader 根为 116,242，selected 仍为 95 个 span、54,550 个 cell。

## 验证范围

- 699 个唯一对象链接：替换 69 个、新增 12 个、保留 618 个；81 个变更组件包括 80 份独立配对汇编和 1 份自定义只读 COFF。
- 全部变更对象通过 PE 材化与命名重定位闭包核对；没有声称所有保留对象都在本轮重新汇编或重新材化。
- 当前 Source owner 425 个、overlay 170 个；类型／方法／字段容量为 116111／548978／196530，RTYP 110225，STE 91,259 行。五种 Class 查询目录均完整覆盖新类型容量。
- PE export 为 65,520 个，仅新增 `boom_named_Deprecated_observe`；18 个代理 Code 符号使用真实 COFF-public／MAP 绑定，不额外占用 export 表。
- 243 项便携 Source／报告测试通过，新增 8 项覆盖干净 bootstrap Module、NULL loader／PD、包和 canonical 对象替换、重复 Module 及拒绝策略降级。
- 当前编译器的 442 个 Rust／native 输入仍匹配已验证工具；六个 named Class 全量重新 emit，完整结果一致。七份旧 hidden Code 回执仅保留原来的机器和行为范围，不冒充本轮新运行测试。
- 现有 113 个 owned SAM 表对 6,166 个派生候选独立重选，4,325 行及汇编与当前 owner 一致。
- 在当前程序中再次观测 InetAddress 工厂、SAM 和原始 UID 51886 的返回：同一个生成 receiver、同一个类型 59000 的长度 4 引用数组，填充前为零，失败根为空。kind／pending／深度平衡；不声称工厂和 SAM 的完整 Context32 不变，原始数组目标则实测完全不变。

48 个潜在原始 provider 方法仍保留为部分闭包依赖。上述便携测试不是完整游戏、竞争、原生 callback 故障矩阵或性能测试；观察器只在原版入口返回后读取数据，没有帮助定义类或改写 Context。

## 下一请求与未完成项

首次 kind20 仍在 UID 50646、PC 122，现在对应另一个真实生成请求：`jdk.proxy2.$Proxy6`，实现 `org/apache/logging/log4j/core/config/plugins/PluginFactory`；7 个方法、4 个字段、286 字节 Code。

捕获 Classfile 为 2,665 字节，SHA-256 `d5c94ebdc6154c9151b329c1a469980c1115ebbc0e036536874e399711102ffe`，同次请求核对为 app loader 2、Module 66 `jdk.proxy2`。本阶段结束时尚未为此类分配全局 ID、编译或接入图；后续接线与验证见 [PluginFactory 代理](PLUGIN_FACTORY_PROXY.md)，没有直接套用 bootstrap profile。

自动准备来源绑定的 JDK 时区资源仍未完成，日志继续报告冻结 java.home 缺少 `lib/tzdb.dat`；没有手工复制文件掩盖启动流程缺项。异常退出资源 drain、早期 hostname kind16 一致性、完整客户端／世界／汇编 Vulkan 和游戏侧多核／GPU／内存优化也仍未完成。

## 本机回执与清理

完整产物在忽略目录 `.boom/deprecated-proxy-v857-a/`：`intake-a`、`machine-b`、`namespace-source-a`、`interface-source-a`、`loading-source-c`、`metadata-machine-a`、`machine-all-a`、`image-a`、`PE-a`、`run-a`、`cohort-verification-a.json`、`array-return-a`、`Code-replay-a`、`source-owned-tables-run-b` 和 `frontier-source-a.json`。

失败的旧候选不作为通过证据；当前图使用补全原始接口后的 `loading-source-c` 和 `observers-source-b`。对完整同字节的生成副本做硬链接去重，保守逻辑大小约 0.98 GiB，不将其当成实际卷释放量。源码、原版输入、世界、当前对象及必要回执保留，所有辅助进程无可见控制台窗口。
