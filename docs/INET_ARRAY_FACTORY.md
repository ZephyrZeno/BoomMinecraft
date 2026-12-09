# 原版 InetAddress 数组工厂

## 结论与边界

真实原版开发入口已经执行新的汇编工厂、`IntFunction.apply(int)` 和原版数组创建目标，返回类型正确、长度为 4 的 `InetAddress[]`。没有使用受控 Java 回调替身、JVM 或 GraalVM 完成这次观测。

**这不是完整游戏启动成功。** 当前仍为 Minecraft Java 版 1.21.1 的 Windows x64 专用服务器 `--help` 开发前缀；System 阶段为 `111`，Main 为 `000`，帮助输出、客户端画面、世界创建、汇编 Vulkan 和游戏侧多核／GPU／内存优化整体验收均未完成。

前置阶段见[地址解析 native](INET_RESOLVER_MANAGED.md)。启动器界面与启动流程边界保持不变，不增加编译按钮。

## 原版来源与执行路线

| 项目 | 原始或生成身份 |
| --- | --- |
| 调用者 | `java/net/InetAddress.getAddressesFromNameService(String)`，UID 51878 |
| 调用点 | PC 94，CP 420，`invokedynamic` |
| Bootstrap | 原始 `LambdaMetafactory.metafactory`，零捕获 `IntFunction` |
| SAM | `(I)Ljava/lang/Object;` |
| 实例化签名 | `(I)[Ljava/net/InetAddress;` |
| 原始目标 | private static `lambda$getAddressesFromNameService$2`，UID 51886，5 字节 Code |
| 新生成 Class | Type 116108，构造器／工厂／SAM 为 UID 548958–548960 |
| 数组类型 | 已存在的 Type 59000，组件为原始 InetAddress |

原始目标此前已经选择并翻译。本阶段重新核对其 Classfile、Code、入口及生成结果，不把它计作新翻译的 Java 方法。新增的三个生成方法由现有 primitive-SAM 翻译规则输出汇编；Java 调用进入原始正常入口，不跳过其初始化检查。

## 可复用的编译与元数据修复

- `scripts/normal-lambda-after-named-runtime-source.py`：在已经包含普通命名类的全局 ID 空间追加普通 Lambda。保留四个命名代理、49 个 HCD 模板及 392 个保留槽，不把命名类改标成 Lambda 或隐藏定义槽；重建其真实引用静态字段元数据。字段拒绝检查不留下部分写入的宿主缓冲区。
- `scripts/normal-lambda-class-queries-source.py`：更新五个完整 Class 查询目录，按实际 Classfile 保留接口顺序。原始 hidden-nestmate 访问域与成员元数据仍须独立核对，不借用宿主类的词法或注解信息。
- `scripts/normal-lambda-stack-trace-source.py`：追加生成方法的真实帧资料，保留隐藏标志、原始 Code 长度以及确实缺失的 SourceFile／行号属性。
- `scripts/instance-handle-mixed-dispatch-source.py` 与 `src/bin/boom-instance-handle-source.rs`：完整接纳普通前缀、隐藏类、后续普通 Lambda 和命名类的接收者目录。Rust 工具额外检查全局类型覆盖连续性，拒绝重复、缺口或错误的命名类目录形状。

上述 Python／Rust 都是翻译、构建和来源验证工具，不进入交付的游戏运行时。实际游戏执行仍使用汇编。

本次同时重新投影十九项运行时元数据，以及反射成员、常量池 ROM、BSPC、GET8／SET2、MHVR／UFST／UAIP、Class 查询、Class 简名、归档与类加载目录、StackWalker、STE、签名和根快照等消费者。

核对时发现：保留的 MHVD 分派目录容量头仍为旧的 `116048 / 548810`。先完整复现其当前实际汇编，再仅将容量头更新到本次命名空间；既有 12,930 个声明、表 ID、约束与分派 thunk 保持原样。没有把旧目录的容量当成已经同步的当前证据。

## 本阶段验证

- 27 项相关 Python 测试、Rust 接收者工具 4 项测试、编译器来源 22 项及 emitter 61 项测试通过；Rust 工具已格式化并重新构建。
- 四个已有命名类由当前编译器重新生成，完整 emission 保持一致。已有隐藏 Code 的执行范围不因本次元数据追加而扩大。
- 19 个运行时、45 个消费者及两个新 Code／根存储单元，合计 66 对独立汇编通过完整非调试 COFF 比较；常量池 ROM 另做两份完整只读 COFF 比较。
- 新图共 674 个对象，替换 65 个、增加 2 个，保留 607 个；67 个变更对象完成 PE 非调试节与完整命名重定位闭包核对。
- 类型／方法／字段容量为 `116109 / 548961 / 196519`；STE 为 91,242 行。根快照有 104 个 span，其中 94 个所选 span 共 54,548 个单元。新工厂的独立失败根经过物理存储及消费者接线验证。
- 真实入口自然退出 70；原有四个代理均已定义并完成初始化，清理标志为 7，native error 为 0。
- 只读硬件断点按“工厂入口 → 工厂返回 → SAM 入口 → 原始目标入口 → 原始目标返回 → SAM 返回”观测到同一接收者和同一数组。数组有四个引用单元，返回前为零初始化；工厂 Class 状态为 2，失败根为空。

Context 的 kind／pending 和调用深度平衡。生成方法会更新诊断 PC／UID，因此**没有宣称工厂和 SAM 的完整 Context32 字节不变**；原始五字节数组目标的完整 Context 则实测不变。观测工具没有改写游戏代码、Java 字段或 Context。

## 下一处实际依赖

继续执行后，原始 `Proxy$ProxyBuilder.defineProxyClass` 在 UID 50646、PC 122、CP 77 调用 `JavaLangAccess.defineClass` 时保留 kind 20。它是新的实际动态定义请求，不是缺失这个原版 Java 方法的证据。

已在干净的真实请求中捕获下一份原始 Classfile：

- `jdk.proxy2.$Proxy4`，实现 `org/apache/logging/log4j/core/config/plugins/PluginAliases`。
- 2,862 字节，8 个方法、5 个字段；非空 loader，空 ProtectionDomain。
- SHA-256：`db67fc1170169bd730ad800c5b382f74d5101974ec67bb57701f9ec89daa4605`。

**本阶段当时尚未为该代理保留新的全局 ID、编译或接入实际图。** 后续已补齐同次请求的 canonical loader／Module 身份、编译和实际定义验证，见 [PluginAliases 代理](PLUGIN_ALIASES_PROXY.md)。以下回执仍描述本阶段的地址数组工厂验证范围。

自动部署来源绑定的 JDK 时区资源、最终异常退出资源 drain、早期 hostname helper 的 kind 16 字符集异常处理一致性仍为独立未完成项。没有手工复制时区文件来掩盖启动流程缺项。

## 本地回执与清理

完整回执在忽略的 `.boom/inet-array-factory-v855-a/`，不上传原版输入或生成二进制：

- `source-e`、`runtime-source-b`、`runtime-machine-b`、`consumers-machine-a`、`code-machine-a`。
- `image-a`、`PE-a`、`run-a`；`array-return-c` 为六阶段实际返回观测。
- `error-a`、`error-source-a.json`、`next-proxy-a` 保留下一请求的实际来源。
- `compiler-current-b`、`owned-tool-build-b`、`Code-replay-a` 和最终检查记录。

已核对当前依赖，删除未被当前回执引用的旧候选大文件，并将完整字节一致的生成副本改为硬链接；保守统计已释放至少约 1.01 GiB。源码、原版输入、世界、当前对象及必要回执保留，没有重试此前被拒绝的清理目标。
