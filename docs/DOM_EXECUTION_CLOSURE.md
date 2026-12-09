# 原版 DOM 执行闭包

本文停点的主机名查询已在后续接入，当前验证见[主机名查询原生服务](INET_LOCAL_HOSTNAME.md)。以下保留本阶段的独立范围。

## 实现

以实际停点 `AttributeMap.setNamedItem(Node)Node` 为入口，按整个原版 Xerces DOM 包检查已选代码及遗漏方法。75 个类共有 1125 个带 Code 的方法：此前已选 1100 个，本次补选 25 个；另有 3 个原生或抽象声明，未当作 Java 实现。

自动依赖选择进一步纳入 XSImplementationImpl 的构造器、初始化器及 DOMImplementationRegistry 的两个表目标，共增加 **30 个原版 Java 方法、95 个原始后端过程**。过程来自锁定 Classfile、Code 和自研后端的汇编缓存，不是重写方法返回值或调用 JVM。旧选择事实保持不变。

这不是仅把函数地址接进链接器：同时接入 1 个类状态、35 个虚调用站点、5 个完整分派表及其约束、2 份原始异常处理表；保留全部接收者，不裁剪为当前观察到的类型。移除 11 个已被真实过程兑现的普通诊断入口及 4 个构造器诊断入口，其他诊断继续保留。

新增 singleton 静态引用及初始化失败根，两者均使用真实静态存储，普通根从 72980 增至 72982。UFST 静态字段目录同步追加，保持旧行、旧根下标及原始 Field64 不变。没有分配新的逻辑类型、方法或字段 ID，也没有改变现有 Class 原生名称查询目录。

## 栈追踪增量合并

新增 `scripts/original-stack-trace-delta-source.py`，从原始 Classfile 的 SourceFile、Code、LineNumberTable 和当前 Trace 行生成记录，将原版方法按 UID 合并进当前 STE ROM。

原版 UID 可能小于此前生成类的 UID，因此不能只在末尾追加，也不能重建某个旧版 ROM。合并保留每一条旧 Row64 和名称／行号载荷，新增独立载荷，检查完整源码逆变换。此次加入 30 条记录，ROM 从 91209 增至 91239 行；不新增 Java 对象根或游戏实现。

## 验证

- 72 项相关回归测试通过，其中 10 项新增合并测试覆盖排序、重复 UID、残缺目录、错误计数、Classfile 摘要、Trace 长度、生成／变换类及缺少 SourceFile 等情况。
- 8 个变更组件各做两次独立 ML64 汇编，完整非调试 COFF、符号和重定位一致。构建工具使用两个工作线程；这不是游戏多核性能验收。
- 669 个对象链接成功：替换 5 个、增加 3 个、保留 661 个。8 个变更对象完成完整 COFF／PE 核对及命名重定位闭包；没有声称全部保留对象本轮都重新物化。
- PE 导出仍为 65518 个。新增原版过程使用真实 COFF／MAP 定位，不依靠扩张导出表规避上限。
- 类型命名空间、四个已接入的普通代理及汇编运行时 DLL 保持原有身份；当前 439 份编译器 Rust／汇编输入未改变。
- 核对本轮依赖后删除两个无引用的链接器 `.lib`／`.exp` 中间文件，保留 EXE、MAP、源码、原版输入及验证回执。

## 实际原版路径与边界

隔离专用服务器 `--help` 开发入口再次自然终止，四个普通代理仍完成定义／初始化，资源清理为 7、native error 为 0。外层 Context 现在是 UID 51880、PC 46；只读诊断 Row48 指向真正的缺失声明：

```text
java/net/Inet6AddressImpl.getLocalHostName()Ljava/lang/String;
Class 5324 · UID 51828 · ordinal 1 · access 0x0101 · native，无 Java Code
```

已核对其原始 Classfile 和声明；未把外层调用者 UID 51880 当成缺失目标，也未把新声明伪装成已翻译 Java 方法。下一步实现相应汇编原生服务，并补齐启动流程中的原始时区资源自动准备。

**System 仍为 111、Main 为 000。** 完整帮助输出、完整原版／客户端启动、世界创建、汇编 Vulkan 渲染和游戏内多核／GPU／内存优化均未完成。新增表目标已明确选入，构造器目录后处理通过；未声称整个历史选择的所有潜在接收者和原生服务已达全闭包，也未声称本批 30 个方法的每一次返回都被单独观察。

不读取账号或令牌，不使用 Computer Use，不使用 JVM／Graal 游戏回退；辅助进程无窗口启动。前阶段见[Class 原生名称查询](SIMPLE_BINARY_NAME.md)。本机回执位于忽略目录 `.boom/dom-closure-v851-a/`，主要入口为 `original-code-b/verification.json`、`components-source-b/verification.json`、`components-machine-a/verification.json`、`image-a/verification.json`、`PE-a/verification.json`、`run-a/verification.json` 和 `next-source-a.json`。

### English summary

Admitted 30 original Java methods with their Class state, complete dispatch data, exception tables, static roots and sorted stack-trace records. Eight changed objects passed paired assembly and PE relocation verification in a 669-object image; 72 related regression tests passed. The actual isolated entry advanced to the missing native `Inet6AddressImpl.getLocalHostName`. System is still 111 and Main 000: full vanilla/client launch, worlds, Vulkan rendering and game-performance acceptance remain unfinished.
