# Target 动态代理与查询代际门控

## 结论（v877 · 2026-12-11）

实际捕获的 `jdk/proxy1/$Proxy10` 已经转换为汇编，并由原始汇编入口完成定义和类初始化。当前十一份代理报告全部通过，原有十类及其依赖没有回退。

**完整原版、客户端画面、世界创建，以及游戏内多核/Vulkan/内存优化验收仍未完成。** 这里只验证无账号的隔离开发入口；未使用 JVM/GraalVM 回退、桌面自动操作或其他启动器账号。

## 实现机制

本轮直接处理原版 `ProxyBuilder.defineProxyClass` 实际交给 VM 的 Classfile，而不是复用旧类的编号或二进制。接口为原始 `java/lang/annotation/Target`（Class `4772`），引导加载器为 0，动态模块为 `65 / jdk.proxy1`，原始 PD 为 NULL。

- 新代理按引导命名类策略 6 接入；原始字段为空、含一个抽象方法的 Target 接口按现有策略 2 核对并加入定义账本。
- 真实 Classfile、Code/CP/PC、全部异常处理范围及反射声明经过独立解码核对，随后独立配对汇编。
- 加载、定义提交、类镜像和初始化状态由原始入口产生；未预填 VM 成功状态，未添加伪造 Jar 条目。
- 翻译与构建辅助工具在执行侧之外；本轮生成的游戏执行代码仍为汇编。启动器界面没有增加编译或测试按钮。

## 防止旧查询数据随新命名空间进入链接

新增正式模块 [`runtime-image-query-transition-source.py`](../scripts/runtime-image-query-transition-source.py)，统一检查被选中注册表的类型容量、名称容量及定义 epoch。

1. `project` 委托既有原始 Class/Code/JCLS 和完整目录前缀校验器重新限定有限 JRT 查询。
2. `require_current` 再比较实际选择的代际参数与完整数据汇编。即使旧模型和旧汇编彼此一致，也不能把旧代际当作新图。
3. 同一检查在本批组合完成后、调用 LINK 之前，对真正选中的查询数据单元再次执行。

本批门控绑定为 `type_capacity=116145`、`name_capacity=53600`、`Source_epoch=664582434010265278`。原来两个候选 `21048 / 21292`、原始方法事实和排除项保持不变，查询服务代码不变；没有扩大原生查询权限或预填定义状态。

新增15项测试覆盖自洽但过期的数据、错配维度/epoch、错误父代、未知来源配置、完整汇编变化、目录前缀变化和查询范围扩张。连同其余回归，**13组、142项测试通过**。

## 实际验证范围

| 项目 | 结果 |
| --- | --- |
| 新 Class | `116144 / jdk/proxy1/$Proxy10` |
| 新方法 | 8个；ID `549095–549102` |
| 原始 Code / 异常处理 | 334字节 / 17条记录；完整范围保留 |
| 新静态引用字段 | 5个；ID `196571–196575` |
| 当前容量 | 类型116145，方法549103，字段196576，runtime rows 110259 |
| 当前链接图 | 814个对象；相对v876替换73个、新增12个 |
| 当前机器证据 | 84个配对汇编单元、1个只读COFF；85个变更对象核对当前PE并闭合实际命名重定位 |
| Source所有者 / 覆盖组件 | 541 / 286；未声称全部814个对象均重新做完整PE节核对 |
| 定义与初始化 | 十一类全部提交，clinit状态全部为2，镜像互异；Target接口依赖实际提交 |
| 普通静态根 | `73124 → 73130`；新增5个字段根及1个失败根 |
| Class/模块/加载器根 | `116275 → 116276` |
| 根跨度 | 总112、selected 102、selected单元55099；无新增字符串根或零长度跨度 |
| 堆栈来源记录 | `94663 → 94671`，保留旧行和负载前缀 |
| MHCT | 429769行：ready 76597、pending 80839、gap 272333 |
| 完整接收者表重选 | 6200个候选、113张表、4325行；实际汇编未变化，没有裁剪接收者 |
| 静态原版选择 | 92506个方法、45315个Class状态；本轮未增加该静态原版方法集合 |
| 自然入口结果 | exit70、cleanup7、native error0、stderr为空 |
| 原版阶段 | System `1/1/1`；Main `0/0/0`，仍未完整启动游戏 |
| 输入复核 | 4484项当前及保留输入重新校验 |

## 下一处实际请求

继续执行后，实际请求为 `jdk/proxy2/$Proxy11`，接口是原版依赖中的 `org/apache/logging/log4j/core/config/plugins/PluginVisitorStrategy`，这次为**应用加载器2、模块66**，不是继续套用引导加载器策略。

Classfile为2830字节，SHA256 `dc39f0114f420e5319c47f9bf13d338bc3dbe1e91ec7215d6d2cd74612b3015c`。只读硬件捕获证明，定义请求发生时Context/pending清空；首个错误写入来自实际 `boom_class_bytes_match`。UID50646、PC122的调用者已被选择，不重复记为缺失Java方法体。下一批尚需新的来源限定、代际联动与完整实际入口验证。

## 清理与本地回执

本轮仅对忽略目录内确认完全相同的生成汇编做原子硬链接去重：74个文件，约 **0.82 GB**。路径和SHA256保持不变；全部输入在清理后再次校验，源码、原版输入、存档与独立对象配对保留。没有安装新工具；辅助进程无窗口运行。

以下为本地忽略的回执路径，生成物和运行数据不提交Git：

| 回执 | 本地路径 | SHA256 |
| --- | --- | --- |
| 最终复核 | `.boom/target-proxy-current-v877-a/final-verification-a.json` | `c63d7a4fe2ff136be8232522b34a7e91f3a07582e60dd4dcd1c2751bd292d408` |
| 代际门控 | `.boom/target-proxy-current-v877-a/machine-all-a/query-generation-gate.json` | `90ebd8b74eb1dd3a4b985e5f22eec5ae6e96ba0c9f6e22ddee8cd42be21c61e6` |
| 当前 PE | `.boom/target-proxy-current-v877-a/PE-a/verification.json` | `a137b4a33260b4507db2d087adc29ab6b64cf6e849593968f3fe4163adc63e26` |
| 实际入口 | `.boom/target-proxy-current-v877-a/native-observation-a.json` | `855f1931c0473d5dae8fa2e91476739cd6084907274b52e3ee62145731b58c36` |
| 下一处原始请求 | `.boom/target-proxy-current-v877-a/named-boundary-a.json` | `099afda7c7227b8ccb73ee90668726af8983e608234d99ecb9fd56e1214c72a5` |
| 清理后复核 | `.boom/target-proxy-current-v877-a/storage-cleanup-a.json` | `132a87ea7caa643627cf5c8f42591cd025e8524a602b2c4e0649924ed32849ba` |
