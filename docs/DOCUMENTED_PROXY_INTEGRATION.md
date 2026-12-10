# Documented 动态代理接入与命名空间联动修复

## 当前结论（v876 · 2026-12-11）

原版启动过程中实际生成的 `jdk/proxy1/$Proxy9` 已通过自研后端转换成汇编，并由原始汇编入口完成定义和初始化。先前九个代理也全部保持定义提交、依赖提交和初始化成功。

**完整原版、客户端画面、世界创建和游戏内多核/Vulkan/内存性能验收仍未完成。** 本轮是无需账号的隔离开发入口，不是玩家可用版本；没有 JVM/GraalVM 回退，也没有桌面自动操作。

## 原理与实现边界

原版 `ProxyBuilder.defineProxyClass` 的 `JavaLangAccess.defineClass` 调用产生新的 Classfile。编译工具读取实际捕获的字节，保留原始方法和异常处理语义，再扩展运行时的类型、反射、分派、静态存储、堆栈与定义目录。Class 的实际加载和初始化仍由原版调用链执行，不预填定义成功状态。

- 当前代理接口是原始 `java/lang/annotation/Documented`，引导加载器为 NULL，实际模块为 `65 / jdk.proxy1`，原始 ProtectionDomain 为 NULL。
- 使用现有引导命名类结构策略 **6**，不冒用应用加载器策略 7，也不授予通用可执行策略 4。
- 原始接口 Class `4764` 的字段、方法和 JCLS/TYPE 元数据重新核对后，按现有字段为空的接口策略 2 接入定义账本；未伪造 Jar 条目。
- 旧候选产物没有直接安装。本次基于实际 v875 图和当前 445 项输入的编译器重新保留命名空间、发射汇编与独立配对汇编。
- 翻译和生成工具属于离线构建侧；游戏执行侧仍为汇编。启动器的玩家界面没有增加编译或测试按钮。

## 两项联动问题

### 保留的导入前缀

当前 MHCT 汇编在唯一 `option casemap:none` 头之前已有原版代码晋升产生的显式 `EXTERN`。旧成员写入器只接受文件从该头开始。

新增正式工具 [`named-member-import-prefix-source.py`](../scripts/named-member-import-prefix-source.py)：仅将导入插入位置定位到唯一头之后，保留原始前缀和其余所有字节，继续执行完整成员模型与逆变换检查。它拒绝重复导入、非预期指令、缺失/重复头及非 LF 文本，且不修改已发布写入器的模块全局状态。对应新增测试为 13 项。

### 有限 JRT 查询的旧维度和旧 epoch

第一张候选映像虽通过链接和 PE 检查，但实际启动提前失败，十个代理均尚未定义。只读硬件观察定位到 `rimgq_error`，而不是把传播后的错误当作缺失 Java 方法。

原因是命名空间和定义 epoch 已扩展，保留的运行时映像查询数据仍带旧值。调用现有 `runtime-image-class-query-source.append_namespace` 重新核对原始 Class/Code/JCLS 和完整旧目录前缀，使查询数据绑定到：

- 类型容量 `116144`、名称容量 `53599`；
- 定义 Source epoch `6918696112678680152`；
- 原有两个平台候选 `21048 / 21292`，未扩大查询语义，也未预填定义状态。

查询服务代码保持不变。修正后再次链接、校验 PE 并实际运行，十个代理全部通过。第一次失败的映像和记录只作为回归证据，不作成功版本。

## 当前实际验证

| 项目 | 结果 |
| --- | --- |
| 新生成 Class | `116143 / jdk/proxy1/$Proxy9` |
| 新方法与 Code | 7 个方法，286 字节原始 Code，14 条异常处理记录 |
| 新方法 ID | `549088–549094` |
| 新静态字段 ID | `196567–196570`，4 个引用字段 |
| 当前链接图 | 802 个对象，相对 v875 替换 73 个、新增 12 个 |
| 本轮机器校验 | 84 个配对汇编单元和 1 个只读 COFF；85 个变更对象核对到当前 PE，并闭合实际命名重定位 |
| Source 所有者 / 覆盖组件 | 529 / 274；不是声称所有 802 个对象均重新做了完整 PE 节核对 |
| 十个代理 | 定义阶段全部为 2，类初始化状态全部为 2，镜像互异 |
| 原版原始 Code 选择 | 92506 个方法、45315 个 Class 状态；本轮未增加静态原版方法选择 |
| 根存储 | 普通静态根 `73119 → 73124`；Class/模块/加载器根 `116274 → 116275` |
| 根跨度 | 总数 112、selected 102、selected 单元 55099；没有新增字符串根或零长度跨度 |
| 堆栈来源记录 | `94656 → 94663`，旧行和负载前缀保留 |
| MHCT | 429763 行：ready 76591、pending 80839、gap 272333 |
| 完整来源拥有的接收者表 | 重选 6199 个候选、113 张表、4325 行；完整汇编不变，没有裁剪接收者 |
| 工具测试 | 12 组、127 项通过，包括新的 13 项前缀测试和 16 项查询命名空间测试 |
| 真实入口结果 | 自然退出 70，清理标志 7，native error 0，stderr 为空 |
| 原版阶段 | System `1/1/1`，Main `0/0/0`，仍不是完整游戏启动 |
| 文件复核 | 3739 项当前及保留输入重新校验 |

实际入口通过自动资源准备流程启动，辅助进程使用无窗口方式。没有读取其他启动器的登录信息或运行需要账号的客户端测试。

## 下一处真实卡点

继续运行后，原版又在同一已选中的 `ProxyBuilder.defineProxyClass`（UID `50646`、PC `122`、CP `77`）请求下一个新类：

- `jdk/proxy1/$Proxy10`，接口 `java/lang/annotation/Target`；
- 引导加载器 0、模块 65、原始 PD 为 NULL；
- 实际 Classfile 为 2833 字节，SHA256 为 `ba0cb8c5906c37645630fc3e46ff9d7d1cd4e7dffd934ccdc3c27524ca22d1ab`。

只读捕获证明，请求发生时 Context/pending 清空，首个错误写入来自真实 `boom_class_bytes_match`。该类不在当前十类来源银行中；这不是把已选中的调用者重复当作原始 Java Code 缺口。下一批还需重新接入并做完整实际验证。

## 产物清理与本地回执

仅对本批忽略目录内确认字节相同的生成汇编做原子硬链接去重：74 个重复文件，回收约 **0.82 GB**。文件路径及 SHA256 保持不变，3739 项输入在清理后再次校验；源码、原版输入、存档和独立对象配对均保留。没有安装新工具。

以下回执位于本地忽略的 `.boom`，不上传生成映像或运行数据：

| 回执 | 本地路径 | 字节 | SHA256 |
| --- | --- | ---: | --- |
| 最终复核 | `.boom/documented-proxy-current-v876-a/final-verification-a.json` | 1155250 | `fbc9231cd9eadbec809dd223e07629d026be1213bd1254c2ce111470a889b3d6` |
| 当前机器对象选择 | `.boom/documented-proxy-current-v876-a/machine-all-b/verification.json` | 85045510 | `1e0343d50e7c16daf7b16d0ee3a83ff9bf9edf00ac08fccbfb1afc7bfbae6e9c` |
| 当前 PE 校验 | `.boom/documented-proxy-current-v876-a/PE-b/verification.json` | 335052 | `364ea059871befe00e9e183c3c77add4812a879c12b184f112e08ea6a7504389` |
| 实际汇编入口 | `.boom/documented-proxy-current-v876-a/native-observation-b.json` | 12453 | `a825d4842fbe4d72e0fd05ed6bf7358e11b526b92872b7d7d932ddb04d90bb81` |
| 下一处真实请求 | `.boom/documented-proxy-current-v876-a/named-boundary-b.json` | 14491 | `b3d038711f08104dbe7461d6521395a237b1cb6c3107379ad757c68f4d2f700b` |
| 清理后复核 | `.boom/documented-proxy-current-v876-a/storage-cleanup-a.json` | 881 | `cf579e4aa25baa8faccc4e2fd472b6f7ca81933ccaba7a7765dccfbba872c2f3` |
