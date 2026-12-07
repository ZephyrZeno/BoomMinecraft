# 原版选项库完整 Code 清单与批量接入

新增库级原版 Code 清单工具，批量接入剩余 102 个 jopt-simple 方法，包括排序桥接回调。实际汇编入口越过 `BuiltinHelpFormatter$1.compare`，推进到 JDK Stream `ReferencePipeline.toArray()` 的 `IntFunction` Lambda 工厂。

**当前仍是专用服务器 `--help` 开发入口前缀，帮助输出尚未完成。完整原版游戏、世界创建、汇编 Vulkan 游戏画面及游戏内多核/GPU/内存优化仍未完成。** 本轮没有客户端、世界或完整游戏启动成功证据。

## 从库清单发现间接回调

`scripts/original-library-code-roots-source.py` 核对原版 JAR/Class、每个方法的声明及 Code 摘要，再与自研编译缓存逐项比较。59 个原版 Class 共有 417 个方法：此前选择 277 个，102 个剩余 Code 方法可由缓存提供，38 个声明没有 Code。本批次保留 bridge/synthetic 方法，不以当前调用者是否直接出现在调用表中筛选。

102 个新增方法共 255 个过程、50 处调用位置、18 张完整原版表、两个 Class literal 和一个数组 clone 契约。新表没有未选择目标，构造器 Code 根达到固定点；无新 native、Class 状态、静态字段、根、异常表、concat 或数值命名空间扩展。所有接收者和表行保持。

该库的 379 个 Code 方法已进入来源选择，全部方法体符号均来自真实 COFF。普通方法有 375 个可调用入口；另四个 `<clinit>` 通过已核对 UID、Class/Code 摘要的类初始化入口执行。此前保留的对象继续使用历史来源资格，没有宣称它们全部重新完成当前 PE 全段校验。**Code 清单、符号绑定和方法选择数量不代表逐方法执行覆盖率，也不等于全部依赖已经实现。**

## 构建与验证

实际图为 584 个对象、304 个元数据所有者：新增两个、替换四个、保留 578 个。六对汇编分别运行汇编器，保留十二个独立对象并完整比较 COFF；共享不可变源文件避免 233184462 字节重复存储，约 222 MiB。

构造器目录更新 18 处，逐项移除 14 个已有真实 Code 的构造器占位符，保留 42429 个未完成占位符；主诊断库另移除 11 个已实现条目。修改可完整逆变换，其他过程保持原字节。两个 literal 复用保留的 Class 组件，没有添加 literal 函数或 Class 行。

通过库清单十二项拒绝检查、主诊断移除七项、构造器移除九项、原版调用表八项及 literal 八项拒绝检查。测试还确认：缓存不支持的 Code 会进入显式待实现清单，不能作为可执行根；原版 bridge/synthetic 属性保持。

类型/方法/字段容量仍为 116031 / 548775 / 196423，运行时类型行 110145；UFST 50495 行、普通静态根 72952、全部根跨度 92、选定组件 82 个跨度/54424 单元。可见原版帧增至 91061，Trace 518982 行保持。堆仍为 explicit/quiescent 非移动模型，不支持 native 与 GC 重叠。

当前 PE 完整核对 27 个对象（六个变更、21 个保留），包括当前构造器目录、诊断库和入口；未宣称全部 584 个对象重新完成全段验证。成熟校验器保持，链接 map 仅提供候选，仍须通过完整字节、重定位、初始数据、BSS 和展开信息检查。PE 导出仍为 65295，五个 WinSock ordinal thunk 及八项拒绝检查通过。

## 实际入口与下一边界

程序自然退出 86，无超时；Main 标记 `1/1/0`，清理标记 7、原生错误码和退出后持有监视器均为零。严格报告通过，目录句柄、根和缓冲租约平衡。当前 Entry 的 `--help` 参数已与实际 PE 的 UTF-16 字节核对。

| 下一边界 | 当前结果 |
| --- | --- |
| 原版调用者 | Class 7510，`java/util/stream/ReferencePipeline.toArray()[Ljava/lang/Object;`，UID 74257 |
| 原版指令 | PC 1、CP 212、invokedynamic |
| 显式协议诊断 | 行 6164、类别 3、`boom_batch_call_7510_212_186` |
| 首次 Context | UID 74257、PC 1、深度 18、pending 0 |
| SAM / 实例化类型 | `(I)Ljava/lang/Object;` / `(I)[Ljava/lang/Object;` |
| 原版实现 | `ReferencePipeline.lambda$toArray$0(I)[Ljava/lang/Object;`，UID 74274 |

这里缺少 Lambda 工厂的协议接入，不是把 `toArray()` 原方法当成缺失 Java 方法。原版 `LambdaMetafactory.metafactory`、静态目标、原版 Code 和函数类型均已解析；现有 exact-primitive 来源规则接受该形状。**这项接受仅是来源资格，尚未生成新 Class、接入汇编后端或完成机器/运行时验证。** 后续将按既有生成类、类型与根扩展流程接入，不能跳过机器域检查。

只读硬件观察没有改写代码、Context、Java 数据或返回值。本轮没有声称所有新增方法都已逐项执行或返回，没有读取账号、令牌或创建世界，没有使用 Computer Use 或 JVM/GraalVM 回退。辅助进程无窗口运行。此前被拒绝的删除目标未重试，本轮通过创建时共享输入减少重复生成。

## 本机回执

输入、生成物与回执位于忽略目录 `.boom/option-library-code-v807-a`，实际图为 `image-a`，最终 Code 来源为 `original-code-a`。

| 回执 | SHA-256 |
| --- | --- |
| `library-Code-roots-a.json` | `2adda8c016888fe6f78dd3c9f71b66afb67f61cb02d9179a62b53d191c928c07` |
| `library-tests-a/verification.json` | `6062dd47cbfa028c30066534810322226ee522f7ff064e6eb01c58bce5b199a0` |
| `original-code-a/verification.json` | `b9380dae8fed6df9c781a4d4e59307ec89c5a2c229cbfb95b6dc5fd0d47d1718` |
| `components-source-a/verification.json` | `9df51aa334f31f83d1fe46583c3de27aef3095cf1890203d014d5dcf8105ca02` |
| `components-machine-a/verification.json` | `797c5ef23a72e19f738b4d1018741c5b122b5a3fd0d9ca57d02f9095cd4a3b43` |
| `frames-machine-b/verification.json` | `a820afa62b93fdc4765bdb3ecf6a53ad84b7f9f05ceebc73e9a8be2e314ac389` |
| `retirement-tests-a/verification.json` | `7e2a0d8cfece965c7d137cb86047dc18466ace6dc7c041dc2998583e808ec312` |
| `dispatch-tests-a/verification.json` | `b538664517a952000ac83476f85448a50cfb14b4a4895009e7c47069dc5a1c0e` |
| `literal-tests-a/verification.json` | `833e47acf5b12c51dc2fd644275f478da553309ce3ccba08a73bbb994fb7aba9` |
| `constructor-retirement-tests-a/verification.json` | `78085b99f1c78b08572cb0e5609b637b69e97fe7b9f091c40ab4fdba1dbba688` |
| `library-Code-owner-qualification-b.json` | `52392048269d61f462c2425ef32bcca77b46facfe5cc2f3b6b29c69f04e2ac41` |
| `image-a/verification.json` | `aa375cd40bacda6a49d6423c9cdf03516ada851dba61251c295daeb6b33709fd` |
| `PE-a/verification.json` | `186d0c34b5410cde39d00aefebb9df11cb3efe514d04cf79a0f80461992f33c3` |
| `run-a/strict-reports.json` | `99709858335367d05c8a1459fa3d78bcbd5eba5e42d809789ce43ab3a5891c3e` |
| `entry-scope-a.json` | `ee7990b58e1abd502d0c4d9dc5a2a4f0a3b702df8d641f0cb3bbd165c48f0505` |
| `next-source-stop-a.json` | `6b73d60aa46107cd792025a697bed119902d8e444257a8e8e50e3edd25e5db47` |
| `next-lambda-original-site-a.json` | `58b027cb594bb3e811bf0724f0be4ba57cc316be2e1789963cda74222bfe7e38` |
| `paired-input-production-a.json` | `eb688d1fa56dad485e84325b501e2c4e6bd3990efd85fb28303426cfbf77585b` |

前一轮：[已选择方法的依赖回查](SELECTED_OPTION_DEPENDENCIES.md)。
