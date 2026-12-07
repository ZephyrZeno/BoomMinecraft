# 已选择方法的依赖回查与原版选项方法批次

新增可复用的来源扫描工具，回查此前已翻译方法的调用表，补齐 `defaultsTo(Object[])` 等原版选项依赖。本批次已接入 14 个原版 Java 方法，完成配对组装、链接、当前 PE 核对和原生入口运行。

**当前仍是专用服务器 `--help` 开发入口前缀，帮助输出尚未完成。完整原版游戏、世界创建、汇编 Vulkan 游戏画面及游戏内多核/GPU/内存优化仍未完成。** 这些结果不能作为客户端或世界启动成功证据。

## 回查旧方法，而非只展开新增根

`scripts/original-selected-dispatch-roots-source.py` 从原版 Code 指令确定调用位置，再重放已选择的完整原版表。当前检查 264 个已选择的 jopt-simple/Main 方法、246 处调用位置和 167 张表，找出九个 jopt-simple Code 根，包括 `defaultsTo`、`valuesOf`、`equals` 和 `toString`。

接收者和表行保持完整。另有 21093 个不在当前 `selected_methods` 中的其他库目标暂缓 Code 分类；这不是运行时缺失数量或执行覆盖率，也不表示整个旧前缀已闭合。目标聚焦仅控制本批次 Code 根，不删表、不替换接收者。

九个根自动展开出两个直接依赖和三个新增表目标，最终为 14 个方法、39 个过程、11 个调用位置、三个完整原版表。本批次新增表与构造器 Code 根达到固定点，无新 native、Class 状态、静态字段、根、literal、异常表或 concat。以前已选择方法的其他直接依赖仍需回查。

源码校验按文件缓存，省去 453 次重复全文件哈希；相同路径的摘要或文件状态变化会拒绝，最终重新核对所有输入。原表、CP、Code、来源 JAR、只读片段及接收者检查保留，完整函数逆变换记录随回执保存。这是离线编译工作流调整，没有作为游戏性能收益报告。

## 构建与验证

实际图为 582 个对象、302 个元数据所有者；新增两个、替换两个、保留 578 个。四对汇编采用共享不可变源文件，八次独立汇编产生八个独立对象，并完整比较 COFF。避免 142238147 字节重复输入存储，约 136 MiB。

逐项移除九个已有真实 Code 的原诊断，其他源字节可逆还原；构造器目录、构造器诊断库、类状态和 UFST 保持。类型/方法/字段命名空间仍为 116031 / 548775 / 196423；普通静态根 72952、UFST 50495 行、全部根跨度 92、选定组件 82 个跨度/54424 单元。可见原版帧增至 90959，Trace 518982 行保持。上述数量不代表执行覆盖率。

通过八项依赖回查拒绝检查、七项诊断移除拒绝检查、八项调用表拒绝检查。聚焦 Code 分类的测试还确认：所有原表、原指令、接收者和未选择目标清单均不改变。共享源输入工具保持，生产四对仍分别启动汇编器并保留不同对象。

当前 PE 完整核对 25 个对象，其中四个变更对象；其余保留对象按引用核对，没有宣称全部 582 个对象重新完成全段验证。使用同次链接 map 提供候选，仍须通过字节、重定位、初始数据、BSS 和展开信息检查；成熟校验器保持。PE 导出仍为 65295。

## 实际运行

实际程序越过此前 `defaultsTo` 边界，自然退出 86，无超时；Main 标记为 `1/1/0`。严格报告通过，清理标记 7，原生错误和退出后持有监视器均为零，目录句柄、根和缓冲租约平衡。实际 Entry 的 `--help` 参数已与当前 PE 中的 UTF-16 字节核对。

| 下一边界 | 当前结果 |
| --- | --- |
| 原版目标 | `joptsimple/BuiltinHelpFormatter$1.compare(Ljava/lang/Object;Ljava/lang/Object;)I`，UID 489173、Class 49520 |
| Code 状态 | 有原版 Java Code |
| 调用者 | `java/util/TreeMap.compare`，UID 66829、PC 26、CP 117 |
| 首次 Context | kind 45057、深度 11、pending 0 |
| 显式诊断 | 行 128351、类别 1 |

只读观察仅更改硬件调试寄存器，没有改写代码、Context、Java 数据或返回值。没有声称每个新增方法都已逐项执行或返回。后续继续补齐这一真实边界，并扩展对旧方法直接调用依赖的回查。

本轮辅助进程无窗口运行，未读取账号或令牌、未创建世界、未使用 Computer Use 或 JVM/GraalVM 回退。未重试此前被拒绝的删除目标；本轮主要通过创建时共享输入减少重复生成。

## 本机回执

输入、生成物及验证回执位于忽略目录 `.boom/option-dependency-code-v806-a`。有效图为 `image-a`，最终 Code 来源为 `original-code-d`。早期只含入口包装的 `original-code-a` 没有接入实际图；补齐运行时 DLL/数值符号目录后重新选择了完整方法体。两次未完成的探索扫描均已停止，不作为验证通过记录。

| 回执 | SHA-256 |
| --- | --- |
| `current-dependencies-c/verification.json` | `d9c804b6f2e720462863c4cfc7a81fd25077a9db20bafc0131a0824c7f32dd07` |
| `discovery-tests-a/verification.json` | `9aa4604205e107c1bc2b2f487e81feb970df3f6249a9c930cebed5f9bb7a9cb0` |
| `closed-selection-a.json` | `458147eb83b9b0aae53165c5bf07e78f7383def7292b497e63fe939d1753bfa7` |
| `original-code-d/verification.json` | `3ba443c4812c379d24793a203d4e636b81e1e466adf27a1cda4db0a24a32ea6e` |
| `components-source-a/verification.json` | `5da7670db7be4e61f37b655525c133919a91ffb4d99e53bc36d05216e3591051` |
| `components-machine-a/verification.json` | `410ae7fa410928981603918df3eefb441cf300c232fd264c3e87e758dfe1c47b` |
| `frames-machine-b/verification.json` | `d1938750ff9704c96241e8116ef5060d211abd5bd9422ed431a942029eb438a5` |
| `retirement-tests-a/verification.json` | `c92ad053a4f4327ac5b3e4e9e2d02313c62a81af6476c085e639490c657d670e` |
| `dispatch-tests-a/verification.json` | `60c5fb11ba825a2a9e77aec60ac25d0410e4f14abb437a72b8a2a89a72f4a5ef` |
| `image-a/verification.json` | `c7676c14a12379c72d8e220165756f593bd760af3c842c59a8482e768e8f4832` |
| `PE-a/verification.json` | `32100b3d5223c8976979ff2316e09b7cea04b273520aa123b48df485352fb676` |
| `run-a/strict-reports.json` | `dbf35174896a856f2d550e542d7fcb4c65b10879f39c300303bb3d88d3e18468` |
| `entry-scope-a.json` | `97d55a78ac3bc778ba16e9453270a5e86a7823a21df763419e53b4c849a59e6d` |
| `next-source-stop-a.json` | `540b8864cc5d4f2c4075b35a43b0ae36a6290b5ddf003559601cf8f621e3e2aa` |
| `paired-input-production-a.json` | `57dabf3a6fbe8ca76b19b2206a5e5c731a40beceb4aa97fc82799338baf07d52` |

前一轮：[原版选项声明、解析与构建器批次](OPTION_DECLARATION_STARTUP.md)。
