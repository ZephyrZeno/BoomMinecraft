# 原版选项映射批次与启动验证

两个原版 `putAll` 目标及其缩写映射依赖已通过自研后端接入汇编。真实入口越过此前的 `AbbreviationMap.putAll` 停点，返回到原版 `net.minecraft.server.Main`，下一处显式诊断是 `OptionParser.accepts(String)`。

**本轮实际执行的是专用服务器 `--help` 开发入口前缀，尚未完成帮助输出。完整原版游戏、世界创建、汇编 Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。** 实际 Entry 的一个参数及 PE 内嵌 UTF-16 字节已另行核对；此结果不代表客户端或世界启动。

## 由完整调用表扩展代码批次

先同时选择上一轮完整表中的两个 `putAll` 原版目标。自动依赖分析又发现未选择的 `AbbreviationMap.put`，经完整表、原版 Class/Code 和已生成缓存核对后加入同一批次，其内部依赖继续由原有选择器展开。

最终新增五个完整原版方法，均来自 `jopt-simple 5.0.4`：

| 原版方法 | Class | UID |
| --- | --- | --- |
| `AbbreviationMap.put(String,Object)V` | 49548 | 489382 |
| `AbbreviationMap.putAll(Iterable,Object)V` | 49548 | 489383 |
| `AbbreviationMap.add(char[],Object,int,int)Z` | 49548 | 489384 |
| `AbbreviationMap.charsOf(String)[C` | 49548 | 489391 |
| `SimpleOptionNameMap.putAll(Iterable,Object)V` | 49559 | 489444 |

完整原版 Code 和缓存汇编独立重放通过，新增 20 个过程、十处虚调用位置和一个完整原版表。此批次的表目标均已选择 Code，没有追加新的待选择目标诊断；这不意味着整个原版图已无缺失实现。两处旧 `putAll` 诊断过程可逆移除，其余诊断字节保留。构造器目录全文不变，当前构造器 Code 根为固定点。

没有新增 Class 状态、native 实现、命名空间 ID、静态根、异常表、字符串拼接或 Class literal。诊断移除通过七项拒绝检查；原版分发表通过八项拒绝检查，覆盖完整接收者、Class/CP/Code、调用者、加载器、缓存摘要及表片段保留。

## 汇编构建与实际图

正式构建工具 `scripts/paired-assembly-inputs.py` 在新输出目录创建实际汇编文件及其规范路径的硬链接。它拒绝已有路径、目录越界、同一路径、错误扩展名及可变/空输入；不替换或删除已有文件。十项拒绝检查通过。

四个生产单元仍使用八次独立汇编进程，保留八个独立 COFF 对象，逐对完整比较符号、段、重定位和非调试数据。只共享不可变输入，不将共享文件当作机器码正确性证据。生产核对确认四对源文件共享存储、对象文件互相独立，避免了 142115500 字节重复输入存储，约 136 MiB。

当前为 577 个对象、297 个元数据所有者：新增两个、替换两个、保留 573 个。PE 完整核对 25 个对象（四个变更、21 个保留）；其余对象按引用目标核对，没有宣称全部重新完成全段验证。新 Code 和表的候选位置来自同次链接 map，并须通过完整字节、重定位、初始数据、BSS 和展开信息验证；成熟 PE 校验器保持不变。复用原有调用链与当前 map，PE 导出保持 65295，没有再增加导出锚点。

命名空间保持 116031 个类型、548775 个方法、196423 个字段和 110145 行运行时记录。根跨度 92 个，选定组件 82 个跨度、54424 个单元；普通静态根 72930、静态字段行 50481。GET 八处、SET 两处、Trace 元数据 518982 保持。可见原版帧增加五个至 90717。这些计数不是执行覆盖率。堆仍为 explicit/quiescent 非移动模型，不支持 native 与 GC 重叠执行。

## 实际入口与下一停点

实际程序自然退出 86，无超时。Main 标记 `1/1/0`、清理标记 7，原生错误码和退出后持有监视器均为零；严格报告通过，目录句柄、根和缓冲租约平衡。

只读硬件观察确认首次 Context 已返回原版 Main：UID 491841、PC 14、深度 1、pending 0。该位置通过 CP 90 的 invokevirtual 调用：

| 下一边界 | 当前结果 |
| --- | --- |
| 原版目标 | Class 49532，`joptsimple/OptionParser.accepts(String)OptionSpecBuilder`，UID 489245 |
| 诊断 | 行 128354、类别 1、`boom_m489245` |
| 首次与最终错误 | kind 45057；调用者 Main UID 491841、PC 14 |
| 后续工作 | 从原版 Main 的 jopt-simple 调用点批量选择选项声明、解析及构建器依赖，再执行实际入口 |

观察只修改硬件调试寄存器，没有改写机器码、Context、Java 数据或返回值。五个新方法没有分别安装返回观察点；不将新增 Code 数量当作五个方法逐项执行的证明。完整 SHA、DRBG 和随机输出仍未验证完成。

## 本机回执与清理

生成物和回执位于忽略目录 `.boom/option-map-code-v804-a`。辅助进程无窗口运行；未读取账号或令牌，未创建世界，未使用 Computer Use 或 JVM/GraalVM 回退。

本轮从生成时避免了上述重复汇编输入，没有替换旧汇编。另核对了两个无引用链接副产物，共 22081509 字节；自动审批以 `blocked by policy` 拒绝其删除，实际删除为零，待处理清单保留，没有重试。此前拒绝的目标保持原状。

| 回执 | SHA-256 |
| --- | --- |
| `original-code-b/verification.json` | `0f72eeb611506ad974eb8f9dfe4df9716d7d1b1fb2e0970f4ccc8ab08ee35b45` |
| `components-source-a/verification.json` | `37a406a4ed9fc76da7cce21c417d5bb01c60c4b006af84814daf5cad1ec2efc8` |
| `components-machine-a/verification.json` | `38f0910160bba75a75c7bf20a5aa36f32cc5fbee3bac71a7860f9041b9d7df05` |
| `frames-machine-b/verification.json` | `c149ee1f536013a9b2421e7404a3e0ba06cf7ee121dee0030333d1cfc4328169` |
| `retirement-tests-a/verification.json` | `ad741605447bf60753af51535c8455250104bbf3a4bdd1f4bf912c9a3ac38ab2` |
| `dispatch-tests-a/verification.json` | `ca79a6214c586f47927309d306074c7c23dce9b268985c20ea54d1ce9b87b20f` |
| `paired-input-production-a.json` | `5f7d62cdffa6cbe77dbb37760cc4bed6913775758cf2d4355fb4e2e16a5880d5` |
| `PE-a/verification.json` | `0adeaea0604e1366ba38fe1b575b6858af187594b3414423661630942796e7cd` |
| `run-a/strict-reports.json` | `3908d9f1441d24f2d4401d9ca4e77ffe0232b29747ad3ebbe0b9c3df1648fb7c` |
| `entry-scope-a.json` | `7ab8890c73532db918080f8322c0a4cab435866e26276837608c206ea6d7bff4` |
| `next-source-stop-a.json` | `660e7be6b6ba79788a67a4e8fb22054a5ed1ad603043042c477732e9b4b53518` |
| `cleanup-rejection-a.json` | `a11b1a6cb999073d883aa24ebee80f12a4b5e04c575b7a8431dc77c2d35124a6` |

前一轮：[原版 OptionParser 方法批次](OPTION_PARSER_STARTUP.md)。
