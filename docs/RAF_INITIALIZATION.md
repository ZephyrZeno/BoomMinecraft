# RAF 初始化与真实 JAR 文件长度

RAF 的初始化注册已在原版进程中完成。随后，游戏所用汇编文件服务通过 Windows 文件 API 读到了原版服务器 JAR 的真实长度：**17635929 字节**。这是实际文件访问的进展，不再是受控入口测试或固定返回值。

**完整游戏、帮助输出、世界创建、汇编 Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。当前程序退出 70，Main 尚未调用，错误终止清理也未完成。**

## 来源与汇编修正

上轮文件服务修正之后，真实打开操作被未就绪的 RAF 注册表拒绝。本轮独立核对当前 RAF `initIDs` 整个 COFF 在实际 PE 中的指令、数据、重定位和展开信息，再用硬件执行断点观察入口：原版确实调用了初始化，Context kind/pending 为零、执行元数据非零，ready 和缓存字段映射仍为零。旧入口的偏移 24 判断使它跳过注册。

新增 `scripts/raf-init-context-abi-source.py`，只把这个初始化服务的三处旧判断改为检查偏移 16 的 pending。保留第四个 QWORD 的执行元数据，保留字段验证、类初始化回调、发布锁、字段映射缓存与流注册顺序。整份来源能逆变换回原文；原始 `native/providers/random_access_file_init_ids.asm.inc` 保持。

`tests/raf_init_context_abi_native.py` 使用旧、新实际 COFF 的受控 DLL，覆盖两个操作值、零/非零元数据以及清洁、已有 pending、已有错误，共 24 项原生断言通过，五项伪造来源证明被拒绝。这些测试在无效 pool 处停止，只证明入口规则；真实注册和文件访问另行观察。

## 当前实际执行证据

原版进程的初始化返回点显示 ready 为 1、fd 字段映射非空、发布锁为零，Context 仍健康、元数据保持非零。没有直接写入 ready 或缓存。

另一次原版执行在 RAF 操作 5 的 `GetFileSizeEx` 返回点读到 API 成功、长度 17635929，RAF 对象内的原始路径也与项目隔离目录中的服务器 JAR 一致，文件实际大小独立核对相同。没有用开发宿主读取结果替换游戏返回值，也没有宣称所有 ZIP 内容读取或解压均已验证。

实际图保持 586 个对象、306 个元数据所有者，只替换一个 RAF 初始化元数据提供者，585 个对象保留。命名空间仍为 116032 类型、548778 方法、196423 字段；UFST 50495 行/72952 普通静态根、93 全部根跨度、83 选定跨度/54425 单元、91061 可见帧、518985 Trace 行均保持。文件所有者的 4096 单元根库仍与当前 Entry 绑定。没有新增 Java Code、类型、字段、根或导出。

新对象由两次独立汇编完整比较 COFF；共享不可变输入避免重复存储 8485 字节。主 PE 回执完整核对 11 个唯一对象；随后额外核对原始 PerfCounter Code 对象，共 12 个唯一对象，均核对命名重定位闭包。没有宣称全部 586 个对象重新做了全段核对。

## 下一处失败与清理限制

程序自然退出 70、无超时，System 三阶段完成、Main 标记为 `0/0/0`。最终报告是 Context kind 4、UID 116387、PC 0，但这些字段不能直接当作根因。

硬件写观察捕获首次 kind 4 的真实 RIP。通过仅供诊断的汇编别名与完整原始 COFF/PE 绑定，确定写入来自 **`PerfCounter` 构造器 UID 116372、PC 24**：调用 `ByteBuffer.order(ByteOrder)` 时接收者为空。原始字节码和实际栈槽都核对了这个空引用。此前的 `Perf.createLong` 没有产生可用 ByteBuffer；下一步需要独立观察其原生入口与返回，不能预填计数器或伪造 ByteBuffer。

原观察器白名单没有 kind 4，因此初次尝试在创建游戏进程前停止。本轮保留旧观察器，另建来源可逆的诊断副本，只增加 kind 4 和原依赖目录绑定；读取上限、Windows ABI、所属进程检查、线程控制和只写调试寄存器的约束保持。其他诊断别名对象同样未接入游戏图，原始段、指令、重定位、标志和展开信息完全一致。

**当前清理标记为 0、原生错误 170，报告仍有一个持有监视器。** 保留的 Entry 只为 kind 20 调用监视器错误终止处理，这次 kind 4 没有触发它。`run-a/failure-reports.json` 是严格核对的失败快照，明确记录资源生命周期检查未通过、原生内存清理未完成；它不替代原有成功清理断言，也不被记为正常返回验证。

## 后续与存储

先补齐真实 Perf 计数器/ByteBuffer 路径及错误终止清理，再继续 JAR 资源、区域回退、帮助和世界运行。未执行客户端账号测试、世界测试或 Computer Use，未安装新工具。辅助进程全部无窗口运行。

保留原版输入、存档、当前依赖与必要回执；本轮没有重试此前被自动审批拒绝的清理目标。

## 本机回执

材料位于忽略目录 `.boom/RAF-init-context-v811-a`，实际图为 `image-a`，主 PE 回执为 `PE-a`。失败的准备/诊断尝试不计入通过结果。

| 回执 | SHA-256 |
| --- | --- |
| `init-context-source-a/verification.json` | `9992e4a3ec7d28c003951fb8dc3f6d782f18b734f37ab7fb0c457b66b9224136` |
| `init-context-tests-a/verification.json` | `44cc8e0e82058359a35f9f39f5a55a5609f82259bff0f68b58f891bffa941b40` |
| `init-context-machine-a/verification.json` | `dbcfd333e02d99e2010190ff89c6613ea1e58e662e800901a0a7c272ff21b0f0` |
| `image-a/verification.json` | `aae932cce32df4fe9f010a5e23930283c51626d4170437f84fc7488cf72df418` |
| `PE-a/verification.json` | `ac683d12154170783668c3b067ca77f6810a10437aab58fdc24c6b2a0cffe9ad` |
| `run-a/failure-reports.json` | `2eb8e636b7b2b0f3850c95a9bca712d4a8d370d794604f8da48352bb5bade84c` |
| `run-a/execution.json` | `626dc12e7fe183d2f58d6f68ad8a1643dc90411dd1d52b8544590e0d6888c320` |
| `entry-scope-a.json` | `8809eec56e826cd67d5d8929c18e01b8cc51d1913893b3c3ab7b067d695e1049` |
| `init-entry-PE-a.json` | `173e7ca97e72a2876efe113eae1b30e9b9d46bcfca9ccd03f25ade902ac37c8c` |
| `init-entry-observation-a/verification.json` | `023b48cd2f70fd37bf69579e242937916c3824288e614cb0d8819113cd887b04` |
| `native-return-labels-a.json` | `3b0487aab5b84e0ffb5172aec8e90c9e2834087a74b58be101c86ebd9c119174` |
| `init-return-observation-a/verification.json` | `b67bb6de2a9c2e522df465e317c3e05013e53a176044b890b057ea1eaf2a949d` |
| `length-result-observation-a/verification.json` | `d2a45ede4f63e2bb74eed443f08b4fa8beacd7a38f47cbd1f2d5aaaf6b29db7c` |
| `kind4-watch-Source-inverse-a.json` | `c952d6dfd1861ea9ae83992df1fcca70371e10eb78e2a0be582069f34f21cccd` |
| `first-kind4-b/verification.json` | `c2402f64f3ac063246d700a875a0651d14fd9922c5a9f93c8e1212aa32da9b5f` |
| `first-writer-PE-a.json` | `b1aa84f902be1c39dcc7995f6b682451d8de7ec9b2fac1e9c3b1be479b64245f` |
| `constructor-original-Source-a.json` | `37e357388b4811177c77fcb452037b1cd6205edf25038f09bb3a99c6bd970a6a` |
| `next-Perf-ByteBuffer-a.json` | `50d61351eb22113eff0af050283cf6a5b5a8ad5220285a5d7b31badbbd4a7d43` |
| `context-effective/handoff.json` | `34ef4abde733cfc57228d845145873421fe4dec67457fa06b6775a15c321ccca` |

前一轮：[RAF 文件服务的 Context ABI 修正](RAF_CONTEXT_ABI.md)。
