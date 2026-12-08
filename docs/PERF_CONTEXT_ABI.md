# Perf 运行时修正与 Inflater 异常

Perf 原生注册和计数器操作不再因正常的执行元数据被跳过。原版进程中的 `Perf.createLong` 后端已返回真实 DirectByteBuffer：类型 5455、容量 8、原生地址非零，Context 无错误、pending 为空。

**完整原版、帮助输出、世界创建、汇编 Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。当前程序因 Java 初始化异常退出 70，Main 尚未调用。**

## 变更与实际验证

先完整核对旧 Perf 提供者在实际 PE 中的 COFF 段、重定位、BSS 和展开信息，再观察真实入口。操作 0（注册）被调用时，所有者已打开、注册状态为零、Context kind/pending 均为零、第四个 QWORD 非零。旧服务因此直接返回，后续无法获得有效 ByteBuffer。

新增 `scripts/perf-context-abi-source.py`，只修正这个服务的一处判断：pending 位于偏移 16，偏移 24 的执行元数据完整保留。所有者生命周期、六项原始注册表验证、计数器、原生内存租约、ByteBuffer 构造与关闭调用保持。整份来源可逆变换回原文；原始 `native/providers/perf_self.asm.inc` 不变。

`tests/perf_context_abi_native.py` 对旧、新真实 COFF 的受控 DLL 执行 84 项入口断言，覆盖七个操作值、零/非零元数据和清洁/已有 pending/已有错误；五项伪造来源证明均被拒绝。无效 pool/argv 使测试停止在入口，不把这些断言算作真实计数器、内存或完整游戏验证。

另一次原版执行在 `perf_create_long` 返回点观察到真实、正常布局的 DirectByteBuffer 对象、容量 8、原生地址非零，旧的空引用失败被越过。观察只修改调试寄存器，不写 Context、Java 对象、指令或返回值；诊断别名对象没有接入游戏图，其原始段、指令、标志、重定位和展开信息完全一致。

实际图仍为 586 个对象、306 个元数据所有者，仅替换一个非元数据 Perf 提供者、保留 585 个对象。新对象由两次独立汇编完整比较 COFF；共享不可变输入避免重复存储 26854 字节。当前 PE 完整核对 12 个唯一对象及命名重定位闭包，没有宣称全部 586 个对象重新完成全段核对。

命名空间保持 116032 类型、548778 方法、196423 字段；UFST 50495 行/72952 普通静态根、93 全部根跨度、83 选定跨度/54425 单元、91061 可见帧、518985 Trace 行均保持。RAF 的 4096 单元根库仍在实际 PE 中绑定到 Entry。没有新增 Java Code、类型、字段、根或导出。

## 当前真实异常

程序自然退出 70、无超时，System 三阶段完成，Main 标记为 `0/0/0`，stdout 为空。当前 Context 为 kind 16、UID 44406、PC 24；没有单凭这个 UID 推断根因。

在 Entry 开始清理之前读取真实 pending Throwable，异常链依次为 `ExceptionInInitializerError`、`IllegalStateException`（`Unexpected initialization failure`）、`NullPointerException`（`Inflater has been closed`）。对象、类型映射、字符串和 cause 字段均来自当前进程。下一步核对 Inflater 的真实初始化、原生状态与所有权，不能伪造解压结果或跳过资源读取。

本次 Java 异常路径完成清理：标记 7、原生错误 0、持有监视器 0，原有资源和原生内存所有者检查通过。报告解析器只增加本次精确的 kind 16/UID 44406/PC 24、Main `0/0/0` 范围，其余生命周期断言保持。

这不表示所有错误终止路径已经完善。上轮 kind 4 的专用监视器 abort 覆盖缺口尚未单独修复，本轮是正常 Java 异常展开之后的清理结果。

## 同类边界排查与后续

为减少重复排查，额外扫描当前可映射的 581 份汇编输入，发现 Inflater 初始化/服务中的四个同形判断候选；另有五个对象不能通过同名 `.asm` 映射，未纳入这项扫描。这个只读清单不证明候选就是运行时根因，也不授权自动改写。下一步仍须把实际入口、来源与机器代码绑定后验证。

此前 RAF 注册与 17635929 字节 JAR 长度观察属于上一轮图；本轮保留其实现和来源证明，不把旧观察重标为本轮执行。继续完成 Inflater、原版资源与区域回退，再推进帮助、世界、完整客户端和汇编 Vulkan。

本轮没有账号读取、客户端/世界测试、Computer Use、新工具安装或删除操作。辅助进程无窗口运行；未重试以前被自动审批拒绝的清理目标，原版输入、存档及当前依赖保留。

## 本机回执

材料位于忽略目录 `.boom/perf-context-v812-a`，实际图为 `image-a`，主 PE 回执为 `PE-a`，实际运行及严格报告位于 `run-a`。

| 回执 | SHA-256 |
| --- | --- |
| `Perf-context-source-a/verification.json` | `07864b9516d823837d4812b298b9d1bc35995d01b629a44b84f6f0ce8287973c` |
| `Perf-context-tests-a/verification.json` | `d510022ab689f6c496e339035e393e199bb98b76f965d35554c9bce9d1737c32` |
| `Perf-context-machine-a/verification.json` | `61f14fa9cc92b5df59dea53fd8fb2acbf26cec85e9ac6d2058e07208b62489d4` |
| `image-a/verification.json` | `cb6558c6be5984f24dd3e07552141bcc1d1e10ddbda4f6b7f5fdf7a7a8e5c5e1` |
| `PE-a/verification.json` | `afb33751148e8f854a2e85bcc26416fe88461314dad53c2a972baaaf82924890` |
| `run-a/strict-reports.json` | `b869f7b520835e181490bc70c6904ba2339e7bc7dcbd12dc4c3235e32d105368` |
| `run-a/execution.json` | `92204cb5de74f80e8fb3f32f24d3ad905cf8f87f80c1668b434bfcf4247c36db` |
| `entry-scope-a.json` | `43c28e290af7daee346d3facc554d8fdd51ae669568dd4a3a095f595a4f405c9` |
| `Perf-entry-PE-a.json` | `458b13ae9ad02eb407fafe551c5cf8a66aeb5aeb3b787c1505ff953bec16824e` |
| `Perf-entry-observation-a/verification.json` | `081710fbbbe21bd5fcbb901eccefcd00151e2a46f6f12b44b67ecd1a932aac0d` |
| `Perf-return-label-a.json` | `e56868019d4ff28f0ed1aa71756c409435eee4c4ced4f215424773794ee87ee9` |
| `Perf-return-observation-a/verification.json` | `78d7dd56f979df92f0ee32f1853c1523ddc952b45867c78f031d3ef699f5ee60` |
| `Entry-capture-label-a.json` | `4550584a38119ce123834dea7ffb8499b02ae5e6f9086af549b760b6128e4c93` |
| `pending-exception-a/verification.json` | `5ab0e4070d3f1f5586378ca2e612f1cd412cc3a4a2a8abc3302d34aec4cf5a09` |
| `legacy-Context-candidates-a.json` | `cf31598200070a5e2e748ca70dd1f14d640d04759031acbfc274396c0769b192` |
| `next-Inflater-exception-a.json` | `7bf542eb94c4c911b43417ff65c484921e24fe3037d9dd32a2a2e515ee29f4de` |
| `context-effective/handoff.json` | `dfbb12a29d1d34127091806f20f7355084705c3ed217893d3b2469e9c44678a5` |

前一轮：[RAF 初始化与真实 JAR 文件长度](RAF_INITIALIZATION.md)。
