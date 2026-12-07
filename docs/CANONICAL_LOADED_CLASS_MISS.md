# 已加载类名称查询修正与资源包边界

实际原版入口不再在查询 `joptsimple.HelpFormatterMessages` 时触发类归档适配器的 Context 20。新增汇编分支处理当前规范名称目录中不存在的“已加载类”查询，原版 Main 随后进入自身的 Java 异常捕获分支并返回。

**帮助文本仍未输出，完整游戏、世界创建、汇编 Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。退出码 0 和 Main 返回不等于这些目标完成。**

## 从实际请求定位原因

硬件断点在原版进程中读到加载器键 2、名称 ID `0xFFFFFFFF`、完整 String `joptsimple.HelpFormatterMessages`。当前查询组件和类归档组件已完成实际 PE/COFF 全段绑定；栈布局、调用返回地址、String coder 和内容均独立核对。观察只修改调试寄存器。

锁定的 32 个应用归档中没有对应 `.class`，jopt-simple JAR 中有 `joptsimple/HelpFormatterMessages.properties`，804 字节，SHA-256 为 `46902414be69c9026b538763e15cb8b0c944886d7cbe0228f74db8d41815575b`。原版 `ResourceBundle$Control.newBundle0`（UID 65747）先调用 `ClassLoader.loadClass`，包含 `ClassNotFoundException` 捕获和 properties 分支。归档中的缺类事实不扩展为任意模组或未来加载器的缺类结论。

上一轮 Context 的 UID 67882/PC 17 是错误报告中的字段，不能单独据此把 `Object.hashCode()` 当作根因。本轮直接观察实际的类加载请求，明确了资源包路径。

## 汇编修正的范围

新增正式来源工具 `scripts/class-loaded-canonical-miss-source.py` 和汇编片段 `native/providers/class_loaded_canonical_miss.asm.inc`。只有完整 UTF-16 名称比较后确认不存在规范名称 ID 的分支，才进入既有只读已加载记录探针。

探针保留实际加载器、堆生命周期和 SourceBook 绑定检查；当前 epoch 的命名类发布只能使用目录内有效 ID，因此该查询可以返回健康的“没有已加载记录”。这项结果不表示类路径中不存在可加载的类，不构造 `ClassNotFoundException`，不伪造资源或属性内容。已知名称原有路径保持；未知自定义加载器、非法元数据、未绑定生命周期、待处理异常和未支持的名称表示仍受原有保护。

独立重放完整注册表：116032 个类型行、53589 个规范名称、2366989 个 UTF-16 单元，重建汇编与实际注册表组件一致。三个加载器的 coverage 仍为 `0/0/0`，没有预填已加载条目、类镜像、定义或初始化状态。后续类加载器/变换链扩展必须重建并重新核对对应命名空间。

来源测试通过十一项拒绝检查，包括行缺失、可发布类型的名称越界、加载器越界、字符串范围/哈希错误、名称重复、完整名称比较缺失、自定义加载器保护被改写、探针检查被删及 pending 保护被改写。

## 实际构建与返回路径

实际图仍为 586 个对象、306 个元数据所有者。本轮只替换一个补充归档查询对象，保留 585 个对象；未添加类型、方法、字段、根或 PE 导出。完整比较一对独立汇编器产出的 COFF，共享不可变输入避免 10571 字节重复生成。命名空间、UFST 50495 行/72952 普通静态根、93 个全部根跨度、83 个选定跨度/54425 单元、91061 可见原版帧、518985 行 Trace 均保持。

当前 PE 主回执完整核对九个唯一对象，其中一个变更、八个保留。随后为捕获原版 Main 的真实异常，另外完整核对其原始 Code 对象，共十个唯一对象；没有宣称全部 586 个对象重新完成全段检查。私有处理器地址通过原汇编的一处仅供诊断的额外公共别名确定；原始指令、数据、重定位和展开信息保持，诊断对象没有接入游戏图，也没有反汇编程序来替代后端。

原版 Main 实际使用 `--help`，自然退出 0、无超时，标记 `1/1/1`、Context 无错误、pending 为零。严格报告确认清理标记 7、原生错误和持有监视器均为零，资源生命周期检查通过。

**stdout 为空。** 独立硬件观察确认程序进入原版 Main 的 PC 902 异常处理器，捕获真实堆对象 `java/util/MissingResourceException`（类型 6533）。异常消息为找不到基础资源包 `joptsimple.HelpFormatterMessages`、区域 `zh_CN`；另一个字符串字段是 `joptsimple.HelpFormatterMessages_zh_CN`。随后原版捕获分支记录失败并返回，不能把这个正常返回算作帮助流程完成。

## 下一步

继续定位原版类加载器的资源查询、JAR 内 properties 字节读取和区域到基础资源包的回退路径。基础 properties 输入已经存在，不能通过伪造同名 Class、跳过资源包流程、强制更改区域或改写返回值来替代实现。

本轮没有客户端或世界执行，没有读取其他启动器或账号，没有 Computer Use、JVM/GraalVM 回退和新工具安装。所有辅助进程无窗口运行。未重试此前被自动审批拒绝的清理目标，旧生成物、原版输入、存档和必要回执继续保留。

## 本机回执

材料位于忽略目录 `.boom/class-archive-request-v809-a`；实际图为 `image-a`，主 PE 回执为 `PE-b`。未完成的 `PE-a` 核对不作为成功证据。

| 回执 | SHA-256 |
| --- | --- |
| `request-b/verification.json` | `beeff569417a7fc011dabb1065c1c9937f9db7e81d71ee19a020ea094bc71c36` |
| `request-frame-source-a.json` | `3e862ecc19a53e8bcda5a869bc2c63c3553743ca45447cad78a7fc03b10a14b3` |
| `bundle-original-source-a.json` | `e8864dcec89a030f72fcd7f9c84c0d9df829fc7cf7fc8d88e8b066403c0226ac` |
| `canonical-miss-source-b/verification.json` | `98bd32ea7ca84de0a067a207942e6558eb7f0601e2b7ec9b1e2c127d9f51f695` |
| `canonical-miss-tests-b/verification.json` | `be82b6ed12727b52e256b12eed598dd4e768915e91483862f238bed0b2e096c8` |
| `canonical-directory-admission-a.json` | `348e9c99806595794a0786413d0dab919de3c04b5b16453c7b6b480d0cc9c2d8` |
| `query-machine-a/verification.json` | `5303f146557c318615636b851cbb9ca4f6ae4be44d8d4442e3aa73dc53325451` |
| `image-a/verification.json` | `ccd3ef31d725c32428975e7f6543a0f4e98bfc7f7b8e95eeb0ba376ca30eb40f` |
| `PE-b/verification.json` | `b05689dcd0b0ac21595f406c5f2761e4d8c52f681ac678c6c1a69ac8eea7a576` |
| `run-a/strict-reports.json` | `94e8dcff28b908bb659340885b712ca885469b11d915a75387f9516db11c019f` |
| `entry-scope-a.json` | `e7db66fa11aa5a905fa0b4a0c06369833922d4cd4f2e8c7b9247a4efbb667128` |
| `Main-original-return-source-a.json` | `cd9037fce53538029ceda46f93640891ded8f82aec698cffc112cea501cf8101` |
| `Main-handler-label-source-b.json` | `50816e86584a83dce822248b812d9b384edb68a012a8a7c1f795cdb0d2bbab56` |
| `Main-handler-PE-a.json` | `9b5a822e225e0c487a90bd90c3f8363172d7c65071a03397ab96d11a280b8525` |
| `Main-catch-b/verification.json` | `11640fac9c05d01a2fdff5b827ac2cb83b1f7f3ef79c7c55981662daeaf99184` |
| `next-original-exception-a.json` | `91dc524dfdd9c0dba85797eeb85592c51cc78ea394eece9873a1dd2637b45a00` |
| `paired-input-production-a.json` | `1c6bcc7a5b0f6349d8675e9b1110082c2df0d44a585e06e6ec385dbc42145839` |
| `context-effective/handoff.json` | `fc363cc9fd7eb4e031ffc0d5b004eb22b084c84d0092d7f221f95ff9db0cb529` |

前一轮：[Stream 数组工厂的汇编接入](STREAM_ARRAY_FACTORY.md)。
