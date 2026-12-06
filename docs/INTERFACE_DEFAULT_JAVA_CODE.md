# 原版接口默认方法的汇编接入

本阶段从[私有实例引用阶段](PRIVATE_INSTANCE_HANDLE_DISPATCH.md)的实际 534 对象映像继续，接入 `yv.b` 在 CP156 调用的原版接口默认方法。新映像已执行原版入口，观察到默认方法及其构造函数正常返回；首个停止已推进至 `java/util/regex/CharPredicates.ASCII_DIGIT` 的 CP419。完整原版、世界创建、客户端、Vulkan 及游戏内多核／GPU／内存优化仍未完成。

## 原始代码与实际对象

实际接口调用为 `yv.b(Ljava/util/function/Supplier;)Lyx;` 的 UID530365、PC14、CP156、opcode185。完整原版分派表 107865 的 53 行都指向 `yx.a(Ljava/util/function/Function;Ljava/util/function/Function;)Lyx;`（类 53610、UID530569）。上一阶段已核对实际 PE 中各行指向该目标的未接入诊断；本阶段以实际原版方法体替换该停止入口，保留完整接收者表。

自研依赖选择补入两个原版方法：默认方法 UID530569 和 `yx$8` 构造函数 UID530614。五个编译过程均重新核对原始 Class、Code、缓存汇编及操作数验证结果，再进行实际／规范 COFF 比较。没有新增 native 实现、引导协议或分派表，也没有修改已选的原版方法和命名空间。

类 53622（`yx$8`）新增一个真实类状态及失败根。普通根由 34,112 增至 34,113 单元，旧根索引和 32,424 条 UFST 字段记录保持不变；没有新增静态字段。UFST 更新当前根边界和原版选择摘要。两个已由真实代码提供的停止入口被退役，其他诊断源字节保留。原版可见帧记录由 90,377 增至 90,379 条。

新映像保留 530 个旧对象，替换四个并新增一个，共 535 个对象、253 个元数据所有者。五个变更对象、六个保留依赖完成 COFF 到 PE 的代码、数据、重定位、初始 BSS 和栈展开核对；另外的链接对象通过实际引用和完整命名重定位闭包核验，不声称所有对象均重新逐字物化。保留的虚方法目录也完成本次完整物理核验，候选地址仅用于核验前定位。

## 实际执行范围

无需账号的原版入口自然退出，退出码 86，没有超时。System123 完成，Main 初始化／调用／返回标记为 `1/1/0`；清理标志为 7，native 错误和最终持有监视器数为零。当前 UFST、根边界、信号、资源、引用等待及原生内存报告通过严格检查。该入口仍是开发用原版服务器帮助路径，不能记作完整游戏或世界启动。

所属进程的只读硬件断点观察到 UID530569 正常返回原版类型 53622，Context 错误和待处理异常均为零。对象载荷为 24 字节，引用前缀为三个单元。原始构造字节码、Field64 与运行时字段映射分别确认以下存储；实际对象中的三个值均等于相应原始参数。

| 原版字段 | Field ID | 载荷偏移 | 原始参数 |
| --- | --- | --- | --- |
| `c` | 193758 | 16 | 原始 `yx` 接收者 |
| `a` | 193756 | 0 | 第一个 `Function` |
| `b` | 193757 | 8 | 第二个 `Function` |

观察只改变所属进程的硬件调试寄存器，没有修改 Java、Context 或代码。这证明默认方法和构造函数的返回及字段存储，不据此宣称后续编码／解码业务、世界或客户端已运行。

## 下一处真实停止

首次硬件观察到的停止为 `java/util/regex/CharPredicates.ASCII_DIGIT`，UID72187、PC0、CP419、opcode186；错误种类 45057，待处理异常为零。原始 Class SHA256 为 `ddce0b11b72421ac6bac85edd117e3b5b469dd2ce9ce43340f8427dbfbbed67f`，调用方法 Code SHA256 为 `d94f789ff70143f94465f7472a47b6149aa9c234ede511a8bdba3fe2388a8a6e`。

标准 metafactory 返回 `Pattern$BmpCharPredicate`，SAM 和实例化签名均为 `(I)Z`，没有捕获。实现句柄是 `REF_invokeStatic`，目标 `CharPredicates.lambda$ASCII_DIGIT$18(I)Z`（UID72198、访问标志 4106）；其 Code SHA256 为 `393cd4244f1a037153e560f919d433960fd0c22fefc473234980a078a2b01875`。下一步需要把带整数参数的静态谓词引用接入实际映像。最终清理 Context 的 UID175260、PC130 与首个停止分别保存。

## 回执

本地回执位于忽略目录 `.boom/interface-default-code-v782-a/`：`original-code-a/verification.json`、`machine-a/verification.json`、`frame-machine-a/verification.json`、`image-a/verification.json`、`PE-a/verification.json`、`run-a/strict-reports.json`、`capture-return-a/verification.json`、`frontier-a/verification.json`、`next-source-stop-a.json`、`next-handle-details-a.json` 及 `context-current/verification.json`。

可执行文件大小为 843,005,440 字节，SHA256 为 `c60f994179ef407546abbffa86aa96f6841a6c9e87e4538edba2fd889c8768fb`。启动器仍仅面向玩家提供启动操作，输入准备、翻译、汇编及着色器处理属于自动启动流程；这些最终交付项继续单独验收。
