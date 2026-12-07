# RAF 文件服务的 Context ABI 修正

原版资源包路径中的“ZIP 文件为空”并不是输入文件损坏。实际 RAF 汇编服务把 Context 的第四个 QWORD 当作异常状态，遇到正常执行中的非零元数据便跳过文件操作、返回零。本轮修正这七处判断，使错误能够沿真实文件路径暴露。

**完整游戏、帮助输出、世界创建、汇编 Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。当前程序退出 70，不能称为启动成功。**

## 实际输入与故障证据

原版 `ResourceBundle$Control$2.run`（UID 65759）实际查询 `joptsimple/HelpFormatterMessages.properties`，AppClassLoader 的 URL 查询返回空。31 个类路径 URL 已被消费，成功打开的 JAR 加载器仍为零。原版 `URLClassPath.getLoader`（UID 112030）的异常处理器实际捕获 `java/util/zip/ZipException`，消息为 `zip file is empty`。

被查询的原版服务器 JAR 实际为 17635929 字节。jopt-simple 原始 JAR 中的基础 properties 为 804 字节，SHA-256 为 `46902414be69c9026b538763e15cb8b0c944886d7cbe0228f74db8d41815575b`。没有改写输入、填充资源或强制更改区域。

硬件执行断点确认旧版 RAF 服务首次进入时是操作 0（打开），Context kind 和 pending 均为零，第四个 QWORD 非零。旧入口因此返回零，甚至不会验证或打开真实文件。观察仅修改调试寄存器，不修改 Java 对象、Context、指令或返回值。

## 汇编修正与验证范围

新增 `scripts/raf-context-abi-source.py`，从完整旧复合汇编中投影七处判断：异常仍检查 kind 和 pending（偏移 16）；偏移 24 的执行元数据完整保留。原始 `native/providers/raf_io_shared.asm.inc` 不变，历史回执可继续复现。

整份来源可以逆变换回原文，只有 `boom_provider_random_access_file_service` 的七处判断改变。FIS/FD 前缀、原生文件 API、回调、所有权、请求清理、注册根和 drain 保持。未用固定文件长度、伪造字节、预填注册表或 JVM 回退掩盖问题。

`tests/raf_context_abi_native.py` 对旧、新真实 COFF 分别链接受控 DLL，六种操作分别覆盖零/非零执行元数据、清洁 Context、已有 pending 和已有错误，共 72 项断言通过；五项伪造来源证明均被拒绝。无效 pool/argv 保证这些测试只覆盖入口判断，不能算作真实文件 I/O、Java 执行或完整游戏测试。

实际图为 586 个对象、306 个元数据所有者：替换一个非元数据 RAF 提供者，保留 585 个对象，独立汇编两次并完整比较 COFF。当前 PE 完整核对十个唯一对象的指令、数据、重定位、初始 BSS 和展开信息，并核对命名重定位闭包；没有宣称全部 586 个对象重新完成全段验证。

命名空间保持 116032 类型、548778 方法、196423 字段。UFST 为 50495 行、72952 个普通静态根；全部根跨度 93、选定跨度 83/54425 单元、原版可见帧 91061、Trace 行 518985 均保持。新 RAF 的 4096 单元文件所有者根库已在实际 PE 中与 Entry 的首个选定根跨度绑定，初始值为零。没有新增导出或 Java Code。

## 当前实际停止位置

修正后的程序实际自然退出 70，无超时。System 的三个初始化阶段完成，但原版 Main 类初始化依赖中的 RAF 打开操作先失败，因此 Main 标记为 `0/0/0`，**本轮没有调用原版 Main 方法**。这与上一轮捕获资源异常后 Main 返回的 `1/1/1` 是不同路径，旧结果没有重标为当前结果。

实际 Context 为 kind 20、UID 112599、PC 3。额外的只读观察确认错误写入前 RAF 注册表的 ready 为 0，缓存的 fd 字段映射为空；文件服务按原有保护拒绝继续。来源中的 RAF `initIDs` 另有三处相同的旧 Context 判断，下一步需要独立核对并观察该初始化入口，而不是直接写入 ready 或字段映射。

专用早停报告解析器要求这个精确 UID/PC 和 Main `0/0/0`，保留原有资源与生命周期检查；未把正常返回的断言简单放宽。清理标记 7、原生错误 0，错误终止前持有一个监视器，abort 实际释放一个，终止后持有数为零。目录句柄、资源和原生内存所有者检查通过。

诊断分支地址通过额外公共别名确定，全部原始段、指令、重定位、标志和展开信息与游戏对象一致。诊断对象没有接入游戏图，没有用反汇编替代自研后端。

## 后续工作与存储

先补齐真实 RAF 初始化和 JAR 读取，再继续基础 properties、区域回退、帮助与世界启动。客户端账号测试仍暂缓；本轮没有世界执行、Computer Use、账号读取或新工具安装。辅助进程全部无窗口运行。

本轮共享不可变汇编输入避免重复存储 64476 字节。先前被自动审批拒绝的清理目标未重试；当前构建、原版输入、存档和验证回执保留。旧副产物须经引用核对后再清理。

## 本机回执

材料位于忽略目录 `.boom/property-bundle-resource-v810-a`。真实图为 `image-a`，主 PE 核对为 `PE-a`，原版运行在 `run-a`。最初使用 Main 返回断言的 `strict-a` 失败；当前有效回执是 `run-a/strict-reports.json`，不将失败尝试计为通过。

| 回执 | SHA-256 |
| --- | --- |
| `RAF-context-source-a/verification.json` | `be0247d02c87a428071eb8e2e1dc073d7111d1300aef1c33ef3132f06883dee1` |
| `RAF-context-tests-c/verification.json` | `c3c74a5d57a9045474dd34dcddda4d754e3f6157b9fb134d17d6e24eb0e085aa` |
| `RAF-context-machine-a/verification.json` | `a0d60fc4210ef5878683b1f5782b170d879d20013c8e9755d1ccb1057d942e07` |
| `image-a/verification.json` | `7416575395cb3d00a8ded4eca32827a118cf621214484a2a1091f04faaed573c` |
| `PE-a/verification.json` | `2171257d61b3f421f01b67daa56229c2f9957e6c0fcdb4e9fdd04e83edd8aae5` |
| `run-a/strict-reports.json` | `6cc8aae2c92c06df8c7acf0defff6e2b178b4dae3814cf6eef0078243ffb7ef7` |
| `run-a/execution.json` | `d30bbc10f71ce422aded41167db66ddf40a9d895e1d57eec15570c778978dd23` |
| `entry-scope-a.json` | `a278339b5aebe144cbce641ad314805956bedc1ba4da84f8d633db2c0bb06671` |
| `RAF-entry-observation-a/verification.json` | `f52d3fbb2223a37b51ac6cb5ef12d3b5593e2e4d7b39443e264b565f35b40ec2` |
| `jar-error-a/verification.json` | `d0758950bdf9fbc30cc716f2870d3efe26d290f3821ae16189cc5937e2cd8e03` |
| `resource-return-a/verification.json` | `d568bce651f679de1b086f093b233104b3cd081804cca198196c5a43c142e06e` |
| `RAF-stop-label-a.json` | `6b6de315c905ca00e4686da370cf13aa00fa78f751488fecd737d169c48b3adc` |
| `RAF-stop-observation-a/verification.json` | `12de24de541137d21a53d17189bf30799873262eaefa32a28037e60190f5fd71` |
| `early-stop-Source-a.json` | `db40bf3cee443c82e86e6859c67d2b090df08f2981bcec3a645a60dd3ae4bd62` |
| `next-RAF-initialization-a.json` | `c9e2037eac286fe4534fd7aa7d17d791aed6923de7fb6192413378ca10753304` |
| `context-effective/handoff.json` | `4119c7c918aa17b36224d9aa0328874c8ae7ccefebf4963fec60bf6dfd69911c` |

前一轮：[已加载类名称查询与资源包边界](CANONICAL_LOADED_CLASS_MISS.md)。
