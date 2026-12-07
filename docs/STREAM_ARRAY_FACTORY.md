# Stream 数组工厂的汇编接入与实际入口验证

原版 `ReferencePipeline.toArray()` 的零捕获 `IntFunction` 工厂已接入自研汇编后端。实际原版入口已返回真实工厂对象，越过上一轮的 CP 212 显式协议诊断，推进到 `ConcurrentHashMap.putVal` 的另一处运行时边界。

**当前仍是专用服务器 `--help` 开发入口前缀，帮助输出尚未完成。完整原版游戏、世界创建、汇编 Vulkan 游戏画面及游戏内多核/GPU/内存优化仍未完成。**

## 原版来源与生成范围

工厂来自原版 `java/util/stream/ReferencePipeline`（Class 7510）的 `toArray()[Ljava/lang/Object;`（UID 74257），PC 1、CP 212。原版 bootstrap 为 `LambdaMetafactory.metafactory`；SAM 为 `(I)Ljava/lang/Object;`，实例化类型为 `(I)[Ljava/lang/Object;`，静态目标为原版 `lambda$toArray$0(I)[Ljava/lang/Object;`（UID 74274）。

UID 74274 已在上一实际图中选择并编译。本轮重新核对原版 Code、缓存和真实 COFF 符号，继续保留该实现，没有重复编译或计作新 Java Code。来源重放使用的临时减选视图仅用于资格核对。

复用现有 static-primitive-SAM 来源、汇编、运行时和成员规则，生成一个普通 Class、三个方法和零个字段：类型 116031；构造器、工厂和 SAM 的 UID 分别为 548775、548776、548777。工厂对象 payload 和引用前缀均为零，失败根使用独立的一单元汇编存储库。SAM 汇编按精确 `int` 参数调用保留的原版 UID 74274。

## 构建与验证范围

实际图为 **586 个对象、306 个元数据所有者**。本轮 62 个变更对象包含 60 个替换和两个新增，保留 524 个对象。61 对汇编分别运行汇编器，完整比较 122 个独立 COFF 对象；另一个变更是只读 CP-ROM。共享不可变汇编输入避免 891786845 字节重复生成，约 850 MiB；没有替换旧源文件。

类型/方法/字段容量为 116032 / 548778 / 196423，运行时类型行 110146。UFST 保持 50495 行和 72952 个普通静态根；全部根跨度 93、选定组件 83 个跨度/54425 单元。可见原版帧继续保留 91061，Trace 增至 518985。GET 八处、SET 两处访问内核和原版构造器待实现模型（42429 项）保持。堆仍为 explicit/quiescent 非移动模型。

当前 PE 完整核对 **75 个唯一对象：62 个变更、13 个保留**，涵盖字节、重定位、初始数据/BSS 与展开信息。成熟 materializer 保持原文件；当前链接 map 只用于寻找候选地址。未宣称全部 586 个对象重新完成全段验证。PE 导出保持 65295。

来源拒绝检查通过：Lambda 十一项、CP 绑定七项、成员索引七项、诊断移除七项、保留的编译器所有 SAM 表五项、字节数组命名空间十四项、WinSock ordinal 八项。原有 113 张编译器所有表/4325 行独立重选后保持，无新接收者；新生成类的 SAM 进入原版声明表。另有 103 项受控原生案例通过，**其配套目标用于隔离测试，不代表原版 UID 74274 已实际执行**。

## 实际执行与下一边界

本轮程序自然退出 70，无超时；Main 标记为 `1/1/0`。严格报告确认清理标记 7、原生错误码零，退出前持有的一个监视器由错误终止路径释放，退出后为零；目录句柄、根和缓冲租约平衡。当前 Entry 的 `--help` 参数与实际 PE 的 UTF-16 字节一致。

独立硬件断点观察确认真实原版入口中的 UID 548776 返回合法堆对象：类型 116031、零引用/零 payload、Class 状态 2、失败根清零、Context 和 pending 清洁。观察仅改动调试寄存器，没有改写代码、Java 数据、Context 或返回值。**这里只证明实际工厂返回，没有宣称 SAM 或原版数组实现完成执行。**

| 新的首次边界 | 实际结果 |
| --- | --- |
| 原版调用者 | Class 6776，`java/util/concurrent/ConcurrentHashMap.putVal(Object,Object,boolean)`，UID 67882 |
| 原版指令 | PC 17、CP 98、`invokevirtual Object.hashCode()I` |
| 首次 Context | kind 20、UID 67882、PC 17、深度 26、pending 0 |
| 实际错误写入点 | 保留的类归档汇编适配器 `csar_error`，RVA 149409475 |

错误写入点已通过当前 PE 全段材料与私有 COFF 符号绑定到原汇编来源。尚需定位类归档请求的具体缺口；不能把 `putVal` 或 `hashCode` 本身直接记为缺失 Java 方法，也不能将推进到新边界记为帮助输出或游戏启动完成。

本轮未读取账号或令牌，未运行客户端或创建世界，没有使用 Computer Use、JVM/GraalVM 回退或 OpenGL 交付路径。所有 Python、汇编器与辅助测试进程无窗口运行。

## 存储与本机回执

只审计了本轮两个新链接副产物 `.lib/.exp`，共 22081514 字节，无当前材料引用。自动审批以 `blocked by policy` 拒绝删除，命令进程未创建、删除零文件，未改用其他方式或重试此前被拒绝的目标。创建时共享输入减少了本轮重复存储。

输入、生成物与回执保存在忽略目录 `.boom/stream-array-factory-v808-a`；当前实际图为 `image-a`，有效来源上下文为 `context-qualified/handoff.json`。临时辅助脚本和生成物不提交 Git。

| 回执 | SHA-256 |
| --- | --- |
| `source-b/verification.json` | `1dc1ada4e784cc4b257f513198a22efa302f3fa9925170e542912ba23247086f` |
| `original-code-a/verification.json` | `2bafdc500409f6e128c28a4748857d4d56129c8ac076648ef2148f13151482df` |
| `runtime-machine-a/verification.json` | `713ba91a7dac40b300ead6742bbef643e990740991ab64fbc30791621c77257d` |
| `consumers-machine-a/verification.json` | `0c7b4afdd068716050c70f2b67805bf35e35bd97388cb2672ec817e9f2838d1c` |
| `code-machine-a/verification.json` | `55edc880d696070b00f7939062fdbda77be9a04ec61acc0edc52123cf90c389a` |
| `Lambda-source-tests-a/verification.json` | `ad683a6fe7bea13f06b7de8a2fedbbee135bb1a393f76016e5eba3b062b8e4de` |
| `Lambda-native-tests-a/verification.json` | `059ec9d83cacd43a35b2907b13640d8757ccdf1f6d2978b7bdfce6d316296006` |
| `CP-binding-tests-a/verification.json` | `57bceb16652c28f532f720bbcf3ceefc85dab8590957ae9677693c25188839af` |
| `indexed-members-tests-b/verification.json` | `4a406224e315cfcaa4e7a59f7ddc3dfbd93be3fea6690f51b819ca5df838ef99` |
| `diagnostic-retirement-tests-a/verification.json` | `2c63a82211d63d0ef76c06074baa3a90d60b7c14f6ca7d1192ff528a4f22239b` |
| `source-owned-table-tests-b/verification.json` | `659b90af032cf925c65ee2ca025b5e9d5d7c30ca05fc3505846d52fde82979eb` |
| `bytearray-namespace-tests-b/verification.json` | `bedbf3a50b6edaad3b33d6bead19073f2a1f496e85b1215c429fc285b596e673` |
| `image-a/verification.json` | `aa629944f8163454fb9b9ffea9b293a994a1720fa04e33590d9e5e17baa2c255` |
| `PE-a/verification.json` | `d0b42f929a8d874edaa8a9e1930dccaacae87c2563937500a0677510098c1667` |
| `run-a/strict-reports.json` | `8f231ce4427eeb805932f9ffca0892dc6cb7462e4a5bc1fed8fe0c04845a3c17` |
| `entry-scope-a.json` | `6ea84f32754003ca4d88111511b1fba607049631f2de0f9d1dd0c300ced87aa6` |
| `factory-return-b/verification.json` | `b9d3939e142706dc4bbee944953e24ad2b6ba768444f0bebb23677072f1df25b` |
| `next-original-kind20-a.json` | `e4ad019535b44882d9d0ef65e402ab5cdaa88c3e0c8133c435c6305f5c81f06f` |
| `next-writer-binding-a.json` | `658d3196bc25447c550cc3e20b143cbdaea9c827bb36f9b8f1f5142398d39294` |
| `paired-input-production-a.json` | `7f708747dec2ce32d049e940a794275161de0a3906b864d42027b5309b93b42c` |
| `context-qualified/handoff.json` | `9d876ecbcd50c4a900f0821279c823396b709925ffe1f5a3f177a62c70041f51` |

前一轮：[原版选项库完整 Code 清单与批量接入](OPTION_LIBRARY_CODE.md)。
