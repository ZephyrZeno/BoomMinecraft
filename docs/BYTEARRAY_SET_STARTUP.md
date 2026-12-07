# 原版字节数组 SET 与实际写入验证

原版 `ByteArrayAccess` 的两处普通 `VarHandle.set` 共享 CP 已接入汇编适配。实际原版入口越过此前的 SET 诊断；只读硬件观察确认原版 int setter 实际改变了目标数组的四个字节，内容与传入值及接收者指定的大端顺序一致。

**完整原版游戏、世界创建、Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。完整 SHA 摘要、DRBG 输出及随机字节结果也尚未验证完成。**

## 原版来源与汇编适配

新增位置为 `sun/security/provider/ByteArrayAccess` 的 CP 13（`set([BII)V`）和 CP 32（`set([BIJ)V`），覆盖已选择原版 Code 的六处指令：`i2bLittle`、`i2bLittle4`、`i2bBig`、`i2bBig4`、`l2bBig` 和 `l2bLittle`。

适配保留原版 `VarHandle.set(Object...)` 的 signature-polymorphic 声明和注解来源，将调用交给已经翻译的六个原版 static setter。支持的直接接收者为 `VarHandleByteArrayAs{Chars,Shorts,Ints,Longs,Floats,Doubles}$ArrayHandle`；原版 setter、索引检查、接收者字节序、Unsafe 未对齐写入和浮点原始位转换继续由其完整原版 Code 执行。

| 原版值类型 | 原版 setter UID | 写入宽度 |
| --- | --- | --- |
| char | 47800 | 2 |
| short | 48164 | 2 |
| int | 47972 | 4 |
| long | 48068 | 8 |
| float | 47908 | 4 |
| double | 47843 | 8 |

四个紧凑 argv 单元按接收者、byte[]、索引和值原样转发，long/double 仍占一个 64 位单元；适配不进行数值转换，也不直接替原版 setter 写数组。返回按 void 协议归零。

来源模块核对原版 Class 字节、声明、注解、完整 setter 指令流、已选择 Code 摘要、原版 index helper、精确字段映射及现有 GET 来源。只接入类型匹配的普通 SET；没有扩大到 volatile/release/opaque、ByteBuffer、间接接收者或非精确调用的自动转换。精确类型不匹配走既有原版 WrongMethodTypeException 构造；尚未实现的非精确转换仍产生显式诊断。

没有新增 Java Code、Java native 实现、Class、命名空间 ID、根单元或可见栈帧。两个原有 SET 诊断过程可逆移除，其余诊断和已有 GET 过程保持。前端缓存的 unprovided 清单保留历史范围，当前接入由独立 SET 模型和回执记录，不能把缓存清单当作运行时覆盖率。

## 验证范围

**30 项来源拒绝检查**和 **93 项受控原生检查**通过。来源检查重放两处 CP、六处原版指令、六类 setter 以及实际生成汇编；拒绝改变访问模式、void 结果、argv 宽度、原版字节、调用来源、类型、目标或字段映射。

原生检查使用未修改的生产 SET 对象，覆盖六种参数位型的原样转发、两处生产位置的类型匹配、精确/非精确错误分流、void 返回、非法元数据、已有异常及同伴失败。六种类型的附加调用位置是明确标注的受控 ABI 数据，不冒充新增原版 CP；Class、堆、字段和 Java 目标使用受控同伴。这些检查不执行原版 setter，也不作为真实数组写入证据。

当前实际图为 **570 个对象、290 个元数据所有者**：新增 2 个、替换 1 个、保留 567 个，PE 导出增加 6 个至 65293。三对实际/规范汇编完整 COFF 比较通过。当前 PE 完整核对三个变更对象和十九个保留对象，共 **22 个**，包括原版调用者、setter、index、异常构造所属对象及 GET、Trace、UFST、Entry 和目录组件；其余对象只核对被引用目标，没有宣称全部重新完成全段验证。

定位候选来自同一次当前链接输出的 map，并与已观察的目标地址核对；候选仍须通过完整 COFF 字节、重定位、初始数据和展开信息检查。成熟 PE 校验器保持不变。当前 WinSock 序号导入与八项拒绝检查通过。

可见原版帧 90709、Trace 元数据 518979、静态根 72930、静态字段行 50481，以及全部 91 个根跨度和选定组件 54423 个根单元均不变。这些数字不是执行覆盖率。堆仍为 explicit/quiescent 非移动模型，不支持 native 与 GC 重叠执行。

## 实际原版写入与下一停点

独立的原版入口观察在生产 SET 服务调用原版 UID 47972 前后各暂停一次，只读取原程序内存，确认：

- 当前调用来自真实 CP 13，接收者、数组头、布局、逻辑长度和索引符合当前来源模型。
- 四个 argv 单元未改变，原版 setter 返回 void 协议零值；目标四字节在调用前后确实发生变化，且与输入 int 按大端编码完全一致。
- Context 没有错误或 pending，调用深度及不透明执行元数据保留。没有记录原始随机值或数组内容。

观察只修改硬件调试寄存器，没有修改机器码、Context、Java 数据或返回值。这证明一次真实 int 大端写入；没有另行声称其余五类 setter、两种字节序或完整摘要已经在原版入口逐项执行。

实际入口自然退出 86，没有超时。Main 初始化/调用/返回标记 `1/1/0`，清理标记 7，原生错误码和退出后持有监视器均为零；严格报告检查通过。退出原因是下一处开发诊断：

| 新边界 | 结果 |
| --- | --- |
| 原版方法 | Class 15377，`AbstractDrbg$SeederHolder.<clinit>()V`，UID 141180 |
| 调用 | PC 42、CP 59、invokedynamic，`getEntropy(HashDrbg)EntropySource` |
| Bootstrap | 原版 LambdaMetafactory.metafactory；SAM `(IIIZ)[B` |
| 实现目标 | 原版 static `lambda$static$0(HashDrbg,IIIZ)[B` |
| 实际诊断 | 行 138313、类别 3、`boom_batch_call_15377_59_186` |
| 首次 Context | kind45057，UID 141180，PC 42，深度 13，pending 0 |
| 最终父层 Context | UID 141165，PC 87；同一诊断行 |

下一步接入这个捕获 HashDrbg 的熵源 Lambda，并继续后续原版启动依赖。不能把到达此处当作 SHA、DRBG 或完整游戏启动成功。

## 本机回执

输入、生成物和回执位于忽略目录 `.boom/bytearray-set-v801-a`。辅助进程无窗口运行，未读取账号或令牌、未创建世界，未使用 Computer Use 或 JVM/GraalVM 回退。

核对引用后清理四个无引用链接 `.lib/.exp` 副产物，共 22084729 字节；保留实际 EXE、DLL、对象、来源、map 和验证回执。此前被拒绝的删除目标未重试。

| 回执 | SHA-256 |
| --- | --- |
| `source-a/verification.json` | `db12e9bb830c2088fc8104608bc5fe852f08bc1ffbcc46a3281af8d0e6632f07` |
| `machine-a/verification.json` | `33990af3b2a19ac9f13380623add07a986132455cb601461b4d1604e87de1430` |
| `source-tests-a/verification.json` | `0c3f996697ee7fe12aef2a447754c0d79602b7ab1a885d986d80f25c55fea948` |
| `native-tests-a/verification.json` | `af496804fce97696cde06da056d5abf5d7bfbd6b796b98bb1af8e149a61d2305` |
| `PE-a/verification.json` | `f456f8cb0b04f52e0910c37ef52d406180be5fa385e3ad4cf13e7982e13aca7b` |
| `run-a/strict-reports.json` | `5b02a4e856dcb9e68bedd858c9ff4c6743ce87f594bb7963ce1f77d8977fe2fd` |
| `SET-write-a/verification.json` | `f6dc63b39d96d25f1da3969ed65115a30df13e65b8afede40c6e432cbd4a6bbe` |
| `next-source-stop-a.json` | `badbb2b3f55cdbd8195a038c2543c812717741ec4e8a8753e7affddba2f53c34` |

前一轮：[原版 Windows 目录枚举](WINDOWS_DIRECTORY_STARTUP.md)。
