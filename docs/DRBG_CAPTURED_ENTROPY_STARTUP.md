# 捕获 HashDrbg 的原版熵源 Lambda 与启动验证

原版 `AbstractDrbg$SeederHolder` 的 CP 59 已通过现有自研后端生成汇编。真实原版入口越过此前的诊断；只读观察确认新建的熵源对象保存了传入的 HashDrbg 引用。下一处缺失实现是原版命令行解析器 `OptionParser.recognize`。

**完整原版游戏、世界创建、汇编 Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。此次没有证明完整 SHA、DRBG 输出或原版熵源 SAM 已执行。**

## 原版来源与生成代码

Class 15377 的 `sun/security/provider/AbstractDrbg$SeederHolder.<clinit>()V`（UID 141180）在 PC 42 通过原版 LambdaMetafactory 创建 `getEntropy(HashDrbg)EntropySource`。SAM 为 `(IIIZ)[B`，实现为原版 static `lambda$static$0(HashDrbg;IIIZ)[B`（UID 141179）。来源保留完整 Class、Bootstrap 参数、方法 Code 和捕获字段布局。

复用 `scripts/normal-lambda-static-primitive-sam-runtime-source.py`，没有另造专用熵源算法。新增一个生成 Class、三个方法和一个引用字段：type 116030，构造器/工厂/SAM 为 548772/548773/548774，字段 196422；对象 payload 为 8 字节，引用前缀为一个单元。另选入一个原版 Java Code 方法 141179，经自研后端生成汇编。没有新增 Java native 声明实现。

原版 EntropySource 的 SAM 分发表此前已接入，本轮保留并重新核对，没有重复添加。新 Class 的失败根增加一个单元，并在 Class 初始化前注册。

## 类型扩展与现有服务保留

命名空间扩展至 116031 个类型、548775 个方法、196423 个字段和 110145 行运行时类型记录。GET 八处、SET 两处原版位置完整保留；新增正式来源模块 `scripts/varhandle-bytearray-namespace-source.py`，仅在类型扩展时重绑定 pool 的 type-capacity、source-epoch、namespace-token 三个标量。完整服务逆变换通过，调用位置、目标、布局、原版指令来源和可执行内核均保持。

现有 113 个编译器拥有的 SAM 表以当前命名空间独立重选，覆盖 6086 个推导候选；4325 行结果及汇编全文不变。新增 Class 的祖先关系另行核对，没有属于这些表的新接收者。保留表测试拒绝五种篡改；没有沿用要求其他 Lambda 类型的旧测试来声称本轮覆盖。

当前图包含 573 个对象、293 个元数据所有者。变更对象 64 个（61 个替换、3 个新增），保留 509 个；其中 63 对汇编独立组装后完整比较 COFF，另一个是有来源配方的只读 CP-ROM 对象，不能算作汇编配对。当前 PE 完整核对 76 个对象（64 个变更及 12 个保留），不是全部 573 个。定位来自同次链接 map；成熟 PE 校验器保持不变，字节、重定位、初始数据、BSS 和展开信息全部按实际范围核对。

根跨度为 92 个；选定组件 82 个跨度、54424 个单元，普通静态根 72930、静态字段行 50481。可见原版帧 90710、Trace 元数据 518982，PE 导出 65294。这些数字均不是原版执行覆盖率。堆仍为 explicit/quiescent 非移动模型，不支持 native 与 GC 重叠执行。

## 验证与实际原版观察

来源测试通过 11 项拒绝检查；115 项受控原生检查覆盖生成工厂和 SAM 的参数及异常协议。受控检查使用生产生成对象与受控 VM/Java 同伴，没有执行原版目标或真实 GC，不能作为实际熵源输出证据。另有 14 项 GET/SET 类型域保留检查、七项静态 CP 拒绝检查、七项成员索引拒绝检查和七项诊断移除拒绝检查。

真实原版入口中的工厂 548773 返回了 type 116030 的对象，唯一引用字段等于原始 argv 中的 HashDrbg 引用；类状态为初始化完成，失败根清空，Context 和 pending 均清洁。观察只修改硬件调试寄存器，没有改写机器码、Context、Java 数据或返回值，也没有记录原始随机值。

实际程序自然退出 86，没有超时。Main 标记 `1/1/0`、清理标记 7，原生错误码和退出后持有监视器均为零；严格报告通过，目录句柄、根和缓冲租约保持平衡。退出原因是下一处显式开发诊断：

| 边界 | 当前结果 |
| --- | --- |
| 缺失原版方法 | Class 49532，`joptsimple/OptionParser.recognize(AbstractOptionSpec)V`，UID 489256 |
| 真实调用者 | `OptionParser.<init>(Z)V`，UID 489243，PC 111，invokevirtual CP 25 |
| 诊断 | 行 128357、类别 1、`boom_m489256` |
| 首次 Context | kind 45057、UID 489243、PC 111、深度 3、pending 0 |
| 后续工作 | 自动选择并翻译该原版方法的 Code 依赖闭包，继续实际入口验证 |

不能把越过此熵源工厂当作完整摘要、随机数或游戏启动完成。

## 本机回执与空间清理

本轮输入、生成物及回执位于忽略目录 `.boom/drbg-seeder-capture-v802-a`。进程无窗口运行；未读取账号、令牌或其他启动器目录，未创建世界，未使用 Computer Use 或 JVM/GraalVM 回退。

核对当前引用后删除四个无引用 `.lib/.exp` 副产物，共 22087827 字节。63 份字节完全相同的规范汇编通过硬链接复用实际汇编文件，减少重复存储 920100485 字节；原路径、摘要、独立组装的实际/规范对象及回执仍保留。合计减少生成存储 942188312 字节（约 899 MiB）。此前被拒绝的删除目标未重试。

| 回执 | SHA-256 |
| --- | --- |
| `source-b/verification.json` | `de497e107481a05d6fd97a91378cacb99253d72fe1e16f1d2426806f35980e5b` |
| `Lambda-source-tests-a/verification.json` | `ca75ad27f16b11368f0e09396de10d6ba1fffc3224aa315e58b0e9be8dc814c1` |
| `Lambda-native-tests-a/verification.json` | `47f383abe6a01e5a61864e5cfc90bfdc00a70f4aa27581b6afcae8bbcad3c8ba` |
| `bytearray-namespace-tests-b/verification.json` | `573f0fe274f5415ebda20de709976e0d97a2f1294579f8c6a9885106b854c790` |
| `source-owned-table-tests-b/verification.json` | `198a0f00c485cb83b3e44c1dd368f41dd61d0c8fa00777b5de467e515cd388dc` |
| `PE-a/verification.json` | `2fc33a66d045ee1b2241d19137f430e006ccaad2a9001799ca5a27a10742bffc` |
| `run-a/strict-reports.json` | `13f3054904371a0b06b391c5d944d6328d4faac0d910bc326cb2ba5fe9ef9526` |
| `factory-return-d/verification.json` | `26d8ee9f404be2477130effdb70e894c4bdb6190683894d223f3e6069049406f` |
| `next-source-stop-a.json` | `7dbe1316b219f353de4de672ee4951061176927920e9031555341b4421b630d9` |
| `cleanup-result-a.json` | `d7bee017e7fb5cfcf66e10dd6c8425338ec4eff079106ac13dfd0f44e8fdb7f2` |

前一轮：[原版字节数组 SET 与实际写入](BYTEARRAY_SET_STARTUP.md)。
