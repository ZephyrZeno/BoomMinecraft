# DRBG 执行入口与原生熵源停点

本轮将 DRBG 的随机字节生成、播种、重播种和参数入口接入实际原版启动程序。无需账号的运行已越过上一轮 `DRBG.engineNextBytes([B)V` 的缺失方法诊断，进入原版熵输入初始化。

**完整游戏、世界创建、Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。** 随机字节生成也尚未完成：当前缺少 Windows 原生熵源接口的汇编实现。

## 原版代码与依赖

以 Minecraft Java 版 1.21.1 使用的原版输入和 JDK Class 字节为依据，自动展开六个 DRBG 入口及其依赖：

| 原版入口 | 方法 UID |
| --- | --- |
| `engineSetSeed([B)V` | 141245 |
| `engineNextBytes([B)V` | 141246 |
| `engineGenerateSeed(I)[B` | 141247 |
| `engineNextBytes([B, SecureRandomParameters)V` | 141248 |
| `engineReseed(SecureRandomParameters)V` | 141249 |
| `engineGetParameters()SecureRandomParameters` | 141250 |

选择结果包含参数对象、`AbstractDrbg` 执行方法、`NonceProvider` 与 `SeederHolder` 初始化。构造器目录检查进一步发现 UID 141175、141178 两个未选择的原版构造器；重新选择后确认没有继续暴露待补构造器。

最终新增 28 个原版 Java 方法，重放生成 65 个函数：26 个普通方法入口、28 个方法体、2 个类初始化入口、6 个分派入口和 3 个数组克隆入口。没有新增 Java native 实现，没有修改任何旧方法的来源与 Code 摘要。

对应运行时数据同步接入：

- 两个原版类状态、三个静态引用字段，共五个新增根单元；原版静态根总数为 72,918。
- 六个分派位置、五张原版分派表及一份异常处理数据。
- 两个已补齐参数构造器的旧诊断入口被移除；其余 42,470 个构造器诊断保留完整源码。该数量表示尚待实现的诊断入口，不表示实际启动一定经过这些方法。
- 原版可见栈帧记录增加 28 条至 90,658；完整 Trace 元数据仍为 518,979 条。记录数量不代表执行覆盖。

命名空间、隐藏类模板和正常 Lambda 类型在本轮保持原有来源，没有新增或重编号。

## 实际原生验证

实际链接图由 554 个对象增加至 557 个：替换 5 个，新增 3 个，保留 549 个。所有 8 个变更对象均通过实际/规范汇编的完整 COFF 比较。

COFF 到 PE 的逐段验证覆盖这 8 个对象及 8 个保留对象，核对代码、数据、重定位、初始 BSS 和展开信息；并检查其余被引用符号的连接关系。**没有声称对全部 557 个对象重新执行完整逐段验证。**

在项目隔离目录运行实际原版入口，进程自然退出 86，未超时。Main 初始化/调用/返回标记为 `1/1/0`，清理标记为 7，原生错误码为 0，退出后持有监视器数为 0。严格报告检查通过；这些结果表示推进到了明确诊断，不表示游戏启动成功。

只读硬件观察与退出报告指向同一条诊断：

| 项目 | 实际结果 |
| --- | --- |
| 诊断行 | 53450，类别 2 |
| 原版类 | `sun/security/provider/NativeSeedGenerator`，Class 15483 |
| 未实现的 native 方法 | `nativeGenerateSeed([B)Z`，UID 141783 |
| 原版常量池调用 | CP 7，`invokestatic`（184） |
| 诊断入口 | `boom_m141783`（原版 native 方法入口） |
| 首次观察的 Context | kind 45057，UID 142062，PC 13，深度 15，pending 0 |
| 退出报告的 Context | kind 45057，UID 141165，PC 87 |

首次观察时 Context 对应 `SeedGenerator.<clinit>`，退出报告对应 `AbstractDrbg.getEntropyInput(IIIZ)[B` 中读取 `SeederHolder.seeder` 的位置。两者的 Context 不同，诊断行内容相同；不能将退出时的父层 Context 当成 native 方法自身的 Java Code 位置。该 native 声明没有 Java Code。

观察只改变硬件调试寄存器，没有改写 Context、Java 对象或机器码。

## 自动依赖验证的改进

构造器闭包测试支持从选择阶段直接检查目录变化，在链接前发现并补选原版构造器。诊断退休测试由原版声明、当前 Code 和 COFF 导出计算应移除的构造器集合，并核对类、描述符与 Code 摘要。

本轮的双构造器依赖、双诊断移除，以及前一轮的单构造器依赖、三诊断移除均通过验证。当前批次包含 6 项闭包拒绝检查和 9 项退休拒绝检查；旧批次也保持通过。

## 保留回执

以下为本机忽略目录 `.boom/drbg-execution-v792-a` 中的实际回执，生成物不提交到 Git。

| 回执 | SHA-256 |
| --- | --- |
| `original-code-b/verification.json` | `48d23369f3b35489f4a21e4cee007f0d94ba3d46e14486fdb2fe8156c3f72760` |
| `components-source-b/verification.json` | `373132808846b72f11278ed9401e2488842b0224498195ddd9aeaf7d7c268863` |
| `image-a/verification.json` | `faaea76bec3a92b5a432c7816e3b7f9d3a353662e8824a5163d72db8e6a97712` |
| `PE-a/verification.json` | `53d2cf08f98b48f531f3bdd57bf61a0a9c3e9126394f2c28f8b71f25bdc27456` |
| `run-a/strict-reports.json` | `d3c7aa12b5627454b845698e378aa8a6bd01e2056f03c90b62141b53acb7a4c7` |
| `next-source-stop-a.json` | `c60442fd470476f5b0a1b8ce02bd3e280bb9ff42409ab244d183b8bddc5b22b9` |

## 下一步与未完成项

接入 Windows 系统熵源，使用汇编实现原版 `nativeGenerateSeed` 的真实调用语义、数组访问和失败处理，再回到实际启动图验证。不能伪造成功、固定随机字节或绕过熵获取。

`SeederHolder` CP 59 的 Lambda 仍为单独记录的协议边界，其原版静态目标 UID 141179 尚未接入。它需要引用捕获与精确 I/Z 参数的 SAM 支持；本轮没有把它计为已经执行。先前发现的其他候选 Lambda 仍保留来源检查范围。

完整原版后续依赖、登录会话测试、游戏画面、世界与存档、游戏侧优化均继续保留为未完成项。交付路线仍为自研字节码到汇编、汇编运行时和 Vulkan，启动器只在启动流程内自动准备与编译。

此前旧产物删除被自动审批拒绝，理由为 `blocked by policy`；本轮未重试该删除，也未声称回收空间。必要输入、当前对象及验证回执保留。

前一轮：[DRBG 算法选择](DRBG_ALGORITHM_SELECTION_STARTUP.md)。
