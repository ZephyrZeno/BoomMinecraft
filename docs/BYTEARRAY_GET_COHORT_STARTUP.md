# 原版字节数组 GET 接入与网络初始化停点

原版 `ByteArrayAccess` 的两个普通 `VarHandle.get` 调用已接入现有汇编运行时。实际原版入口越过了此前的 GET 诊断；硬件观察确认其中一次 `int` 读取返回值与实际数组内容及字节序一致。当前遇到的未实现项是 `java.net.NetworkInterface.init()`。

**完整原版游戏、世界创建、Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。完整 SHA 摘要和 DRBG 字节生成也尚未验证完成。**

## 调用适配与来源约束

新增的共享常量池位置为 `ByteArrayAccess` 的 CP 22（`get([BI)I`）和 CP 29（`get([BI)J`），对应当前所选原版 Code 的 35 处指令。调用位置总数从六个增至八个，仍复用原有六类接收者、六个原版 getter 目标、类型检查、索引边界和字节序处理。没有新增 Java Code、Java native 实现、根单元或命名空间 ID。

新增来源模块逐项复用原有六种结果类型的检查，并核对原版 Class 字节、常量池、注解、调用描述符和已选择方法的 Code 摘要。原有六位置检查器保持不变，继续拒绝八位置模型。新增模型的后续消费者须使用 `scripts/varhandle-bytearray-get-cohort-source.py`，不能直接交给旧的有限六位置渲染器。

完整模型与汇编源码重放、旧位置记录及偏移保持检查、两处诊断过程移除的逆向检查和 15 项拒绝检查通过。原有 GET 服务的完整过程及机器代码保持一致，仅扩展不可变调用位置数据和相应入口。

原版前端缓存的 `unprovided` 清单保持其历史范围；它不表示当前实际运行时覆盖率。当前运行时接入由独立的 GET 模型及来源回执记录。此前四个 GET/SET 缺口中，两个 GET 已接入，CP 13、32 的 SET 仍待完成。

## 实际运行验证

本轮替换三个对象，保留 558 个对象，链接图仍为 561 个对象、279 个源码所有者和 65,285 个 PE 导出。三个变更对象通过实际/规范汇编的完整 COFF 比较。PE 完整逐段验证覆盖三个变更对象及十个保留对象，共 13 个；其余对象没有宣称重新完成全段验证。

普通静态根 72,930、静态字段行 50,481、原版可见栈帧 90,708 和 Trace 元数据 518,979 均保持不变。这些数字不是执行覆盖率。

一次独立的实际入口运行在 GET 服务调用原版 `VarHandleByteArrayAsInts$ArrayHandle.get`（UID 47971）返回后暂停，只读取原程序内存并核对：

- 当前调用确为 `boom_batch_call_15379_22_182`，Context 没有错误或 pending 异常。
- 原版数组长度为 64，实际索引为 0，接收者选择大端读取；返回值低 32 位与相同四个输入字节按大端解释的结果一致。
- 接收者布局、分派目标及参数所属内存区域均满足当前运行时契约。没有保存原始随机数组内容。

该观察只证明这一次 `int` GET 的实际返回；没有证明 `long` GET 已执行、全部边界输入、完整 SHA 摘要或完整 DRBG 生成。硬件观察仅改动调试寄存器，没有修改机器码、Context 或 Java 数据。

实际原版入口自然退出 86，没有超时。Main 初始化/调用/返回标记为 `1/1/0`，清理标记为 7，原生错误码为 0，退出后持有监视器数为 0；严格报告检查通过。退出表示命中开发诊断。

| 当前停点 | 验证结果 |
| --- | --- |
| 原版声明 | Class 5344，`java/net/NetworkInterface.init()V`，UID 52093 |
| 声明属性 | private static native；没有 Java Code |
| 调用与诊断 | CP 256，`invokestatic`；`boom_m52093`，行 129963，类别 2 |
| 首次 Context | kind 45057，UID 70790，PC 2，深度 20，pending 0 |
| 首次 Context 所属方法 | `AbstractQueuedSynchronizer.release(I)Z`；该位置调用 `tryRelease`，不是 native 调用位置 |
| 最终父层 Context | UID 141165，PC 87；与首次观察对应同一诊断行 |

下一步依据原版 Windows 网络初始化语义实现汇编适配，不能将它直接当作空操作。随后继续补齐实际启动依赖与 GET/SET 验证，再校验完整摘要结果。

## 本机回执

必要输入和回执保留在忽略目录 `.boom/bytearray-get-cohort-v795-a`，不提交生成物。

| 回执 | SHA-256 |
| --- | --- |
| `source-a/verification.json` | `dc1535c26e7a847f6cd1dac52c5ae21818006ab756f113d516db3480f1f90ae4` |
| `source-tests-a/verification.json` | `c0aa54b870fee8aa70d46458b379d30e2a32ac969a10d6066cdab9d04b61c177` |
| `image-a/verification.json` | `db9ddc0067e676ad85fd73e209361d717a871433134768af50aaf6c27039327a` |
| `PE-a/verification.json` | `980f407e91d681f6708aa7914d68b9a425ad88da4898cf3d20eef0f17fe02628` |
| `run-a/strict-reports.json` | `a4eb3405b230b3f69f9fa846f1fa202e6a4ddd79f36fcc663dc7210b362afdac` |
| `GET-return-a/verification.json` | `bc907bd7a85ccec2832369143aef14540fc7f3363646233332420e1fe4cbf80d` |
| `next-source-stop-a.json` | `c0f3f5dd9f0d9681d59ef573a95083d81742adfc80d58cd824cf2e15d1957106` |

旧产物删除此前被自动审批以 `blocked by policy` 拒绝，本轮没有重试该删除或声称回收空间。

前一轮：[原版 SHA 批量接入](SHA_DIGEST_BATCH_STARTUP.md)。
