# 原版 Windows 网卡属性接入验证

六个原版 `NetworkInterface` 属性 native 已接入自研汇编实现。真实原版 Main 中的 `isLoopback0()` 返回值已与独立 Windows 查询核对一致；启动停点推进到 Windows 文件目录枚举 `FindFirstFile0()`。

**完整原版游戏、世界创建、Vulkan 游戏画面、游戏内多核/GPU/内存优化，以及完整 SHA、DRBG 结果验证仍未完成。** 本轮成功范围是网卡属性和实际原版入口中的一次回环查询返回。

## 汇编实现

算法依据锁定的 OpenJDK 21 Windows [NetworkInterface.c](https://github.com/openjdk/jdk21u/blob/jdk-21.0.9%2B10/src/java.base/windows/native/libnet/NetworkInterface.c)。除原版直接返回 true 的组播判断外，属性通过真实 [GetIfEntry2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getifentry2) 查询：清零完整 `MIB_IF_ROW2`，设置传入的接口索引，再读取原版使用的字段。名称与旧地址参数按原版 Windows 实现忽略。

| 原版方法 | UID | Windows 行为 |
| --- | --- | --- |
| `isUp0(String,int)` | 52084 | AdminStatus 与 OperStatus 都为 Up 才返回 true |
| `isP2P0(String,int)` | 52087 | AccessType 为 PointToPoint |
| `isLoopback0(String,int)` | 52085 | Type 为 SoftwareLoopback |
| `getMacAddr0(byte[],String,int)` | 52088 | 长度为零时返回 null，否则分配原版 byte[] 并复制真实物理地址 |
| `getMTU0(String,int)` | 52089 | 保留 Java int 的 32 位语义及符号扩展 |
| `supportsMulticast0(String,int)` | 52086 | 保留原版 Windows 的 true 假设；没有声称实际探测组播能力 |

新 C 文件只在构建期读取当前 Windows x64 SDK 的字段偏移、长度与枚举值，没有链接到游戏运行时。生成器严格匹配独立探针结果，拒绝不同布局、枚举、类型或 MAC 边界。游戏中的查询、内存分配、复制和错误处理均由汇编执行。

系统查询期间持有现有 libnet 使用计数。成功、失败及 MAC 分配耗尽路径都会释放它。系统错误调用现有汇编 `SocketException(String)` 构造流程，消息标识为 `GetIfEntry2`；关闭的 libnet 拒绝进入系统查询。原版没有 MAC 时的 null 返回保持 Context 正常，与失败路径区分。

既有 `getAll()` 对象组件只新增一个 PUBLIC 汇编别名，让属性组件链接到它已经存在的异常构造过程。完整原有汇编先逐字重放，再进行可逆的别名投影；七个原有过程、原有指令字节和段标志均保持一致。没有修改其正式内核源码，也没有复制出另一个游戏运行时。

## 验证范围

**38 组**原生检查及 **11 项**来源拒绝检查通过，真实 Windows 与受控同伴分别保留回执。

- 对本机 45 个接口执行六种查询，共 270 次原生调用。五种系统属性与独立读取的 Windows 行比较；组播判断核对原版 Windows 的固定语义。日志不保存 MAC、名称或接口索引。
- 受控行覆盖启用状态的两个条件、点对点、回环、零长度及 32 字节 MAC、Java int 的负位型 MTU；核对 MAC 参数使用第三个 argv 单元，其他查询使用第二个。
- 四种系统错误逐一覆盖五种系统属性，验证异常消息、pending 对象及 libnet 释放；拒绝超过 SDK 物理地址容量的长度。
- 直接耗尽真实汇编堆，再执行 MAC 分配，确认 OOM 诊断和使用计数释放；另外覆盖异常构造三个同伴阶段失败、已有错误及 pending、空参数向量、无效操作和未准备的元数据。

这些独立测试使用真实生产属性对象、共享异常汇编、汇编堆及 WinSock 平台。Java Class、构造器、String 与 Throwable 发布采用插桩同伴，因此不作为原版 Java 或完整游戏启动成功的证据。

当前实际图为 **567** 个对象、285 个元数据所有者：新增一个、替换两个、保留 564 个。三个变更对象通过实际/规范汇编完整 COFF 比较。当前 PE 完整逐段核对三个变更对象和十七个保留对象，共 **20 个**，包括网络快照、原版构造器所属对象、libnet、Trace、UFST、GET 与原版帧目录。其余对象只核对被引用目标，未宣称所有链接对象都重新完成全段验证。WinSock 序号导入的当前 SDK、系统 DLL、PE/IAT 与跳板检查及八项拒绝检查通过。

没有新增原版 Java Code、Class、命名空间 ID、静态根或可见栈帧。可见原版帧 **90709**、Trace 元数据 518979、静态根 72930 和静态字段行 50481 均不变；这些数字不是执行覆盖率。

## 实际原版入口

硬件返回观察确认 UID 52085 的实际返回值为 **0**，与使用原版 argv 中索引独立查询的 Windows 行一致；Context 无错误、无 pending，libnet 使用计数为零。观察没有修改机器码、Java 对象、Context 或返回值。其他五个属性的独立原版返回观察未另行计数，不能把它们的受控测试重记为完整原版执行证据。

真实原版入口自然退出 86，没有超时。Main 初始化/调用/返回标记为 `1/1/0`，清理标记为 7，原生错误码为零，持有监视器数归零；严格报告检查通过。

| 当前边界 | 结果 |
| --- | --- |
| 原版声明 | Class 15008，`WindowsNativeDispatcher.FindFirstFile0(JLsun/nio/fs/WindowsNativeDispatcher$FirstFile;)V`，UID 138183 |
| 声明属性 | private static native，没有 Java Code |
| 实际诊断 | `boom_m138183`，行 52967，类别 2，CP 58，`invokestatic` |
| 首次 Context | UID 138182，PC 18，深度 22，pending 0；属于原版 `FindFirstFile(String)` 包装方法 |
| 最终父层 Context | UID 141165，PC 87；对应同一诊断行 |

首次 Context 记录的位置是 `NativeBuffer.address()`，并非把 PC 18 当作 native 调用位置。目标由当前 PE 诊断行与原版声明共同确定。下一步补齐实际目录枚举、返回对象、原生缓冲区边界、异常与搜索句柄释放，再继续后续启动依赖。

仍沿用 explicit/quiescent 非移动堆，native 中间 OOP 不支持并发 GC；本轮不构成游戏内存或多核优化完成。此前网卡枚举返回和并发可用性查询保留历史范围，没有改写为当前新图的额外执行覆盖率。

## 本机回执

输入、生成物与回执位于忽略目录 `.boom/network-properties-v799-a`。辅助进程均无窗口运行，没有读取账号或令牌，没有创建世界，也没有使用 Computer Use 或 JVM/GraalVM 回退。此前两组被自动审批拒绝的删除均未重试，没有声称回收空间。

| 回执 | SHA-256 |
| --- | --- |
| `source-a/verification.json` | `669121d2ad97e2c89942d624b6199090f6b06b5c3a9e4221c534385d73e172f8` |
| `machine-a/verification.json` | `ab26a75ac1d43299a6e3945af60275b2d25b9c3835475da358fcefa6b0028c14` |
| `ABI-b/verification.json` | `4ae80575169d85b21ab64229401a499a34f5a478e374e471988d123119b47f2d` |
| `native-tests-a/verification.json` | `a79565e5a9898d9faf5c0a944271f6cd09ebea409381f7bb5b7248aefea15765` |
| `ordinal-import-tests-a/verification.json` | `0db8d1e484b4a05ab8c883659c5cd421624acf22ada4cd83af684b018ad8b206` |
| `PE-a/verification.json` | `236fdb2ef182b4e820e6be76a16eddb72e3c85ee11fa9bbcb92d71a0e4f5a6fa` |
| `run-a/strict-reports.json` | `4a2edea2575ae035d121f237839093cccf43ff2c1656587d37e1a3f316c8364b` |
| `loopback-return-a/verification.json` | `37f9a111921fa6d54e42531056687d13fcb6c3bdbb1257dbeeee0f8e646c1cdf` |
| `next-source-stop-a.json` | `76033e427c9c7fc54321c4a8e6b0c31a17f620c85d8eda93278e6f50410c3813` |

前一轮：[Windows 网卡枚举与原版对象返回](NETWORK_INTERFACE_ENUMERATION_STARTUP.md)。
