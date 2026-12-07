# Windows 网卡枚举与原版对象返回验证

原版 `NetworkInterface.getAll()`（UID 52072）已接入自研汇编实现，并在真实原版 Main 调用链中返回有效的原版对象图。当前停点已推进到 `NetworkInterface.isLoopback0(String,int)`。

**完整原版游戏、世界创建、Vulkan 游戏画面、游戏内多核/GPU/内存优化，以及完整 SHA、DRBG 结果验证仍未完成。** 网卡枚举成功不代表游戏启动成功。

## 实现与来源

运行时使用两个汇编组件：快照组件持有每次调用独立的 Windows 网卡和地址表，对象组件负责原版构造器调用、分配、String、数组、字段、广播地址与 IPv6 scope。C 文件仅用于构建期读取本机 Windows SDK 的 `sizeof/offsetof`，没有链接到游戏运行时。Python 仅用于构建和测试。

算法来源为锁定的 OpenJDK 21 Windows [NetworkInterface.c](https://github.com/openjdk/jdk21u/blob/jdk-21.0.9%2B10/src/java.base/windows/native/libnet/NetworkInterface.c)。系统表遵循 [GetIfTable2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getiftable2)、[GetUnicastIpAddressTable](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getunicastipaddresstable) 与 [GetAnycastIpAddressTable](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getanycastipaddresstable) 的调用和释放约定。当前 SDK 的实际布局由独立 C 探针重新执行验证，不能只靠手写偏移或序列化的成功标记。

- 按 Windows 网卡表顺序创建 `NetworkInterface`；名称来自 `ConvertInterfaceLuidToNameW`，显示名称来自真实 Description。
- 使用现有 libnet 的 IPv6 可用结果选择地址族，全程持有原有汇编 NETM 使用计数。
- 单播仅接受 Preferred、Deprecated 两种 DAD 状态，按 LUID 匹配；地址顺序与原版链表一致，即逆序任播，再逆序已接受的单播。
- 调用原版 `NetworkInterface`、`InterfaceAddress`、`Inet4Address`、`Inet6Address` 构造器，使用原版 Class/layout 和三种明确的引用数组 TYPE，避免丢失运行时数组身份。
- IPv4 字节序、前缀与广播地址按原版规则处理；IPv6 保留完整地址及 scope，`scope_id_set` 按有符号 Java int 大于零设置。原版没有在该流程设置 `scope_ifname_set`，这里同样保留构造器默认值。
- Windows API 失败路径释放已取得的系统表和使用计数，再构造 `SocketException(String)`。移植后的消息包含 API、十六进制 Win32 状态及有界 `FormatMessageW` 文本，未声称与 JNI 消息格式逐字相同。

新增的原版 Java Code 只有 `InterfaceAddress.<init>()V`（UID 51959）。其字节码经自研后端生成汇编，同时更新实际 CINV 就绪项、规范构造器诊断与可见栈帧。没有新增 Class、命名空间 ID 或静态根；原版可见帧为 **90709**，完整 Trace 元数据仍为 518979。

## 分开的验证范围

低层快照测试使用同一个生产汇编对象，核对真实 Windows 枚举及受控错误。两种 IPv4 偏好设置、地址字节、前缀、scope、顺序和表释放均通过；八项 SDK 来源拒绝检查通过。该层本身不构造 Java 对象，回执明确保留这一范围。

对象层通过 **44 项**受控同伴测试和八项原版来源拒绝检查。生产对象保持不变，堆分配和对象布局服务使用真实汇编运行时，WinSock 持有者使用真实系统接口；Java 构造器、Class、String 和 Throwable 发布同伴带有测试插桩。覆盖混合 IPv4/IPv6、空表、有符号 scope、原版地址顺序、广播地址、每个同伴失败位置和五个系统 API 失败。它们不作为原版构造器或原版 Main 执行成功的证据。

实际链接图为 **566** 个对象、284 个元数据所有者：新增三个、替换四个、保留 559 个。七个变更对象通过实际/规范汇编的完整 COFF 比较。当前 PE 完整逐段核对七个变更对象及十四个保留对象，共 **21 个**；所有被调用的原版构造器均在完整实际对象图中定位，并核对其所属整个 COFF。部分原版 Code 位于保留归档对象，不能只搜索元数据所有者列表。其余链接对象只核对所引用的目标，未宣称全部重新完成全段验证。

五个 WinSock 序号导入的 SDK、系统 DLL、当前 PE/IAT 与生成跳板逐项关联，八项拒绝检查通过。检查从原始 COFF 重定位与当前 PE 段基址恢复每个导入调用位置，支持导入已经即时解析、没有进入 pending 列表的情况；未修改成熟的 PE 读取器，也未沿用旧图 RVA。

## 真实原版入口观察

独立硬件返回观察读取原版 `getAll()` 返回值与有界堆对象，确认 Context 无错误、无 pending 异常，返回非空且数组具有原版类型；所有对象的完整堆头、布局、引用数量和字段关系均核对。

本机实际返回 45 个网卡对象、2 个 IPv4 地址、11 个 IPv6 地址及 13 个绑定，其中有 2 个 IPv4 广播对象与 6 个带 scope 的 IPv6 地址。

这些是本机接口数量，不是性能或游戏覆盖率。日志不保存真实网卡名称、显示名称或 IP 地址。观察只修改硬件调试寄存器，没有修改机器码、Java 对象、Context 或方法返回值。返回时 libnet 使用计数为零。

真实原版入口自然退出 86，没有超时。Main 初始化/调用/返回标记为 `1/1/0`，清理标记为 7，原生错误码为零，持有监视器数归零；严格报告检查通过。

| 当前边界 | 结果 |
| --- | --- |
| 原版声明 | Class 5344，`NetworkInterface.isLoopback0(Ljava/lang/String;I)Z`，UID 52085 |
| 声明属性 | private static native，没有 Java Code |
| 实际诊断 | `boom_m52085`，行 129958，类别 2，CP 203，`invokestatic` |
| 首次 Context | UID 141191，PC 226，深度 20，pending 0 |
| 最终父层 Context | UID 141165，PC 87；对应同一诊断行 |

首次 Context 属于 `ByteArrayAccess.b2iBig64` 的已有记录，不是本次 native 调用位置；诊断目标由当前 PE、原版声明和诊断行共同确定，不能据此把 CP 22 的摘要读取重新记为失败。

下一步实现真实回环及其他网卡属性查询，并继续推进后续原版启动依赖。两个字节数组 SET 位置、完整摘要/DRBG 生成、完整游戏启动和世界验证仍待完成。

## 当前内存边界

本实现沿用现有非移动、显式且静止时回收的堆（explicit/quiescent GC），没有启用自动分配重试或 Java 线程 safepoint。native 栈上的中间 OOP 尚未注册为 GC 根，调用期间不得并发回收。系统表和 WinSock 使用计数释放已验证；这不代表完整游戏内存优化完成。此前的 16 线程查询测试仍是历史并发证据，本轮没有将它重新计为当前枚举或游戏多核优化成功。

## 本机回执

必要输入、实际图和回执保留在忽略目录 `.boom/network-enumeration-v798-a`。新辅助进程均无窗口运行，没有读取账号或令牌，没有请求创建世界，没有使用 Computer Use、JVM 或 GraalVM 回退。

| 回执 | SHA-256 |
| --- | --- |
| `objects-source-b/verification.json` | `f30f1b818db5ae75d5a733afcab73974f653c5eb72d759cc2eb1d03a4818e198` |
| `objects-machine-b/verification.json` | `07dacd7ffec6e7c20711cec3aa2e239fbedb4fe58a0df5fbc562fcc4f87083f4` |
| `constructor-machine-a/verification.json` | `dbe75fb75c6e3aa0e1703c9bdef296bb7adfc2ec01741b2be6e0b447e76b7025` |
| `ABI-a/verification.json` | `ccaf3deb8fadc7f570f75ea446d789bc3148ab0c2c3d54f92a2f6fedf0e389bd` |
| `snapshot-tests-a/verification.json` | `fbb4ec3573882f4e7b851ec8d4606eef29640031d1ba92d7d8423ef3bcb611f8` |
| `objects-tests-c/verification.json` | `900da9b589afe87e4edf89288aa43a85ecfa3fcd02ca5e90318ffb343c5790a2` |
| `ordinal-import-tests-a/verification.json` | `62e5554336a0277241548be2799eb06c8bc0d7ea385229cec2caf48186e9bd33` |
| `PE-a/verification.json` | `256e2abab3263452e04b12fc15b13e3645e5964aee28a4b8d09181ad07cf059e` |
| `run-a/strict-reports.json` | `cdc4ef58b47db0e91498734a9125d671a2b1054bfb9075fa87a98e0c4da7e196` |
| `getAll-return-a/verification.json` | `bc8a777f6376254fe4612e8a47fe2af56a3f386a0d7ae31623bd841bdff9a8df` |
| `next-source-stop-a.json` | `9d3811fcc86d539fe1eb536e485362a08e6330c770dc745075ff0f226db6ef3f` |

此前六个旧产物的删除未重试。本轮另外核对了两个无当前输入引用的失败链接文件（.lib/.exp），删除也被自动审批以 `blocked by policy` 拒绝；文件仍在，没有绕过或声称回收空间。

前一轮：[地址族查询接入与网络初始化](INET_AVAILABILITY_STARTUP.md)。
