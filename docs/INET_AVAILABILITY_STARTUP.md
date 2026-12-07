# 地址族查询接入与网络初始化验证

原版 `InetAddress.isIPv4Available()`、`isIPv6Supported()` 已接入汇编查询。实际原版入口中的 IPv6 查询返回值与真实 libnet 探测结果一致，`NetworkInterface.init()` 的元数据初始化及三组 Inet 缓存也已观察到成功完成。当前实际停点为尚未实现的 `NetworkInterface.getAll()` 网卡枚举。

**完整原版游戏、世界创建、Vulkan 游戏画面、游戏内多核/GPU/内存优化，以及完整 SHA、DRBG 结果验证仍未完成。**

## 运行时实现

查询读取当前汇编 libnet 加载流程已经准备的结果。该流程调用原版 `Boolean.getBoolean("java.net.preferIPv4Stack")`，并执行真实 WinSock 探测；新查询不重新读取属性，不另建探测或 WinSock 持有者。原版的查询与加载关系见 [InetAddress.c](https://github.com/openjdk/jdk21u/blob/jdk-21.0.9%2B10/src/java.base/share/native/libnet/InetAddress.c)和 [net_util.c](https://github.com/openjdk/jdk21u/blob/jdk-21.0.9%2B10/src/java.base/share/native/libnet/net_util.c)。

汇编查询通过现有 acquire/release 接口持有使用计数，再读取 IPv4/IPv6 布尔结果，防止资源在读取期间被卸载。未就绪、已关闭或无效的持有者触发明确诊断；已有错误及 pending 异常保留。布局错误路径在已持有资源时也会释放使用计数。

来源检查核对两个原版 private static native 声明、当前 Trace 行和旧诊断，并完整重放保留的 libnet 数据与辅助过程。原版 Boolean 回调的 Class、UID、Code 摘要和当前选择记录均核对一致。旧 UTF-16 String 池的探测入口没有用于当前实现。

没有新增 Java Code、类状态、命名空间 ID 或 Java 根单元；两个已补齐 native 的规范旧诊断入口被移除，其余诊断源码保持原样。

## 并发、系统接口与 PE 检查

同一个生产查询对象通过 27 项原生检查和八项来源拒绝检查。Class/Trace 同伴受控，平台过程使用与当前 libnet 完全相同的汇编源码及真实 WinSock。覆盖真实 IPv4 偏好两种设置、重复读取、冷/关闭状态、错误元数据、已有错误及 pending 异常。

额外的同步验证让 16 个不同的系统线程通过屏障同时开始，执行 4,096 次原生查询。全部返回值与平台结果一致，结束后使用计数归零，测试创建的 WinSock 引用全部释放。这是查询与卸载保护的并发验证，尚未证明游戏多核优化完成。

当前五个 WinSock 函数按序号导入。新增构建验证工具依据实际 x64 SDK 导入库、当前系统 DLL 的具名导出及当前 PE 的 DLL/序号/IAT 表逐项关联，再验证生成的导入跳板确实指向相应 IAT。八项拒绝检查通过。检查遵循 [Microsoft PE/COFF 格式](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)，没有修改系统代码或采用现成程序反汇编来替代后端。

实际链接图为 563 个对象、281 个源码所有者：新增一个、替换一个、保留 561 个。两个变更对象通过实际/规范汇编的完整 COFF 比较。当前 PE 完整逐段验证覆盖两个变更对象和十四个保留对象，共 16 个，包括实际 libnet 与网络初始化对象；其余对象仅核对被引用的目标，未宣称全部重新完成全段验证。PE 导出为 65,287 个。

静态根 72,930、静态字段行 50,481、原版可见栈帧 90,708 和 Trace 元数据 518,979 均保持不变。这些数字不表示执行覆盖率。

## 实际原版入口

独立硬件观察得到：

- 原版 IPv6 native（UID 51842）返回 1，Context 没有错误或 pending 异常；libnet 的 IPv4/IPv6 结果为 `1/1`，IPv4 偏好为 0，属性回调计数为 1。查询返回时使用计数为 0。
- `NetworkInterface.init()`（UID 52093）返回时 Context 没有错误或 pending 异常，整体完成状态为 2，三组 Inet 缓存均为 2。
- 两次观察均只改变硬件调试寄存器，没有修改机器码、Context 或 Java 数据。实际 IPv4 native 的单独返回值没有另行观察。

实际原版入口自然退出 86，没有超时。Main 初始化/调用/返回标记为 `1/1/0`，清理标记为 7，原生错误码为 0，退出后持有监视器数为 0；严格报告检查通过。

| 当前停点 | 验证结果 |
| --- | --- |
| 原版声明 | Class 5344，`java/net/NetworkInterface.getAll()[Ljava/net/NetworkInterface;`，UID 52072 |
| 声明属性 | private static native，无 Java Code |
| 实际诊断 | `boom_m52072`，行 129952，类别 2，CP 167，`invokestatic` |
| 已选择的原版调用者 | `getNetworkInterfaces()` UID 52067 与 `networkInterfaces()` UID 52068，均为 PC 0 |
| 首次 Context | UID 51807，PC 94，深度 20，pending 0；属于 `Inet6Address.<clinit>`，不是 getAll 调用位置 |
| 最终父层 Context | UID 141165，PC 87；对应同一诊断行 |

下一步实现真实 Windows 网卡与地址枚举，准备原版对象及数组，并补齐所需构造器代码。两个字节数组 SET 位置及完整摘要、DRBG 生成仍待完成。

## 本机回执

必要输入与回执位于忽略目录 `.boom/inet-availability-v797-a`。

| 回执 | SHA-256 |
| --- | --- |
| `source-a/verification.json` | `f1631dcdc4567e6cdd13efbc0d54bc596288b3b01f03d375b8bce6fb15204968` |
| `native-tests-b/verification.json` | `c6217136f399d5f0e7f269498f6124654aa5cb2ce6b9b72829fd3b401688bd41` |
| `synchronized-query-audit-b.json` | `eb085890fccd4dcde0f47a6ba4a3691a5b931edd1caac687364a1afb6f841703` |
| `ordinal-import-tests-a/verification.json` | `56b53555bc218687543abd66a4fc7abefce2023281d49a831ccb59a7fc4b5fc3` |
| `PE-a/verification.json` | `30e676a917092ea4aea117a0d27f0cc444d67cb63ad0aa9eb921eea89a40917a` |
| `run-a/strict-reports.json` | `5c7aecc58c5baceca3cb32bfb4211bf6811e90bc23b315a589039f59450fda3e` |
| `query-return-a/verification.json` | `29352f3e16e4a60acc5fae1c44545d7d3863ff7debef0924de6df8704365c02e` |
| `network-return-a/verification.json` | `e88ef41429e409004a5ed2881225c054a5ca097c0406a5d6d01711eb870561f6` |
| `next-source-stop-a.json` | `bec1483276e2a94fb620bc2898a8ffa09c6fa542713ced700038de48d2d0b0df` |

旧产物删除此前被自动审批以 `blocked by policy` 拒绝，本轮没有重试该删除或声称回收空间。

前一轮：[网络元数据初始化接入](NETWORK_INTERFACE_INIT_STARTUP.md)。
