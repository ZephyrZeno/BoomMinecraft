# 地址解析：汇编查询核心

## 本阶段范围

实现 `inet_resolver_query.asm.inc`，把 Windows 地址查询、去重、顺序策略和原生缓冲区所有权放在汇编中执行。输入是**已经编码、以 NUL 结尾的原生字节串**，输出是自有的地址记录，**还不是 Java `InetAddress[]`**。

原版 `Inet4AddressImpl.lookupAllHostAddr(String)`（UID 51765）和 `Inet6AddressImpl.lookupAllHostAddr(String,int)`（UID 51830）的 private native 声明，以及 `InetAddressResolver.LookupPolicy` 的四个整型常量，均从当前原始 Classfile 核对。生成器只投影常量和元数据；本阶段没有替换这两个诊断入口，也没有把 native 声明记作 Java Code 翻译成功。

实现依据：[OpenJDK IPv4](https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libnet/Inet4AddressImpl.c)、[IPv6](https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libnet/Inet6AddressImpl.c)、[公共网络辅助函数](https://github.com/openjdk/jdk21u/blob/master/src/java.base/share/native/libnet/net_util.c)，以及 Microsoft 的 [ADDRINFOA](https://learn.microsoft.com/en-us/windows/win32/api/ws2def/ns-ws2def-addrinfoa)／[getaddrinfo](https://learn.microsoft.com/en-us/windows/win32/api/ws2tcpip/nf-ws2tcpip-getaddrinfo) 契约。使用的本地参考文件以摘要锁定，不依赖远端分支永远不变。

## 行为与所有权

- 使用 `AI_CANONNAME`；IPv4 实现固定 `AF_INET`，IPv6 实现按原始 policy 选择 `AF_INET`、`AF_INET6` 或 `AF_UNSPEC`。未增加 `AI_ADDRCONFIG`、数值解析快捷成功或 DNS 结果替身。
- 对有效的标准 IPv4／IPv6 sockaddr，按地址族及地址字节去重，保留首次出现的 IPv6 scope；端口、flow、socket 类型和协议不参与去重。不把 IPv4-mapped IPv6 擅自降为 IPv4。
- 默认保留提供者顺序；优先策略做两次稳定遍历，两种 FIRST 位同时出现时 IPv6 优先。地址列表仅分配一个连续、清零的原生缓冲区，没有逐地址分配；容量按去重前行数确定，不额外缩容。
- 查询期间租用现有 NETM80/2 所有者，`freeaddrinfo` 后释放租用，不额外持有一次 Winsock startup 引用。各线程使用独立 request／result；没有查询全局锁，但现有 NETM 生命周期同步仍保留。
- 提供者错误保留非零返回值，并立即保存原版 Windows 异常辅助路径所用的 `GetLastError`，不让后续清理覆盖。错误不变成成功的空数组；仅 OS 本身成功且返回空列表时，核心返回空结果。
- 检查 sockaddr 的标准长度、地址族一致性、空地址及链表环；异常提供者返回 status 3。这是实现边界，不宣称模拟任意损坏指针。输入仍须是调用方持有的有效、可读、互不重叠原生缓冲区。
- result 由调用线程独占。重复查询拒绝覆盖尚未释放的 rows；release 可重复调用。`HeapFree` 失败时保留指针、容量和错误，供显式重试，不清空所有权来伪装释放成功。

接口、字段偏移、错误码及前置条件见 `native-config/inet-resolver-query-abi.json`。核心不创建托管对象、不注册 Java 根、不改动现有 GC 边界。

## 验证

- 291 项便携回归通过，包含新增 17 项来源／元数据守卫。
- 原始 policy 识别为 1、2、4、8；两份独立汇编通过完整非调试 COFF 节内容、符号及重定位的一致性核对。原始对象文件包含不同来源文件名，不宣称两个文件摘要相同。
- 60 项原生检查及 256 组确定性随机提供者用例通过，覆盖稳定顺序、去重、mapped IPv6、scope、空列表、错误保存、坏输入／坏链表、分配失败、释放失败与重试，以及 2048 个不同地址只分配一个原生缓冲区。
- 受控提供者及故障注入只用于测试，明确与真实 OS 镜像分开。两份镜像链接的是同一个已核对的核心对象；受控对端没有模拟 Java 对象构造或 JNU 编码。
- 无替身镜像通过真实 Winsock `127.0.0.1`／`::1` 查询；8 个线程完成 4096 次独立查询并逐次释放。最终租用数为 0，每份测试镜像各一次 WSA startup／cleanup。没有公共 DNS、账号、世界或 JVM 游戏运行时参与。
- 441 份当前编译器输入重新核对，Rust 来源／发射器测试及构建通过；四个命名代理以当前工具重发射一致。

测试是正确性及并发所有权检查，**不是游戏多核性能基准，也不是完整地址 native 的成功证据**。辅助构建／测试均隐藏启动并输出日志。

## 真实入口仍未推进

本轮重跑的是上一阶段已经核对的 **670 对象冻结镜像**，不是把本查询核心接进了游戏。原版 System 为 111、Main 为 000；退出 86，清理标志 7、native error 0，四个命名代理定义／初始化回执继续通过。外层 Context 仍停在 UID 51920、PC 24；实际缺失目标沿用上一阶段只读观察核对的 UID 51830。

下一阶段必须完成并验证：

1. 原版 JNU 平台字符串严格编码，包括编码后 NUL 拒绝、快路径及实际 Java-to-ASM 字符集回调。
2. 原版 Inet4Address／Inet6Address 构造器、holder 字段、hostName／originalHostName、scope 规则及有类型 `InetAddress[]`。
3. NPE／IAE／OOME／UnknownHostException 的原始构造与消息路径；完整 Context／Trace／异常传播及所有失败路径的缓冲区释放。
4. 来源限定的两个 native 入口替换、当前图链接／PE 核对，以及真实原版调用的返回／下一停止点验证。

时区资源自动准备仍待完成。完整原版／客户端启动、世界创建、汇编 Vulkan 及游戏内多核／GPU／内存优化验收仍未完成。前阶段见[主机名查询原生服务](INET_LOCAL_HOSTNAME.md)。本地证据目录：`.boom/inet-resolver-v853-a/`，以 `query-source-b`、`query-machine-b`、`query-native-d` 为有效查询核心回执；失败实验保留日志，不混入通过结论。

后续接线与真实原版返回见[原版地址解析 native](INET_RESOLVER_MANAGED.md)。本页描述的是查询核心独立阶段，不把后续游戏图验证追记为本阶段已经完成。

### English summary

Added a source-qualified ASM address-query core: original policy bits, stable deduplication/ordering, one owned native buffer, retained Winsock lifetime and retryable release failures. Passed 291 portable checks, 60 native cases, 256 randomized provider cases and 4096 real numeric-loopback queries across eight threads. The frozen 670-object development entry was rerun and remains at the same unresolved Java native. JNU encoding, original managed objects/exceptions and game-graph integration are still required; full game startup and performance acceptance remain incomplete.
