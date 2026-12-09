# 原版地址解析 native：对象、编码与异常接线

后续进展见[原版地址数组工厂](INET_ARRAY_FACTORY.md)。本页保留地址解析阶段的原始验证范围。

## 实现范围

为原版 `Inet4AddressImpl.lookupAllHostAddr(String)`（UID 51765）与 `Inet6AddressImpl.lookupAllHostAddr(String,int)`（UID 51830）接入汇编服务。地址查询仍使用[上一阶段的汇编核心](INET_RESOLVER_QUERY.md)；原版 Java 回调由自研后端编译的汇编执行，不接入 JVM、GraalVM 或宿主语言游戏实现。

- 从当前原始 Classfile、完整继承布局、所选原版 Code、Trace 及尚未替换的诊断入口重新核对声明和回调。两个 private native 没有 Java Code，不计作新翻译的 Java 方法。
- 严格平台编码覆盖八个 JNU 快路径别名，包括额外的 `ISO-8859-1`。Latin1 UTF8 扩展与 Latin1／ASCII／CP1252 的逐 UTF16 单元替换由汇编执行；其他转换调用原版 `Charset.forName` 和 `String.getBytes(Charset)` 汇编。编码结果含 NUL 时抛出原版 IAE。只清除平衡返回的 Java 字符集查找异常，包括 Context32 的 kind 16；后端错误不被清除。
- 调用原版 Inet4Address／Inet6Address 无参构造器，构建有类型的 `InetAddress[]`；保留原始 host 对象身份，同时写入 `hostName` 与 `originalHostName`。IPv4 执行 ntohl；IPv6 保留 16 字节地址与原始 scope，只有有符号正 scope 设置 `scope_id_set`。不擅自把 mapped IPv6 降为 IPv4。
- NPE、IAE、OOME、UnknownHostException 使用原版 String 构造器，并通过真实汇编 RTTI／Throwable 发布接口设置 pending。Windows 错误文本和 JNI MUTF8 后缀按来源实现；拼接调用原版 `String.concat` 汇编。
- 所有原生临时缓冲区归属于一个 owner。释放失败保留可重试所有权，不清空指针伪装成功；失败 owner 通过原子链保留，显式 drain 和后续调用可重试。正常路径不新增持久 Java 根，沿用显式静止期、非移动 GC；没有宣称自动／移动 GC 已完成。异常退出的最终 shutdown drain 接线仍须单独完成验收。

代码为 `native/providers/inet_resolver_managed.asm.inc`，来源生成器为 `scripts/inet-resolver-managed-source.py`，接口见 `native-config/inet-resolver-managed-abi.json`。

来源：[OpenJDK IPv4](https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libnet/Inet4AddressImpl.c)、[IPv6](https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libnet/Inet6AddressImpl.c)、[JNU](https://github.com/openjdk/jdk21u/blob/master/src/java.base/share/native/libjava/jni_util.c)、[Windows 错误文本](https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libjava/jni_util_md.c)和 [HotSpot MUTF8](https://github.com/openjdk/jdk21u/blob/master/src/hotspot/share/utilities/utf8.cpp)。本地参考文件均锁定摘要；没有假定远端分支永久不变。

## 真实入口发现并修复的前置条件错误

首个原型错误借用了 `NetworkInterface.init` 的 ready 标记。只读硬件断点确认：当时 NETM 已处于 ready 状态，但该接口标记仍为 0，原型因此提前返回后端错误 20，尚未发起地址查询。此镜像不计作通过。

修正为来源核对的三组 **InetAddress／Inet4Address／Inet6Address 缓存准备**，调用保留的汇编准备服务，核对各组缓存状态并保留原始 Class 初始化错误。完整准备服务的来源重放与当前对象所有者相符，不要求无关的 NetworkInterface 已初始化。受控测试也将无关标记设为 0，验证三个准备调用后仍能正常解析。

## 验证范围

- 307 项便携回归通过，含新增 16 项投影／发射守卫。
- 原版继承布局、回调 Code、两个 native Trace／诊断及三个准备阶段重新核对。两份独立汇编通过完整非调试 COFF 节、符号、重定位一致性检查；不宣称原始文件摘要逐字节相同。
- 210 项原生检查通过，使用真实汇编堆、RTTI、Throwable 发布与 Winsock 生命周期。Java 构造器、字符集、拼接及准备回调是**明确的受控 ABI 对端**，不据此宣称原版 Java 回调已全部执行。
- 独立 JDK/JNI 参考执行 130 项：直接调用本机 JDK 的 JNU 导出及 HotSpot `NewStringUTF`。汇编服务与其中 116 项编码／错误消息结果逐项一致，覆盖代理项、NUL、八个快别名、其他字符集、UTF8 回退和非规范 MUTF8。剩余 14 项是独立的 JNI 字符串参考采样，不重复计入服务对比。
- 8 个线程完成 2048 次独立托管地址数组调用；对象身份、完整 Context、租用与原生分配释放检查通过。此测试不是游戏性能基准。
- 442 份当前编译器输入重新核对，Rust 来源／发射器测试及构建通过；四个命名代理以当前工具重发射一致。
- 当前实际镜像为 **672 对象**：替换 1 个、增加 2 个、保留 669 个。三份变更对象及命名重定位闭包通过 PE 核对；完整核对新增服务池、编码表与资源库。类型身份、普通根 72982、STE 91239 行和 PE 导出 65518 个保持不变；不是全部对象本轮重新物化。

测试中的 C／Java 文件仅用于隔离 JDK 参考，没有链接进游戏镜像。所有辅助进程隐藏启动，无账号／令牌读取或 Computer Use。

## 实际原版返回与新边界

只读硬件断点依次观察原版 UID 51830 入口、汇编查询核心入口／返回及原版 native 返回。实际 Winsock 查询成功，返回 **4 个地址对象**；数组类型、原版对象及 holder 类型、地址字节、scope 与原始 host 身份逐项核对通过。完整 32 字节 Context 前后相同，原生资源库为空。观察未改写代码、Java 数据、Context 或返回值。

程序随后在原版 `InetAddress.getAddressesFromNameService`（UID 51878）PC 94、CP 420 的 `invokedynamic` 停止。该方法本身已选择，不是缺失的整个 Java 方法；实际 Row48 为 category 3、opcode 186。其 bootstrap 是 `LambdaMetafactory.metafactory`，SAM `(I)Object`，静态目标 `lambda$getAddressesFromNameService$2(I)InetAddress[]`，实例化类型 `(I)InetAddress[]`。下一步复用现有 static-primitive-SAM／数组工厂管线接入这个来源限定的工厂。

**System 仍为 111，Main 仍为 000。** 自然退出 86，无超时；四个普通代理定义／初始化、清理标志 7 与 native error 0 的检查通过。完整帮助输出、原版／客户端启动、世界创建、汇编 Vulkan 及游戏内多核／GPU／内存优化仍未完成；时区资源自动准备、异常退出 drain 验收及早期主机名服务的 kind16 回退一致性也仍须补齐。

本地证据目录 `.boom/inet-resolver-managed-v854-a/`：有效来源／对象为 `source-d`／`machine-d`，原生用例 `native-c`，参考 `JNU-reference-a`，实际镜像／PE／入口为 `image-b`／`PE-b`／`run-b`，真实返回为 `return-c`，下一边界为 `next-source-b.json`／`next-bootstrap-a.json`。失败原型及观察器错误保留日志，未混入通过结论；旧无引用生成产物按当前依赖核对后清理。

### English summary

Bound both original address-resolver natives to ASM encoding, original ASM constructors/callbacks, typed arrays/exceptions and explicit native ownership. Passed 307 portable checks, 210 controlled native cases, 116 comparisons against 130 isolated JDK/JNI reference cases, and 2048 concurrent managed queries. Read-only observation confirms the actual IPv6 native returned four original address objects matching its Winsock results with the full Context unchanged. Startup now reaches an unbound original IntFunction array factory; full game, worlds, Vulkan and game-performance acceptance remain incomplete.
