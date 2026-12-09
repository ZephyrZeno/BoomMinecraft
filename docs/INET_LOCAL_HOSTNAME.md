# 主机名查询原生服务

## 实现

为原版 `Inet4AddressImpl`／`Inet6AddressImpl.getLocalHostName()` 接入同一个汇编服务，分别对应 UID 51763／51828。原始 Classfile、声明、当前 Trace 行及原诊断入口均经过核对，不把 native 声明当作已翻译的 Java Code。

按 Windows 原版行为调用 Winsock `gethostname`，缓冲区为 256 字节；只有其 SOCKET_ERROR 结果选择 `localhost`。不额外做 FQDN 规范化，不用另一种计算机名称查询接口替代。来源见 [OpenJDK IPv4 实现](https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libnet/Inet4AddressImpl.c)、[IPv6 实现](https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libnet/Inet6AddressImpl.c)及 [Win32 API 契约](https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-gethostname)。本地参考文件另以摘要锁定。

现有 libnet 所有者仅在 OS 查询期间被租用，随后释放；不额外制造 Winsock 启动／清理引用。平台编码来自原版 `StaticProperty.jnuEncoding`：JNU 的 UTF8 ASCII、Latin1、US ASCII 替换及 CP1252 快路径由汇编执行，包括原有小写 `utf-16le` 别名的 CP1252 行为；其他解码调用已有的原版 `Charset.forName` 和 `String(byte[],Charset)` **汇编代码**。仅字符集查找的 Java 异常可按原流程清除后重试 UTF8，后端诊断不被清除。编码规则依据 [JNU 原实现](https://github.com/openjdk/jdk21u/blob/master/src/java.base/share/native/libjava/jni_util.c)。

返回新的托管 String／byte[]。堆有效范围的两单元快照使用现有分配锁保护，锁不跨越分配或 Java 回调；未改变运行时 DLL。沿用显式静止期、非移动收集边界，不增加持久对象根，不宣称已完成自动 GC。

## 序数导入验证

当前 SDK 导入库将 `gethostname` 绑定到 `WS2_32.dll` 的序数 57。旧 PE 校验器只索引按名称导入，因而首次核对停止；不是游戏运行结果。

新增导入核对工具，从实际链接的 COFF 短导入库成员读取符号／DLL／序数，逐项核对 PE lookup、IAT 及完整 FF25 跳板后，才扩展校验器的名称索引。没有写入 EXE 或放宽其余字节／重定位检查，也不凭 MAP 名称猜测 OS 函数。格式依据 [Microsoft PE／COFF 文档](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)。

## 验证与实际入口

- 274 项便携回归通过，包含 19 项主机名来源检查及 11 项序数导入检查。
- 58 项汇编测试使用真实汇编堆及 libnet 生命周期代码；8 个线程完成 8192 次查询，返回独立托管 String，Context、租用数和 Trace 清理检查通过。这不是游戏性能基准。
- 受控测试的 Java 回调是明确的 ABI 对端，不模拟或证明通用字符集解码。锁定本机 JDK 的独立开发对照另做 2 次原生声明查询和 32 项字符集参考检查；JVM 没有接入游戏运行时。
- 440 份当前 Rust／汇编编译器输入经过核对，四个命名代理以当前工具完整重发射一致。两份变更组件各做两次独立汇编，完整 COFF 一致。
- 670 对象镜像链接成功：替换 1 个、增加 1 个、保留 668 个；两份变更对象及命名重定位闭包通过 PE 核对。类型身份、普通根 72982、STE 91239 行及 65518 个 PE 导出保持不变；不是全部对象本轮重新物化。
- 只读硬件断点观察确认，真实原版 UID 51828 调用返回的主机名与独立 JDK 查询一致，完整 32 字节 Context 前后相同；未改写代码、Java 对象或 Context 来获得成功。

新的外层 Context 为 UID 51920、PC 24；实际诊断 Row48 指向 `Inet6AddressImpl.lookupAllHostAddr(String,int)InetAddress[]`，UID 51830，原始 access 为 `0x0102`，仍是待实现的 private native。下一步补齐地址解析及其原始对象构造／异常依赖，不改写外层调用者。

**System 仍为 111，Main 仍为 000。** 四个普通代理仍完成定义／初始化，资源清理为 7、native error 为 0。完整帮助输出、完整原版／客户端启动、世界创建、汇编 Vulkan 和游戏内多核／GPU／内存优化仍未完成，原始时区资源自动准备也仍待补齐。

辅助进程隐藏启动，无账号／令牌读取、Computer Use 或 JVM 游戏回退。本轮保留来源及必要回执，并清理无引用链接产物、合并旧重复汇编文件的物理存储而保留路径与摘要。前阶段见[原版 DOM 执行闭包](DOM_EXECUTION_CLOSURE.md)；本地回执目录为 `.boom/hostname-v852-a/`。

后续进展见[地址解析汇编核心](INET_RESOLVER_QUERY.md)：已实现并独立验证原生查询／去重／排序／所有权，尚未接入完整 Java 地址 native，真实入口仍未推进。

### English summary

Added source-qualified ASM local-hostname natives for both original IP implementations, with retained Winsock ownership and original ASM charset callbacks. Passed 274 portable checks, 58 controlled native cases and 8192 concurrent service queries. The actual IPv6 native return matches an independent JDK reference with the complete Context unchanged. The entry advanced to the missing native address resolver; full vanilla launch, worlds, Vulkan rendering and game-performance acceptance remain unfinished.
