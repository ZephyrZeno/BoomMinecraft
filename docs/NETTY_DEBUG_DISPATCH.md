# Netty 日志分派与下一处动态调用（v972）

原生服务端程序已越过[上一版](NETTY_LOGGER_STARTUP.md)的 `LocationAwareSlf4JLogger.debug(String)` 停点。
本轮 6 次独立启动中，2 次进入原版 `main(String[])` 并停在 JDK 的 `DerInputStream`，
4 次在进入主方法前停在动态类定义。完整服务端和世界均未启动。

## 本次实际运行

使用同一份 Windows x64 程序和原版输入。每个进程在新的项目隔离目录里准备资源，无需账号，
没有替换类定义内核或回退到 JVM。以下标志分别表示主类初始化完成、调用主方法、主方法正常返回。

| 运行 | 主方法标志 | 原始停点 | 退出码 |
| --- | --- | --- | --- |
| d、f | 1 / 1 / 0 | `DerInputStream.seeOptionalContextSpecific`，方法 146065，字节码偏移 2，诊断行 1026 | 86 |
| a、b、c、e | 0 / 0 / 0 | `MethodHandles$Lookup$ClassDefiner.defineClass`，方法 47313，字节码偏移 57，原因码 20 | 70 |

6 个进程都完成了 System 和 17 项命名代理初始化，随后自行退出。标准输出仍含 JMX 管理接口相关报错，
各次的 `logs/latest.log` 均为空。动态类定义中断的原始请求还需单独捕获。这里的样本量不足以判断启动成功率。

## 已接入的汇编

[依赖分析工具](../scripts/original-entry-call-batch.py)从实际诊断入口读取原始 Class、方法描述符和字节码，
按方法编号去重并保留每个调用位置。它分别重建出上批 5 个和本批 3 个原始方法，结果与逐个核对的清单一致。
继承、接口、动态调用和原生声明保留各自的解析要求。

本批的 `debug(String)`、`isDebugEnabled()`、`log` 已由自研编译器重新生成并通过两次独立汇编。
[分派表工具](../scripts/original-mixed-dispatch-source.py)支持同一批代码同时引用旧表和新表。
链接后核对了下列两处调用，包括接收类型、错误码、数组默认项和实际目标地址。

| 常量池编号 | 调用 | 表 | 接收类型记录 |
| --- | --- | --- | --- |
| 97 | `isDebugEnabled` | 保留 106008 | 8 |
| 35 | `log` | 新增 106152 | 1 |

程序共链接 1,029 个目标文件，新增 2 个，替换 3 个。5 个变更文件和旧表所在的完整目标文件都已与 EXE 对照，
另核对了 420 个被引用的目标文件。普通静态根保持 73,183 个。链接器仍提示入口点已导出（LNK4216）。

## 已汇编、尚未接入的 Lambda

两次进入主方法的运行都在常量池 206 的 `invokedynamic` 停下。原始工厂捕获一个 `int`，
返回 `java.util.function.Predicate`。它的 `test(Object)` 将输入检查为 `Byte`，
再将捕获值和参数传给已编入程序的原始静态方法 146068。

[新增规则](../scripts/normal-lambda-int-capture-reference-predicate.py)生成的候选类包含构造方法、工厂与 `test`。
捕获值使用 4 字节标量字段，不占用对象引用槽。候选代码和初始化失败引用的存储均通过了两次独立汇编。
候选编号表已核对，未替换实际运行版本。接入时仍需更新类型与成员元数据、接口分派、3 条方法追踪记录和一个失败引用根，
替换诊断入口并重新链接、启动。

## 验证范围

- 475 项回归测试通过，包含[依赖分析](../tests/original_entry_call_batch.py)、[新旧分派表](../tests/original_mixed_dispatch_source.py)
  和[整数捕获与引用转换](../tests/normal_lambda_int_capture_reference_predicate.py)测试。
- 在只读映像上模拟逐字节修改，分派表及约束的 256 处变化均被检出。另复核 248 条动态调用记录和 3,992 个异常输入。
- 本轮没有完成客户端、玩家启动器、世界创建、汇编 Vulkan 游戏画面或游戏内多核性能验证。
