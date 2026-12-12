# 服务端启动时的 Netty 日志初始化（v971）

6 次独立启动中，5 次进入了 Minecraft Java 版 1.21.1 的原版服务端 `main(String[])`，
并从 `Slf4JLoggerFactory.newInstance` 返回。随后，日志接口的 `debug(String)` 调用遇到了尚未编入程序的实现。
另一次在进入主方法前停在动态类定义。尚未启动完整服务端或创建世界。

## 如何复核停点

沿用[上一版的动态调用检查](LOOKUP_FLOW_REFERENCE_OPERANDS.md)，使用同一份 Windows x64 原生程序，
通过开发命令行入口在 6 个新的隔离目录中分别准备资源并启动。每次都使用新进程，无需账号。
没有替换类定义内核，也没有使用 JVM 或 GraalVM 回退。

| 运行 | 主类初始化完成 / 调用主方法 / 正常返回 | 原始方法与字节码偏移 | 停止原因 | 退出码 |
| --- | --- | --- | --- | --- |
| a 至 e | 1 / 1 / 0 | `InternalLoggerFactory.useSlf4JLoggerFactory`，UID 290086，PC 11 | 诊断行 69762，缺少 `LocationAwareSlf4JLogger.debug(String)` | 86 |
| f | 0 / 0 / 0 | `MethodHandles$Lookup$ClassDefiner.defineClass`，UID 47313，PC 57 | 动态类定义中断，原因码 20 | 70 |

三个主方法标志来自[汇编入口](../native/entry/game_main.asm.inc)写入的状态文件，偏移依次为 544、548、552。
6 次运行均完成 System 初始化和 17 项命名代理初始化，进程自行退出。标准输出仍有 JMX 管理接口相关报错，
`logs/latest.log` 均为空。样本不足以估算启动成功率或游戏性能。

## 从原始方法到可执行文件

- 编译器重新生成了 6 个原始方法的汇编，覆盖 `Slf4JLoggerFactory.newInstance`、`wrapLogger`、
  `LocationAwareSlf4JLogger` 的构造和静态初始化、`Slf4JLogger` 与 `AbstractInternalLogger` 的构造。
  在编译阶段使用 4 个工作线程，分别生成和汇编两份结果。该并行度只适用于构建。
- 3 个构造方法中，2 个原有诊断占位，另 1 个在旧表中没有占位。移除已实现的 2 个构造占位和 2 个普通占位后，
  [校验工具](../scripts/original-stop-retirement-checks.py)根据真实代码导出重建诊断表，反向还原旧表，
  并逐个核对保留的汇编过程。旧停点是诊断行 69782，对应调用者的 PC 6。
- 1,027 个目标文件中新增 1 个，替换 6 个，保留 1,020 个。核对了 7 个变更文件在 EXE 内的实际代码、数据、
  重定位及其引用的 422 个旧目标文件。两个 `getName` 调用复用同一张只读分派表。
  新增两个静态根单元，分别保存 `FQCN` 和类初始化失败信息。普通静态根总数由 73,181 增至 73,183。
- 复核了 248 条动态调用签名与 3,992 项错误输入。450 项回归测试通过，其中包括
  [8 项新增的诊断表测试](../tests/original_stop_retirement_checks.py)。
  链接器仍报告 LNK4216，提示已导出入口点 `boom_process_entry`。

## 后续工作

从原始类文件确认下一批包含 `debug(String)`、`isDebugEnabled()` 和 `log`，UID 分别为 290143、290142、290133。
还要为两处 SLF4J 接口调用核对实际分派目标。动态类定义失败需要独立捕获原始请求后再判断具体原因。

本次只验证了服务端启动路径的一部分。客户端、世界创建、玩家启动器自动启动、汇编 Vulkan 渲染和游戏内多核性能仍未完成验证。
