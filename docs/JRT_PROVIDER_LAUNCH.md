# 文件系统初始化与管理库异常

三次无账号启动均越过了[上次停住的 JRT 构造方法](ZIPFS_SCHEME_LAUNCH.md)。原版服务端执行到查询 JVM 运行参数的代码时，因 `ManagementFactory` 早先初始化失败而退出，退出码为 70。服务端尚未就绪，未创建世界或打开客户端。

## 本次链接了什么

本轮从原始字节码编译了三个方法。构造方法仍调用 `FileSystemProvider()`，另外两个方法与此前编译的 ZIP 实现共用同一处虚调用。

| 实现 | 本轮变化 | 链接核对 |
| --- | --- | --- |
| `JrtFileSystemProvider.<init>()` | 新增 | 构造方法入口和父类调用 |
| `JrtFileSystemProvider.getScheme()` | 新增 | 字符串 `jrt` |
| 原版类 `asz.getScheme()` | 新增 | 字符串 `x-mc-link` |
| `ZipFileSystemProvider.getScheme()` | 保留 | 字符串 `jar` |

[分派检查器](../scripts/original-ready-dispatch-linked.py)将发现这组方法前的调用信息与最终可执行文件对应起来。它按方法编号关联原始字节码、常量池项、UTF-16 内容、指令位置和入口地址。六条接收者记录均保留，包括之前已编译的 Windows 实现和两条错误路径。静态检查无法证明每个接收者都在本轮运行过。

## 为什么最后看到的是另一个异常

1. 日志组件初始化时，`ManagementFactory` 尝试加载 `management`。本次三份日志都记录了 `UnsatisfiedLinkError`。原始 `ClassLoader.loadLibrary` 在字节码位置 71 抛出异常，随后日志组件捕获了异常，启动继续。
2. 文件系统提供程序完成初始化。原版方法 `ad.l()` 在位置 0 调用 `ManagementFactory.getRuntimeMXBean()`。类已处于初始化失败状态，汇编运行时按该状态生成 `NoClassDefFoundError`。
3. 退出报告保留了 `Throwable.<init>()` 中调用 `fillInStackTrace()` 的位置 24。在四次独立跟踪中，失败类都指向 `ManagementFactory`，保存的原因引用均与该次运行较早抛出的异常引用相同。其中两次还核实了新异常的堆对象类型。

下一步需要查明隔离环境中的管理库查找路径，并用汇编运行时提供原版实际调用的管理接口。应保留缺失库的真实报错和类初始化失败语义。

## 验证范围

- 三次常规 `nogui` 启动均进入原版服务端 `Main`。每次退出时，跟踪的 1,401 次原生内存分配均已释放。
- 四次诊断运行另计。核对了类状态、异常引用、机器码调用目标与原始方法。没有使用 JVM 或 GraalVM 回退。
- 当前选入 95,284 个原始方法，包含 JDK 和依赖库。该数字无法用来估算完整游戏的完成比例。
- 102 项专项测试和 3,162 项回归测试通过，两个集合有重叠。[新增测试](../tests/original_ready_dispatch_linked.py)覆盖虚调用、接口调用、不同加载指令宽度和错误的输入对应关系。
