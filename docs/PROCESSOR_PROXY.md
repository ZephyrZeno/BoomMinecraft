# Windows 处理器查询与动态代理（v1057）

在 Windows x64 上启动 Minecraft Java 版 1.21.1 原版服务端，6 次普通运行有 5 次进入 `Main`，1 次在进入前退出。全部以退出码 70 结束。**服务端尚未就绪，没有创建世界。** 本次使用无账号的 `nogui` 开发构建，未使用 JVM 或 GraalVM 回退。

## 两条启动路径

| 普通运行 | 最终记录 | 匹配的独立诊断中最早出现的错误 20 |
| --- | --- | --- |
| 5 次进入 `Main` | `WmiQueryHandler.initCOM` 读取 `Ole32.INSTANCE`（方法 524522，偏移 0） | 3 次均在 `Proxy$ProxyBuilder.defineProxyClass` 调用 `JavaLangAccess.defineClass` 时出现（方法 50646，偏移 122） |
| 1 次未进入 `Main` | `MethodHandles$Lookup$ClassDefiner.defineClass`（方法 47313，偏移 57） | 1 次在同一位置出现，来自汇编过程 `hcd6_define0` |

这 4 次诊断单独计数。两条路径的退出码相同，但启动阶段和原生调用记录不同。第二条路径的触发条件仍待查明。

第一条路径中，系统库报告显示 `kernel32` 和 `ole32` 已打开，退出时均已释放。原始字节码在偏移 5 才调用 `CoInitializeEx`，当前停在它之前。还没有验证 COM 初始化成功或 WMI 返回处理器 ID。

## 更正上版的诊断结论

[上版记录](ORIGINAL_ENTRY_CLOSURE.md)中两次诊断沿用了父进程的临时目录，处理器查询记录为零。普通启动有 3 条操作记录，分别为缓冲区不足、读取错误码和使用正确容量重试成功。它们不代表完成了 3 次 WMI 查询。

[启动工具](../scripts/launch-assembly-entry.py)统一为子进程设置独立的 `TMP`、`TEMP` 和 `TMPDIR`。[比对工具](../scripts/processor-entry-comparison.py)核对构建、可执行文件、运行目录、进程退出记录、启动阶段和三份 JNA 报告。报告吻合只说明这几项可比。定位错误还需要独立的调用记录、原始字节码和已链接的机器码。

在上版同一份 EXE 上重新做了 2 次诊断。两次都与普通启动报告吻合，并指向 `Win32Processor$ProcessorIdProperty.values()` 的方法句柄调用。该方法当时没有可执行入口。先前的库加载错误不能解释普通启动的失败。

## 已接入和待接入的代码

- 自研后端编译了上述枚举方法的 10 字节原始 Code。新 EXE 已核对方法入口、数组克隆调用和方法句柄表，链接 1,223 个目标文件，检查 256,683 处重定位引用。当前构建共选入 94,403 个原始方法，包含 JDK 和依赖库。这个数不代表执行过的方法数或游戏完成率。
- 另有 2 次独立采集都得到相同的 `jdk.proxy2.$Proxy19`，长度 8,733 字节，实现 `com.sun.jna.platform.win32.Ole32`。核对了原始类、应用类加载器和模块。当前 EXE 的类匹配表尚未包含它。
- 用[包装类静态字段绑定](../scripts/generated-wrapper-type-source.py)解析 `Integer.TYPE`、`Long.TYPE`，用[数组绑定](../scripts/generated-array-bindings.py)保留 `char[]`、`Class[]` 和 `Object[]`。代理类的 28 个方法已离线生成汇编，复核了 2,036 字节原始 Code、1,172 个字节码位置和 77 条异常处理记录。两次独立汇编生成的机器码、非调试数据、符号和重定位记录一致。调试段相差 4 字节，目标文件的整体哈希不同。
- 下一步要把代理类的元数据、分派表和字符串根接入运行时，再复测两条启动路径。当前代理的分派计划保留 47 个待接入的目标方法，其中 18 个来自 `invoke`，29 个来自 `getMessage`。这些是可能的分派目标，无法据此预测还要多少次启动才能进入世界。

本轮 1,645 项回归测试通过，包括[启动环境测试](../tests/launch_assembly_entry.py)和[诊断比对测试](../tests/processor_entry_comparison.py)。完整启动器流程、客户端画面、汇编 Vulkan 和游戏内多核及内存优化仍待验证。
