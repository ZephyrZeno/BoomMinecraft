# 从启动报告自动选择方法（v1167）

[上一版](PDH_BASE_FLAG.md)的三次无账号测试都在 JDK 动态定义类时退出。现已确认需要处理的是一个返回 `long` 的绑定方法句柄。服务端尚未就绪。

## 如何选择编译批次

[自动选择器](../scripts/original-entry-auto-batch.py)先核对原始字节码、调用者和分派表。遇到符合条件的字段读取或资源释放方法时，保留触发退出的方法为首项，再将有调用依据的同类方法纳入批次。[资源释放选择器](../scripts/original-release-batch.py)在分析依赖前按批次上限限制额外方法。原生声明、普通方法和独立的 Lambda 路径保留原有处理方式。

| 回放输入 | 验证结果 |
| --- | --- |
| [时间戳引用释放](OSHI_REFERENCE_CLOSE.md)之前的三次报告 | 自动选出 8 个 `close()`，逐项匹配当时实际提交给编译器的请求 |
| [计数器类型判断](PDH_BASE_FLAG.md)之前的三次报告 | 选出 1 个 `isBaseCounter()`，没有额外方法，编译请求一致 |
| 当前程序的三次报告 | 定位到已编译的 `ClassDefiner.defineClass`，保留运行时上下文，无重复编译请求 |

这轮回放没有新增原始方法。当前程序仍选入 95,273 个方法，包含 JDK 和依赖库。[新增六项测试](../tests/original_entry_auto_batch.py)覆盖批次上限、原始顺序、调用方缺失、非字段方法、接收者歧义和其他路径。完整回归通过 2,970 项，其中含 484 项专项检查。

## 三次单独的诊断运行

为保留失败时的参数，诊断程序只替换 1,403 个目标文件中的一个，在定义隐藏类失败后记录该请求。原版服务端入口、`nogui` 参数和运行时保持一致。链接仍报告 LNK4216，导出入口已核对。三次诊断均进入 `Main` 后以 70 退出。它们与上一版三次常规运行分开统计。

[请求核对](../scripts/lookup-class-request-groups.py)确认三个进程提交了同一份 809 字节类文件，调用深度均为 63。已安装的 118 个模板中没有匹配项。

- 类为 `java/lang/invoke/LambdaForm$BMH`，入口为 `reinvoke(Object, Object)long`。
- 方法从 `BoundMethodHandle$Species_L.argL0` 取出绑定句柄，在字节码位置 13 调用 `MethodHandle.invokeBasic(Object)long`，位置 16 执行 `lreturn`。
- 使用[当前预检器](../scripts/lookup-request-preflight-source.py)重放，三份输入都被[绑定句柄类型检查](../scripts/derived-lambdaform-bound-typed-source.py)拒绝。下一步需要支持这种 `long` 返回值，核对引用表并接入汇编调用，然后用常规程序复测。

客户端画面、世界创建、启动器一键启动与游戏内性能尚未完成验证。
