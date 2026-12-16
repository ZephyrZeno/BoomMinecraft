# JNA 线程局部变量的初始化与调用验证

[上一版](JNA_POINTER_EQUALITY.md)在 `ThreadLocal.setInitialValue` 选择 `Structure$1.initialValue()` 时退出。本版将两个 JNA 类的四个原始方法编入同一个 Windows x64 开发程序。三次无账号启动都越过了原停点，随后在读取 Windows 系统信息时退出。服务端未就绪，未创建世界。

## 变更范围

[方法选择器](../scripts/original-thread-local-batch.py)根据原始类文件查找两组返回类型不同的 `initialValue` 方法。每组都有一个返回 `Object` 的桥接方法，转调该类返回具体类型的方法。

| 类 | 选择依据 | 原始方法的行为 |
| --- | --- | --- |
| `Structure$1` | 上一版实际触发的诊断 | 进入同步方法，创建并返回 `HashMap` |
| `Native$7` | 同一分派表中的另一组方法 | 分配 `Memory`，调用 `clear` 并返回 |

[链接检查](../scripts/original-thread-local-linked.py)核对了原有入口的一处调用和新增方法中的九处调用，包括类初始化、对象分配和构造方法。检查还覆盖了同步方法的监视器入口与退出、两张分派表共 39 条记录。链接检查只能证明这些路径存在，不能证明运行时走过全部路径。

两次汇编得到的目标文件一致。开发程序已选入 95,175 个原始方法，含依赖库。319 项[专项测试](../tests/original_thread_local_batch.py)和 2,293 项回归测试通过，两组有重叠。

## 启动结果

同一份程序以 `nogui` 参数运行 Minecraft Java 版 1.21.1 原版服务端入口，未读取账号资料，未使用 JVM 或 GraalVM 回退。

| 观察项 | 三次运行的结果 |
| --- | --- |
| 服务端主方法 | 均进入 `Main.main`，未正常返回 |
| 类初始化 | 成功数依次为 2,660、2,661、2,660，每次仍有 2 个失败 |
| Windows 管理规范（WMI） | 每次取回并释放 1 个查询结果对象 |
| 跟踪的原生内存 | 每次分配和释放各 154 次 |
| Java 监视器 | 每次退出时仍持有 1 个，上一版为 0 个 |
| 退出 | 均自行退出，退出码 70，无超时 |

## 下一步调查

三次运行最后记录的原始方法都是 `COMInvoker._invokeNativeObject`，字节码位置 5 对应第一次 `Pointer.getPointer(0)`。每次都有一次指针读取无法完成。

从 `enumerateProperties` 经 `IWbemClassObject.Get` 到 `COMInvoker` 的六处调用已与可执行文件逐一核对。Windows SDK 的 `WbemCli.h` 显示，`Get` 在接口虚表中的索引为 4，x64 下偏移 32 字节。当前运行记录尚未确认读取时的对象身份，也未确认读到属性值。下一步先核对查询结果对象的归属和有效期，再验证接口读取与退出时的监视器释放。
