# 接口方法句柄解析与分派

原生服务端已解析[上次启动](PLATFORM_NAMES_LAUNCH.md)未能处理的 `RuntimeMXBean.getStartTime()`。三次无账号启动都继续进入 `DirectMethodHandle.makePreparedLambdaForm`，随后在准备 `MethodHandle.linkToInterface` 时退出。Log4j 初始化尚未完成，Minecraft 服务端的 `Main.main()` 仍未调用。

## 已接入的汇编实现

[解析器](../native/providers/mhn_virtual_resolve.asm.inc)现在能处理直接声明在接口上的公开实例方法，包括抽象方法和默认方法。它复用原有的名称、参数、返回类型、成员访问权限和类加载器检查。继承自其他接口的复杂解析、私有接口方法及 `Object` 特例仍有待支持。

[方法记录管理代码](../native/kernels/mhn_virtual_owner.asm.inc)核对声明类、原始方法编号、声明槽、方法表范围和修饰位。普通类沿用既有的虚方法选择规则。接口索引取自声明接口内的槽号，临时结果保存在当前调用的栈上。发布记录时会在锁内重新核验来源，同一方法共用一条记录。

两次独立跟踪均确认，方法 49761 被登记为接口 5126 的第 15 号声明槽，并关联到规范的 Java 类对象。两次运行的记录分配位置不同，方法身份相同。原始抽象声明仍然没有 Java 方法体。

## 当前停点和后续分派

两次跟踪都在方法 45852 的字节码偏移 330 处读到同一请求。JDK 正在准备 `linkToInterface(Object, MemberName)long`。原生处理表中对应的第 4 项仍为空，尚未调用 `RuntimeImpl.getStartTime()`。这个接口的两个原始调用点共用分派表 9902，表内保留了接收类型 14389 对应的方法 133109 和数组错误分支。

[接口分派生成器](../scripts/method-handle-interface-dispatch-source.py)依据已选择的完整分派表生成汇编入口。每个入口把接收类型约束和整张表交给[已有的汇编分派服务](../native/kernels/batch_virtual_dispatch.inc)，由实际接收对象决定调用目标。

- 已核对 4,704 张接口调用表。其中 3 张解析到 `java.lang.Object`，保留其原有语义。
- 其余 4,701 张表包含 316,520 条原始接收类型记录，其中 1,871 条为错误分支。另核对了 9,803 条后续增加的记录。191 张表来自主分派单元之外的 25 个编译单元。
- 新生成的 4,701 个入口已通过两次独立组装比对，尚未链接到这次启动的镜像。下一步要在签名检查、方法句柄缓存和实际调用路径中接入 `linkToInterface`，再复测启动。

## 验证范围

| 检查 | 结果 |
| --- | --- |
| 原生服务端 `nogui` | 三次均完成系统初始化，1,699 个类就绪，主方法调用前以退出码 70 结束。未使用 JVM 或 GraalVM 回退。 |
| 退出清理 | 每次受跟踪的原生分配与释放各 43 次，退出时未遗留受跟踪的分配或监视器。 |
| [原生解析测试](../tests/method_handle_virtual_resolve_native.py) | 27 组通过。其中 9 组接口测试覆盖 68 次请求，包括 4 个线程并发解析时的记录复用。 |
| 编译器和工具 | 132 项 Rust 测试和 3,245 项回归测试通过。回归集包括 9 项新增[分派生成测试](../tests/method_handle_interface_dispatch_source.py)。193 项专项测试有重叠。 |

本次接入了两个汇编组件，已选原始 Java 方法仍为 95,312 个，包含 JDK 和第三方依赖。并发测试只验证方法记录的一致性。游戏内多核性能、Vulkan 渲染、完整启动器流程和世界创建仍待验证。
