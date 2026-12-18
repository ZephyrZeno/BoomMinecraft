# 接口调用与动态生成的隐藏类

三次隔离的无账号服务端启动都通过了[上一次的停点](INTERFACE_HANDLE_RESOLUTION.md)。JDK 已能为 `RuntimeMXBean.getStartTime()` 登记接口调用。随后，Log4j 初始化需要一个动态生成的 Java 类。当前镜像缺少对应的类模板，三次均在进入 Minecraft 服务端 `Main.main()` 前退出。

## 本次启动实际执行了什么

[汇编生成器](../scripts/method-handle-interface-intrinsic-source.py)将 `linkToInterface` 接入方法句柄的签名查询、记录管理和调用。每次调用使用栈上的临时记录，检查接口、声明槽、原始方法、接收对象及签名，再把实参交给现有的汇编分派器。尾部的 `MemberName` 只用于选择目标。引用参数在调用期间可供垃圾回收器访问。

启动镜像替换了 4 个目标文件，新增 1 个接口分派目录，沿用 1,436 个目标文件。已核对全部 4,701 个入口的接收类型约束、分派表及跳转目标。镜像选用的 95,312 个原始 Java 方法包括 JDK 和第三方依赖。此数字不能用于计算游戏启动完成率。

只读跟踪确认，方法 46750 对应的 `linkToInterface(Object, MemberName)long` 已登记到第 32 号记录，并指向第 4 类调用处理程序。尚未观察到实际执行 `RuntimeImpl.getStartTime()`。

## 为什么这次仍然退出

`MethodHandles$Lookup$ClassDefiner.defineClass` 在字节码偏移 57 处请求定义一个隐藏类。捕获的 `java/lang/invoke/LambdaForm$DMH` 类文件有 940 字节，与当前运行时的 123 个模板均不匹配。该类负责检查接收对象并调用接口方法。

[来源检查](../scripts/derived-lambdaform-interface-source.py)核对了类文件、类数据、调用签名和原始指令。自研[编译器](../src/compiler/derived_emit.rs)保留了偏移 12 的接收对象检查、偏移 21 的接口调用和偏移 24 的长整数返回。[配套汇编](../scripts/derived-lambdaform-interface-support-source.py)负责绑定类数据、签名和初始化状态。

同一个模板预留了 8 个可独立定义的槽位。每个槽位生成 `invokeInterface` 和 `<clinit>` 两个方法。两次独立生成结果一致，代码和配套汇编分别通过两次组装比对。**这 16 份方法代码尚未链接到启动镜像或在游戏进程中执行。**

## 验证范围

| 检查 | 结果 |
| --- | --- |
| 原生服务端 `nogui` | 3 次均完成 System 初始化，1,699 个类就绪。Log4j 和服务端主类初始化失败，退出码 70。 |
| 退出清理 | 每次受跟踪的原生分配与释放各 43 次，退出时未遗留受跟踪的分配或监视器。 |
| [原生调用测试](../tests/method_handle_interface_dispatch_native.py) | 13 组共 157 次请求通过，覆盖签名、接收对象、64 位返回值、异常及引用保留。4 个线程共发起 128 次请求，使用受控目标。 |
| 编译器和工具 | 136 项 Rust 测试和 3,256 项回归测试通过。回归集包含 11 项新增[来源及生成测试](../tests/method_handle_interface_intrinsic_source.py)。20 项专项测试与回归集有重叠。 |

下一步要为新模板同步扩展类、方法和字段表，更新栈帧、垃圾回收和签名查询所需的数据，再重新链接并复测服务端启动。世界创建、客户端画面、启动器完整流程及游戏内多核和 Vulkan 性能仍待验证。
