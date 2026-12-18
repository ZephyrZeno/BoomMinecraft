# 管理接口查询与日志初始化

原生服务端通过了[上轮的管理接口名称查询](PLATFORM_LISTS_LAUNCH.md)。Log4j 的 `LoggerContext` 和 `JmxRuntimeInputArgumentsLookup` 已完成初始化。当前在日志滚动策略读取启动时间时退出，还没有调用 Minecraft 服务端的 `Main.main()`。

## 两次改动分别解决了什么

1. 接入 `mbeanInterfaceNames()` 的六个原始实现。保留调用点的 17 条分派记录，由接收对象决定实际调用目标。三次无账号启动均有 1,147 个类就绪，比上次增加 8 个。新停点位于生成的 `Class::isInstance` 方法引用。
2. 修复[汇编适配器](../scripts/normal-lambda-instance-cohort-assembly.py)。原适配器把新版运行时类型表交给只接受旧版布局的查询服务。现在与[批量编译器](../src/compiler/batch_classes.rs)一致，传入规范的 Java 类池，通过 [`boom_java_class_query` 的操作 7](../native/runtime/java_classes.asm) 判断实例类型。保留已有的错误状态和待处理异常。

[链接检查](../scripts/instance-class-query-bridge-linked.py)核对了适配器的保护分支、类池和类型表、查询操作、目标地址及 12 个调用点。这些调用点均已链接，启动跟踪只证明实际走过的路径。

## 无账号原生启动

三次独立运行都使用同一份 Windows x64 原生开发镜像和 `nogui` 参数，未使用 JVM 或 GraalVM 回退。

| 运行 | 已就绪的类 | 系统初始化 | 调用游戏主方法 | 退出码 |
| --- | ---: | --- | --- | ---: |
| A | 1,699 | 完成 | 否 | 70 |
| B | 1,697 | 完成 | 否 | 70 |
| C | 1,699 | 完成 | 否 | 70 |

每次运行均记录了 43 次原生分配和 43 次释放。退出后受跟踪的原生分配和监视器均为零。就绪类数量略有波动，三次失败的类和方法位置相同。

3,236 项回归测试通过，包括 7 项新增[链接检查测试](../tests/instance_class_query_bridge_linked.py)。114 项专项测试与回归测试有重叠。另用受控查询服务验证了 16 个[原生适配器用例](../tests/instance_class_query_bridge_native.py)，覆盖参数、布尔返回值和错误传播。

## 当前停点

Log4j 的 `OnStartupTriggeringPolicy.initStartTime()` 通过反射调用 `RuntimeMXBean.getStartTime()`。两次独立跟踪读到相同的 `MemberName`，声明类是 `java.lang.management.RuntimeMXBean`，引用种类为 `REF_invokeInterface`，无参数，返回 `long`。

- 失败现场在 `MethodHandles.Lookup.resolveOrFail`（方法 47271，字节码偏移 44）。运行时报告不支持该请求。
- 接口声明 49761 是抽象方法。实现 `sun.management.RuntimeImpl.getStartTime()`（方法 133109）已链接，原始字节码读取 `vmStartupTime` 字段。本次尚未观察到它被此次反射请求调用。
- 后续需要补齐接口方法句柄的解析和调用，保留访问检查、按实际接收对象分派及异常语义，再复测这条启动路径。已有的[普通实例方法解析](METHOD_HANDLE_VIRTUAL_RESOLUTION.md)只覆盖其中一部分语义。

当前镜像接入 95,312 个原始 Java 方法，包含 JDK 和第三方依赖。这个数字无法换算为游戏完成率。服务端就绪、世界创建、客户端主界面、一键启动和游戏内多核、Vulkan、内存优化仍待整体验证。
