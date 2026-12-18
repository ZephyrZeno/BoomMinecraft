# 汇编管理库与服务发现

原生服务端已能加载 `management`。三次无账号启动都在初始化 `net.minecraft.server.Main` 时退出，退出码为 70，均未调用 `main()`。服务端尚未就绪，未创建世界，也未启动客户端。

## 为什么这次停得更早

[上一版](JRT_PROVIDER_LAUNCH.md)在初始化日志组件时加载管理库失败。日志组件捕获了异常，程序继续进入 `main()`，直到再次访问已初始化失败的类才退出。

这次 `ManagementFactory` 成功初始化，日志组件继续查询运行参数。接下来，`ManagementFactory$PlatformMBeanFinder` 需要发现并实例化服务提供程序。汇编镜像仍缺少其中两个入口，导致日志组件初始化中断。外层退出报告落在 `ClassLoaderContextSelector.createContext`，该方法本身已经编译。

## 两条启动路径

三次常规运行的类失败记录都指向 JFR 提供程序的构造方法。另启八个进程，记录异常上下文的首次相关写入和类状态，没有改写 Java 字段或执行代码。两种结果分开统计。

| 独立跟踪 | 首个尚未实现的入口 | 已验证的范围 |
| --- | --- | --- |
| 2 次，退出码 70 | `FlightRecorderMXBeanProvider.<init>()` | 启动报告与常规运行一致。构造方法的原始字节码已译成汇编，两次独立组装的 COFF 对象完全一致，6 个外部引用均可解析。尚未链接或执行。 |
| 6 次，退出码 86 | `PlatformMBeanProviderImpl` 的类初始化入口 | 从可执行文件核对诊断行 7443，确认请求的是类 1162。原始类含有 `<clinit>`，本次没有执行到其方法体。 |

八次跟踪中，`ManagementFactory` 均已就绪，`VMManagementImpl` 均未开始初始化。其中七次额外采集了模块状态，均确认管理库已加载、引用计数为 1。三次常规运行和八次跟踪的退出记录均显示四个模块的系统引用全部释放。以上次数用于定位入口，不能用来推算加载顺序的概率。

下一步要把 JFR 构造方法接进实际镜像，补齐另一家提供程序的类初始化及依赖，再分别复测两条路径。保留原有的服务发现顺序和缺失依赖诊断。

## 本轮交付与验证

- [来源检查](../scripts/management-library-source.py)核对本机 JDK 21 的库名、加载调用点、原生方法声明和字段位置。[组装工具](../scripts/management-library-assembly.py)将管理库接入现有的加载和卸载流程，保留其余库的查找路径。
- [汇编实现](../native/providers/management.asm.inc)提供管理版本、可选能力、进程号、虚拟机参数、启动时间、运行时长和可用处理器数。时间基准在 Java 代码运行前建立。当前镜像不接收 JVM 参数，`nogui` 属于应用参数。可选监控能力保持关闭。
- 接口语义参考 OpenJDK 21 的[管理库加载回调](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.management/share/native/libmanagement/management.c#L35-L52)、[管理版本定义](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/hotspot/share/include/jmm.h#L52)和[原生实现](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.management/share/native/libmanagement/VMManagementImpl.c#L32-L98)。本项目使用自己的内部调用约定，未提供完整的 JNI 或 JMM 接口。
- [链接检查](../scripts/management-library-linked.py)核对七个入口、启动计时和卸载调用。开发镜像共链接 1,432 个对象，其中 3 个替换、1 个新增。已接入的 Java 方法保持 95,284 个。另在独立测试堆和模拟的已装载模块状态下，直接执行了全部七项汇编服务，检查了版本字符串、字段写入、计时以及无效请求等分支。该测试没有经过原版启动调用链。
- [管理库测试](../tests/management_library.py)新增 10 项。112 项专项检查、3,172 项回归测试和 132 项 Rust 测试通过，测试集有重叠。三次常规运行均在退出前释放了所有受跟踪的原生分配。

开发镜像未使用 JVM 或 GraalVM 回退。本轮没有验证启动器从准备到启动的全流程、Vulkan 画面、游戏内多核调度或内存性能。
