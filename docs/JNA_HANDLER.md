# JNA 调用与隐藏类定义（v1020）

Minecraft Java 版 1.21.1 的无账号服务端 `nogui` 已越过[上次的 JNA 调用停点](BUILTIN_ARRAY_LOOKUP.md)。六次普通运行均进入原版 `Main`，随后在获取 Windows 处理器信息时退出。单独的诊断运行将首个失败定位到 JDK 定义隐藏类的步骤。尚未完成服务端启动或创建世界。

## 从 38 个候选方法到 65 个已链接方法

以 `com.sun.jna.Library$Handler.invoke` 为起点，原有的 38 个方法还缺少类初始化和虚调用依赖。[批量分析工具](../scripts/original-initializer-dispatch-batch.py)根据原始类文件核对类身份、静态初始化方法和字节码摘要，补入 `ReflectionUtils.<clinit>` 和 `lookupMethod`。再按接收者类型展开 15 个目标方法，递归补入 10 个直接依赖。

[分派表校验](../scripts/original-dispatch-expanded-source.py)对原生 `Object.hashCode` 核对 JDK 声明和运行时实现，保留生成类自己的覆盖方法。未提供的实现仍触发诊断。例如 `ReflectionUtils` 的无参构造方法只登记了诊断入口，未计入已翻译方法。

- 自研后端为这批方法的 6,352 字节原始 Code、3,211 个指令位置生成了 217 个汇编过程。两次汇编的目标文件一致。
- 在链接后的 Windows x64 程序中核对了 86 个调用点、70 张分派表和 117,022 条接收者记录，以及 55 个方法句柄调用入口。
- `ReflectionUtils` 增加了 11 个静态引用和 1 个初始化失败引用。程序加载时这些槽位全部清零，布尔字段单独存放。
- 当前构建选入 93,878 个原始 Java 方法和 45,345 个类状态，范围包括服务端、JDK 及依赖库。选入数量不代表执行覆盖率或项目完成度。

## 普通运行与独立诊断

六次普通运行均使用同一份原生程序和 `nogui` 参数。20 个具名生成类均完成初始化，原诊断 64417 消失。主线程最终报告 OSHI 的 `WindowsHardwareAbstractionLayer.createProcessor`，进程退出码均为 70。每次受管原生内存分配和释放各 47 次，退出时系统库和受管原生内存存活数均为零。一次额外运行与诊断进程创建硬链接的时间重叠，文件复核未通过，未计入以上六次。

两次独立跟踪均在 `MethodHandles$Lookup$ClassDefiner.defineClass` 的字节码偏移 57 观察到首次错误。此处调用 `JavaLangAccess.defineClass`，汇编入口 `hcd6_define0` 报告未支持的定义请求。外层 `createProcessor` 已有代码，单独重译该方法无法补齐此请求。

另两次在与普通启动一致的隔离临时目录设置下，取得相同的 981 字节 `java/lang/invoke/LambdaForm$MH` 类文件。两份文件分别与当前 109 份隐藏类模板逐字节比对，均无匹配。未取得请求的早期诊断样本未用于比对。诊断只观察本项目新建的无账号进程，单独记录结果。

[隐藏类分析工具](../scripts/derived-lambdaform-reference-typed-source.py)已识别接收两个对象并返回对象的 `invoke` 和静态初始化方法，原始 Code 分别为 53 和 12 字节。下一步需生成这两个方法的汇编，接入隐藏类定义和调用路径，再从原版入口验证。

本轮 Python 回归测试通过 1,152 项，覆盖 130 个模块，包括[类初始化依赖](../tests/original_initializer_dispatch_batch.py)和[生成类分派](../tests/original_dispatch_expanded_source.py)。本轮沿用上次核验的编译器。客户端、启动器全流程、Vulkan 游戏画面和游戏内多核、内存性能仍待验证。
