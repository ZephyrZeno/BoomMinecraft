# JNA 结构体对齐与 Windows 目录枚举（v997）

[上轮启动](PROCESSOR_GETTERS.md)首次记录的缺失方法是 `Structure.setAlignType(int)`。本轮把该方法和它直接调用的 `Native.getStructureAlignment(Class)` 一起链接进 Windows x64 服务端程序。六个独立进程均带单个 `nogui` 参数，无需账号。

## 两条实际启动路径

| 次数 | 入口状态 | 观察到的停点 | 退出码 |
| ---: | --- | --- | ---: |
| 5 | 已进入原版主方法 | `WindowsHardwareAbstractionLayer.createProcessor` 的对象分配期间，首次缺失方法为 `java.io.WinNTFileSystem.list0(File)` | 86 |
| 1 | 尚未进入主方法 | `MethodHandles$Lookup$ClassDefiner.defineClass`，UID 47313，PC 57，调用 `JavaLangAccess.defineClass` | 70 |

前五次的首条诊断均为 104381，指向 UID 40688。原始类声明为私有实例 native，返回 `String[]`，没有可翻译的 Java 方法体。现有 [Windows NIO 目录接口](WINDOWS_DIRECTORY_STARTUP.md) 提供按句柄逐项枚举的能力。旧版 `java.io.File` 接口还需要按原始对象布局读取路径、构造字符串数组并处理空目录和失败。

第六次运行的上下文类型为 20，没有缺失方法诊断。现有回执只能定位到外层类定义调用，尚未确认所请求的类。六个进程均自行退出，系统初始化状态均为 `[1, 1, 1]`，标准错误为空。完整服务端、世界创建和客户端启动仍待验证。

## 批量接入

[构建工具](../scripts/original-ready-batch.py) 对已具备类状态、调用点和全部外部依赖的原始方法合并处理。它区分批次内部调用与外部引用，核对单独翻译和合并翻译的汇编过程，再协同更新方法句柄目录、原始诊断和栈帧表。构造方法、类初始化、需要新增分派或静态根的批次仍交给各自的处理流程。

两个原始方法共 72 字节、37 个字节码位置，产生四个汇编过程。方法句柄目录中的两行原先都为空。普通分派中只有 `setAlignType` 已指向诊断入口，因此只移除这一处诊断。其余 20 个外部引用全部复用现有定义。

## 检查范围

- 本轮替换三个对象文件并新增一个，最终链接共 1,101 个对象。对所有变更对象、保留的分派数据及主入口复核了实际映像中的地址。
- 核对五张表中的 2,715 行、86 处接收类型约束和九个方法入口，其中包含 `Map.get` 的 1,812 行。
- 对内存中的只读视图逐字节改动 45,330 次，检查程序全部拒绝。原始可执行文件保持不变。
- 890 项回归测试通过，包含[批次内部调用、空目录行、旧诊断和栈帧完整性](../tests/original_ready_batch.py)。
